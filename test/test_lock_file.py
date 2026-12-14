"""The lock that says "this Luggage is open": on Linux a lock on the file itself; on Windows and macOS (where that does not work with
sqlite) a lock on a small file of its own in the cache folder of the user. CRYPTOLUGGAGE_LOCK_FILE=1 makes Linux use the second one,
so that it is tested everywhere."""
import sys
import os
import tempfile
import unittest
import unittest.mock

from cryptoluggage import luggage as library
from cryptoluggage.luggage import Luggage, LuggageInUseError


class TestLockOnAFileOfItsOwn(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.cache = os.path.join(self.dir.name, "cache")
        env = unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_LOCK_FILE": "1", "XDG_CACHE_HOME": self.cache,
                                                    "LOCALAPPDATA": self.cache})
        env.start()
        self.addCleanup(env.stop)
        self.path = os.path.join(self.dir.name, "box.lug")
        with unittest.mock.patch.object(library, "DEFAULT_KDF_COST", create=True):
            Luggage.create_new(self.path, passphrase=bytearray(b"pw"), low_memory=True).close()

    def lock_files(self):
        found = []
        for root, _dirs, names in os.walk(self.cache):
            found += [os.path.join(root, name) for name in names if name.endswith(".lock")]
        return found

    @unittest.skipIf(sys.platform == "win32", "Windows locks differently")
    def test_nothing_is_left_next_to_the_luggage(self):
        with Luggage(self.path, passphrase=bytearray(b"pw")):
            self.assertEqual(sorted(os.listdir(self.dir.name)), ["box.lug", "cache"])
            self.assertEqual(len(self.lock_files()), 1)
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["box.lug", "cache"])

    def test_a_second_open_is_refused_while_the_first_is_open_and_allowed_after(self):
        first = Luggage(self.path, passphrase=bytearray(b"pw"))
        with self.assertRaises(LuggageInUseError):
            Luggage(self.path, passphrase=bytearray(b"pw"))
        first.close()
        Luggage(self.path, passphrase=bytearray(b"pw")).close()

    def test_another_path_to_the_same_file_is_the_same_lock(self):
        link = os.path.join(self.dir.name, "link.lug")
        os.symlink(self.path, link)
        first = Luggage(self.path, passphrase=bytearray(b"pw"))
        try:
            with self.assertRaises(LuggageInUseError):
                Luggage(link, passphrase=bytearray(b"pw"))
        finally:
            first.close()

    @unittest.skipIf(sys.platform == "win32", "Windows locks differently")
    def test_two_luggages_do_not_lock_each_other(self):
        other = os.path.join(self.dir.name, "other.lug")
        Luggage.create_new(other, passphrase=bytearray(b"pw"), low_memory=True).close()
        with Luggage(self.path, passphrase=bytearray(b"pw")), Luggage(other, passphrase=bytearray(b"pw")):
            self.assertEqual(len(self.lock_files()), 2)


if __name__ == "__main__":
    unittest.main()
