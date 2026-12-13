"""A removal (a delete, an overwrite, a keyslot revocation, a passphrase change) rebuilds the file at once: with secure_delete
alone, sqlite can leave pieces of a removed row in the unused space of a page still in use."""
import io
import os
import shutil
import tempfile
import unittest
import unittest.mock
import warnings

import isolated_env  # noqa: F401

from cryptoluggage import hostos
from cryptoluggage.luggage import Luggage

PASSPHRASE = "a passphrase for the scrub tests"


@unittest.skipIf(hostos.is_windows(), "compaction is not available on Windows")
class TestScrubOnRemoval(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-scrub-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "l.lug")
        self.lug = Luggage._create_new_for_tests(path=self.path, passphrase=PASSPHRASE, format_version=2, kdf="pbkdf2",
                                                 allow_pbkdf2=True)
        self.addCleanup(self.lug.close)

    def rebuilt(self, operation) -> bool:
        """Whether `operation` replaced the file (the new one is made while the old one exists: another inode)."""
        before = os.stat(self.path).st_ino
        operation()
        return os.stat(self.path).st_ino != before

    def test_adding_does_not_rebuild(self):
        self.assertFalse(self.rebuilt(lambda: self.lug.secrets.__setitem__("a", "1")))
        self.assertFalse(self.rebuilt(lambda: self.lug.secrets.set_many({"b": "2", "c": "3"})))
        self.assertFalse(self.rebuilt(lambda: self.lug.encrypted_fs.__setitem__("f", io.BytesIO(b"x" * 9000))))

    def test_overwriting_and_deleting_rebuild(self):
        self.lug.secrets["a"] = "1"
        self.lug.encrypted_fs["f"] = io.BytesIO(b"x" * 9000)
        self.assertTrue(self.rebuilt(lambda: self.lug.secrets.__setitem__("a", "2")))
        self.assertTrue(self.rebuilt(lambda: self.lug.secrets.set_many({"a": "3", "new": "4"})))
        self.assertTrue(self.rebuilt(lambda: self.lug.secrets.__delitem__("a")))
        self.assertTrue(self.rebuilt(lambda: self.lug.encrypted_fs.__delitem__("f")))
        self.assertEqual(dict(self.lug.secrets), {"new": "4"})

    def test_a_passphrase_change_rebuilds(self):
        self.assertTrue(self.rebuilt(lambda: self.lug.change_passphrase("another passphrase entirely")))
        self.lug.close()
        with Luggage(self.path, passphrase="another passphrase entirely"):
            pass

    def test_nothing_is_rebuilt_on_windows(self):
        self.lug.secrets["a"] = "1"
        with unittest.mock.patch.object(hostos, "is_windows", return_value=True):
            self.assertFalse(self.rebuilt(lambda: self.lug.secrets.__delitem__("a")))

    def test_a_failed_rebuild_keeps_the_delete_and_is_retried(self):
        self.lug.secrets["a"] = "1"
        with unittest.mock.patch.object(Luggage, "compact", side_effect=OSError("no space")), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            del self.lug.secrets["a"]
        self.assertIn("Pieces of what was removed may stay", str(caught[0].message))
        self.assertNotIn("a", self.lug.secrets)
        # the next write rebuilds, although it removes nothing itself
        self.assertTrue(self.rebuilt(lambda: self.lug.secrets.__setitem__("b", "2")))


if __name__ == "__main__":
    unittest.main()
