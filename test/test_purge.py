"""Deferred rebuilding of the file after removals, and purging on demand."""
import io
import os
import shutil
import tempfile
import unittest
import unittest.mock

import isolated_env  # noqa: F401

from cryptoluggage import Luggage, hostos

PASSPHRASE = "a throwaway passphrase for purge tests 42"


@unittest.skipIf(hostos.is_windows(), "the file is never rebuilt on Windows")
class TestDeferredRebuild(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-purge-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "l.lug")
        Luggage.create_new(self.path, PASSPHRASE, low_memory=True).close()
        self.lug = self.open()
        self.lug.secrets.set_many({f"s{i}": "value" for i in range(40)})
        self.lug.encrypted_fs["ballast"] = io.BytesIO(os.urandom(2_000_000))     # so that one secret is far under 10 %
        big = unittest.mock.patch.object(Luggage, "removal_compact_below_bytes", 0)
        big.start()
        self.addCleanup(big.stop)

    def open(self):
        lug = Luggage(path=self.path, passphrase=PASSPHRASE)
        self.addCleanup(lambda: lug.db_conn is not None and lug.close())
        return lug

    def rebuilt(self, change) -> bool:
        before = os.stat(self.path).st_ino
        change()
        return os.stat(self.path).st_ino != before

    def test_a_removal_in_a_big_file_waits_and_is_counted(self):
        self.assertFalse(self.rebuilt(lambda: self.lug.secrets.__delitem__("s0")))
        self.assertEqual(self.lug.pending_removals(), 1)
        self.lug.close()
        self.assertEqual(self.open().pending_removals(), 1)

    def test_purge_rebuilds_once_and_only_when_needed(self):
        self.lug.secrets["s0"] = "another"
        self.assertTrue(self.rebuilt(self.lug.purge))
        self.assertEqual(self.lug.pending_removals(), 0)
        self.assertFalse(self.rebuilt(self.lug.purge))
        self.assertEqual(self.lug.secrets["s0"], "another")

    def test_enough_removals_rebuild(self):
        with unittest.mock.patch.object(Luggage, "removal_compact_count", 3):
            self.assertFalse(self.rebuilt(lambda: self.lug.secrets.__delitem__("s0")))
            self.assertFalse(self.rebuilt(lambda: self.lug.secrets.__delitem__("s1")))
            self.assertTrue(self.rebuilt(lambda: self.lug.secrets.__delitem__("s2")))
        self.assertEqual(self.lug.pending_removals(), 0)

    def test_a_large_removal_rebuilds(self):
        self.assertTrue(self.rebuilt(lambda: self.lug.encrypted_fs.__delitem__("ballast")))
        self.assertEqual(self.lug.pending_removals(), 0)

    def test_an_explicit_compaction_clears_what_waits(self):
        del self.lug.secrets["s0"]
        self.assertTrue(self.rebuilt(lambda: self.lug.compact(force=True)))
        self.assertEqual(self.lug.pending_removals(), 0)

    def test_a_passphrase_change_does_not_wait(self):
        self.assertTrue(self.rebuilt(lambda: self.lug.change_passphrase("yet another throwaway passphrase 42")))
        self.assertEqual(self.lug.pending_removals(), 0)

    def test_a_small_file_is_rebuilt_at_once(self):
        with unittest.mock.patch.object(Luggage, "removal_compact_below_bytes", 1 << 30):
            self.assertTrue(self.rebuilt(lambda: self.lug.secrets.__delitem__("s0")))


if __name__ == "__main__":
    unittest.main()
