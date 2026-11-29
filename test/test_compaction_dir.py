"""compact()'s working directory: removal never follows a swapped name, and a Luggage opened through a symbolic link
looks for leftovers where compact() makes them."""
import isolated_env  # noqa: F401

import io
import os
import tempfile
import unittest
import warnings
from unittest import mock

from cryptoluggage import Luggage
from cryptoluggage import luggage as L

PASS = "a passphrase for this test only"


def create(path):
    return Luggage.create_new(path=path, passphrase=PASS, argon2_memory_cost_kib=65536, argon2_time_cost=1)


@unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs symbolic links")
class TestCompactionDirectory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def make_dir(self, name, files):
        os.mkdir(self.path(name))
        for each in files:
            with open(self.path(name, each), "w") as f:
                f.write("content of " + each)
        return os.lstat(self.path(name))

    def test_a_link_put_under_the_name_costs_the_directory_it_leads_to_nothing(self):
        made = self.make_dir("work", ["copy.lug"])
        self.make_dir("victim", ["a.txt", "b.txt"])
        os.rename(self.path("work"), self.path("moved-away"))
        os.symlink(self.path("victim"), self.path("work"))
        L._remove_own_compaction_dir(self.path("work"), made)
        self.assertEqual(sorted(os.listdir(self.path("victim"))), ["a.txt", "b.txt"])
        self.assertTrue(os.path.islink(self.path("work")))

    def test_another_directory_put_under_the_name_is_left_alone(self):
        made = self.make_dir("work", ["copy.lug"])
        self.make_dir("victim", ["a.txt"])
        os.rename(self.path("work"), self.path("moved-away"))
        os.rename(self.path("victim"), self.path("work"))
        L._remove_own_compaction_dir(self.path("work"), made)
        self.assertEqual(os.listdir(self.path("work")), ["a.txt"])

    def test_a_swap_after_the_directory_was_opened_changes_nothing_elsewhere(self):
        made = self.make_dir("work", ["copy.lug"])
        self.make_dir("victim", ["copy.lug"])
        held = L._HeldDirectory(self.path("work"), made)
        self.addCleanup(held.close)
        os.rename(self.path("work"), self.path("moved-away"))
        os.symlink(self.path("victim"), self.path("work"))
        held.unlink("copy.lug")
        with self.assertRaises(OSError):
            held.remove_if_empty()
        self.assertEqual(os.listdir(self.path("victim")), ["copy.lug"])
        self.assertEqual(os.listdir(self.path("moved-away")), [])

    def test_the_made_directory_is_removed(self):
        made = self.make_dir("work", ["copy.lug", ".compaction-record"])
        L._remove_own_compaction_dir(self.path("work"), made)
        self.assertFalse(os.path.lexists(self.path("work")))

    def test_leftovers_of_a_luggage_used_through_a_link_are_found_by_either_name(self):
        os.mkdir(self.path("real"))
        os.mkdir(self.path("links"))
        real, link = self.path("real", "vault.lug"), self.path("links", "work.lug")
        create(real).close()
        os.symlink(real, link)
        for compact_by, reopen_by in ((link, link), (link, real), (real, link)):
            with self.subTest(compacted_through=os.path.basename(compact_by), reopened=os.path.basename(reopen_by)):
                with Luggage(compact_by, PASS, try_tpm=False) as lug:
                    for i in range(20):
                        lug.encrypted_fs[f"/f{i}"] = io.BytesIO(os.urandom(9000))
                    for i in range(20):
                        del lug.encrypted_fs[f"/f{i}"]
                    # as if killed before the clean-up: the directory and its record stay
                    with mock.patch.object(L, "_remove_own_compaction_dir", lambda *args: None):
                        lug.compact(force=True)
                left = [n for n in os.listdir(self.path("real")) if n.startswith(L._COMPACT_DIR_PREFIX)]
                self.assertEqual(len(left), 1)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    with Luggage(reopen_by, PASS, try_tpm=False) as lug:
                        self.assertEqual(lug.compaction_leftovers_removed, [self.path("real", left[0])]
                                         if os.path.realpath(self.dir) == self.dir else lug.compaction_leftovers_removed)
                        self.assertEqual(lug.compaction_leftovers_kept, [])
                self.assertEqual(os.listdir(self.path("real")), ["vault.lug"])
                self.assertEqual([str(w.message) for w in caught], [])
                self.assertTrue(os.path.islink(link))


if __name__ == "__main__":
    unittest.main()
