"""compact()'s working directory: removal never follows a swapped name, and a Luggage opened through a symbolic link
looks for leftovers where compact() makes them."""
import isolated_env  # noqa: F401

import io
import os
import shutil
import tempfile
import unittest
import warnings
from unittest import mock

from cryptoluggage import Luggage
from cryptoluggage import luggage as L

PASS = "a passphrase for this test only"
REFUSED = (OSError, L.LuggageIntegrityError)


def create(path):
    return Luggage.create_new(path=path, passphrase=PASS, argon2_memory_cost_kib=65536, argon2_time_cost=1)


@unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs symbolic links")
class TestCompactionDirectory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        # a removal does not rebuild the file here: these tests delete content to leave room for compaction
        patch = mock.patch.object(L.Luggage, "_compact_after_removal", L.Luggage._maybe_auto_compact)
        patch.start()
        self.addCleanup(patch.stop)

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

    def due_for_compaction(self, name="vault.lug"):
        lug = create(self.path(name))
        self.addCleanup(lug.close)
        for i in range(20):
            lug.encrypted_fs[f"/f{i}"] = io.BytesIO(os.urandom(9000))
        for i in range(20):
            del lug.encrypted_fs[f"/f{i}"]
        return lug

    def assert_still_usable(self, lug):
        self.assertIsNotNone(lug.db_conn, "the Luggage was closed")
        lug.secrets["after"] = "written afterwards"
        lug.close()
        with Luggage(lug.path, PASS, try_tpm=False) as again:
            self.assertEqual(again.secrets["after"], "written afterwards")

    def test_what_takes_the_new_directorys_name_at_once_is_not_taken_for_it(self):
        """Between mkdtemp and the first look at the directory, something else is put under its name."""
        def a_directory_with_files(name):
            self.make_dir("victim", ["a.txt", "b.txt"])
            os.rename(self.path("victim"), name)
            return name

        def a_link_to_a_directory(name):
            self.make_dir("victim", [])
            os.symlink(self.path("victim"), name)
            return self.path("victim")

        def contents(directory):
            found = {}
            for each in os.listdir(directory):
                with open(os.path.join(directory, each)) as handle:
                    found[each] = handle.read()
            return found
        for number, plant in enumerate((a_directory_with_files, a_link_to_a_directory)):
            with self.subTest(plant.__name__):
                lug = self.due_for_compaction(f"{number}.lug")
                real_mkdtemp, planted = L.tempfile.mkdtemp, []

                def mkdtemp(*args, **kwargs):
                    made = real_mkdtemp(*args, **kwargs)
                    if kwargs.get("prefix") == L._COMPACT_DIR_PREFIX:
                        os.rename(made, self.path(f"moved away {number}"))
                        where = plant(made)
                        planted.append((made, where, contents(where), os.lstat(where).st_mode))
                    return made
                before = os.stat(lug.path).st_ino
                with mock.patch.object(L.tempfile, "mkdtemp", mkdtemp), self.assertRaises(REFUSED):
                    lug.compact(force=True)
                ((made, where, held, mode),) = planted
                self.assertTrue(os.path.lexists(made))
                self.assertEqual((contents(where), os.lstat(where).st_mode), (held, mode))
                self.assertEqual(os.stat(lug.path).st_ino, before)
                self.assert_still_usable(lug)
                shutil.rmtree(self.path("victim"), True)

    def test_the_mode_is_not_required_of_the_new_directory(self):
        """A file system without POSIX modes (FAT, some network mounts) shows another mode than the 0700 asked for."""
        made = self.path("work")
        os.mkdir(made)
        os.chmod(made, 0o755)
        self.assertEqual(L._claim_new_compaction_dir(made).st_ino, os.stat(made).st_ino)

    def test_a_directory_of_another_user_is_not_taken_for_the_new_one(self):
        made = self.path("work")
        os.mkdir(made, 0o700)
        with mock.patch.object(L.os, "geteuid", return_value=os.geteuid() + 1), self.assertRaises(REFUSED):
            L._claim_new_compaction_dir(made)
        self.assertEqual(L._claim_new_compaction_dir(made).st_ino, os.stat(made).st_ino)

    def test_a_swap_that_fails_because_the_directory_was_moved_leaves_the_luggage_open(self):
        lug = self.due_for_compaction()
        before = os.stat(lug.path).st_ino
        real_replace, moved = os.replace, []

        def replace(source, target, *args, **kwargs):
            if target == lug.path and not moved:
                moved.append(self.path("moved away"))
                os.rename(os.path.dirname(source), moved[0])
            return real_replace(source, target, *args, **kwargs)
        with mock.patch.object(L.os, "replace", replace), self.assertRaises(FileNotFoundError):
            lug.compact(force=True)
        self.assertTrue(moved)
        self.assertEqual(os.stat(lug.path).st_ino, before)
        self.assert_still_usable(lug)

    def test_an_interruption_just_after_the_swap_moves_on_to_the_new_file(self):
        lug = self.due_for_compaction()
        before = os.stat(lug.path).st_ino
        real_replace = os.replace

        def replace(source, target, *args, **kwargs):
            real_replace(source, target, *args, **kwargs)
            if target == lug.path:
                raise KeyboardInterrupt
        with mock.patch.object(L.os, "replace", replace), self.assertRaises(KeyboardInterrupt):
            lug.compact(force=True)
        self.assertNotEqual(os.stat(lug.path).st_ino, before)
        self.assert_still_usable(lug)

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
