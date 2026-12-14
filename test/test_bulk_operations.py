"""Operations on many items must not read or write the central index once per item: its size grows with everything
stored, so such a loop takes minutes or hours in a big Luggage. And grouping them must not weaken what interrupting
them leaves behind."""
import contextlib
import io
import os
import signal
import subprocess
import sys
import textwrap
import unittest
import unittest.mock

import isolated_env  # noqa: F401

from cryptoluggage import Luggage
from cryptoluggage import luggage as L
from cryptoluggage.__main__ import Main
from cryptoluggage.luggage import OverwriteRefuseError

from test_delete_space import (Base, PASSWORD, all_files, all_folders, index_of, table)


@contextlib.contextmanager
def counting_index_use():
    """How often the central index is read and written."""
    counts = {"read": 0, "write": 0}
    original_read = L.CentralIndex.__dict__["read"]
    original_write = L.CentralIndex.write

    def read(cls, *args, **kwargs):
        counts["read"] += 1
        return original_read.__func__(cls, *args, **kwargs)

    def write(this, *args, **kwargs):
        counts["write"] += 1
        return original_write(this, *args, **kwargs)
    with unittest.mock.patch.object(L.CentralIndex, "read", classmethod(read)), \
            unittest.mock.patch.object(L.CentralIndex, "write", write):
        yield counts


class BulkBase(Base):
    def disk_tree(self, count=40, name="source"):
        """A folder on disk with `count` files, a subfolder and an empty folder; returns (path, expected contents)."""
        root = os.path.join(self.dir, name)
        os.makedirs(os.path.join(root, "sub"))
        os.makedirs(os.path.join(root, "empty"))
        expected = {}
        for i in range(count):
            relative = f"{'sub/' if i % 3 == 0 else ''}f{i:03d}"
            data = os.urandom(9000 if i % 7 == 0 else 100)
            with open(os.path.join(root, relative), "wb") as f:
                f.write(data)
            expected[f"in/{name}/{relative}"] = data
        return root, expected

    def reopen(self, lug):
        lug.close()
        return self.open()


class TestIndexUseDoesNotGrowWithTheNumberOfItems(BulkBase):
    def test_folder_import(self):
        lug = self.new()
        source, expected = self.disk_tree(60)
        with counting_index_use() as counts:
            lug.encrypted_fs["in"] = source
        self.assertLessEqual(counts["write"], 2)
        self.assertLessEqual(counts["read"], 6)
        lug = self.reopen(lug)
        self.assertEqual(all_files(lug), expected)
        self.assertIn("in/source/empty", all_folders(lug))
        self.assert_clean(lug)

    def test_folder_delete_check_export_sizes_and_backup(self):
        lug = self.new()
        source, expected = self.disk_tree(60)
        lug.encrypted_fs["in"] = source
        with counting_index_use() as counts:
            lug.check()
        self.assertLessEqual(counts["read"], 6)
        out = os.path.join(self.dir, "out")
        with counting_index_use() as counts, contextlib.redirect_stdout(io.StringIO()):
            lug.encrypted_fs.export("in", out)
        self.assertLessEqual(counts["read"], 2)
        for relative, data in expected.items():
            with open(os.path.join(out, relative), "rb") as f:
                self.assertEqual(f.read(), data)
        with counting_index_use() as counts, contextlib.redirect_stdout(io.StringIO()) as printed:
            Main(luggage=lug).file_info()
        self.assertLessEqual(counts["read"], 1)
        rows = sum(1 if len(d) <= 4000 else 3 for d in expected.values())
        self.assertIn(f"({rows * 4060} bytes)", printed.getvalue())
        stored = sum(len(t) for i, t in table(lug).items()
                     if i in {n for item in index_of(lug).items if item not in ("secrets", "tree")
                              for n, _ in L._walk_node_chain(lug.db_conn.cursor(), lug.master_aead,
                                                             index_of(lug).items[item]["node_id"], 2)})
        self.assertEqual(stored, rows * 4060)
        for i in range(30):
            lug.secrets[f"s{i}"] = "v"
        with counting_index_use() as counts:
            lug.clone_to(os.path.join(self.dir, "copy.lug"), PASSWORD)
        self.assertLessEqual(counts["write"], 8)
        copy = self.open(os.path.join(self.dir, "copy.lug"))
        self.assertEqual(all_files(copy), expected)
        self.assertEqual(dict(copy.secrets), dict(lug.secrets))
        self.assertEqual(all_folders(copy), all_folders(lug))
        self.assert_clean(copy)
        with unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 10 ** 9), \
                counting_index_use() as counts:
            del lug.encrypted_fs["in"]
        self.assertEqual(counts["write"], 2)        # the delete, and the tree, in one transaction
        self.assert_clean(lug)

    def test_a_files_size_is_counted_once(self):
        lug = self.new()
        lug.encrypted_fs["in"] = self.disk_tree(10)[0]
        ids = [n.token_id for n in lug.encrypted_fs.root.get_descendents(get_files=True, get_dirs=False)]
        first = lug._v2_stored_sizes(ids)
        with unittest.mock.patch.object(L, "_walk_node_chain", side_effect=AssertionError("walked again")), \
                counting_index_use() as counts:
            self.assertEqual(lug._v2_stored_sizes(ids), first)
        self.assertEqual(counts["read"], 0)

    def test_many_secrets_at_once(self):
        lug = self.new()
        lug.secrets["kept"] = "k"
        lug.secrets["replaced"] = "old"
        csv_path = os.path.join(self.dir, "s.csv")
        with open(csv_path, "w") as f:
            f.write("replaced,new\n" + "".join(f"n{i},v{i}\n" for i in range(200)) + "n0,last wins\n")
        with counting_index_use() as counts:
            Main(luggage=lug).import_secret_csv(csv_path, replace="true")
        self.assertEqual(counts["write"], 1)
        lug = self.reopen(lug)
        self.assertEqual(len(lug.secrets), 202)
        self.assertEqual((lug.secrets["kept"], lug.secrets["replaced"], lug.secrets["n0"]),
                         ("k", "new", "last wins"))
        self.assert_clean(lug)

    def test_many_secrets_all_or_nothing(self):
        lug = self.new()
        lug.secrets["a"] = "1"
        before = table(lug)
        for exception in (RuntimeError, KeyboardInterrupt):
            with unittest.mock.patch.object(L.CentralIndex, "write", side_effect=exception):
                with self.assertRaises(exception):
                    lug.secrets.set_many({"a": "2", "b": "3"})
            self.assertEqual(dict(lug.secrets), {"a": "1"})
            self.assertEqual(table(lug), before)
        with self.assertRaises(TypeError):
            lug.secrets.set_many({"a": "2", "b": 3})
        self.assertEqual((dict(lug.secrets), table(lug)), ({"a": "1"}, before))


class TestInterruptedImports(BulkBase):
    """With small batches, so that an import has committed some and holds others when it stops."""

    def setUp(self):
        super().setUp()
        patcher = unittest.mock.patch.object(Luggage, "v2_import_batch_files", 4)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fail_on_nth_file(self, lug, n, exception):
        original = lug._v2_add_file_item
        calls = []

        def failing(*args):
            result = original(*args)
            calls.append(1)
            if len(calls) == n:
                raise exception
            return result
        return unittest.mock.patch.object(lug, "_v2_add_file_item", side_effect=failing)

    def prepared(self):
        lug = self.new()
        lug.encrypted_fs.insert_disk_file("already", io.BytesIO(b"here"))
        lug.secrets["s"] = "v"
        return lug

    def assert_consistent(self, lug):
        """Memory and file agree, nothing is pending, and a later write and reopening work."""
        self.assertFalse(lug.db_conn.in_transaction)
        self.assertIsNone(lug._v2_batch)
        in_memory = (all_files(lug), all_folders(lug))
        lug.secrets["later"] = "write"
        self.assert_clean(lug)
        lug = self.reopen(lug)
        self.assertEqual((all_files(lug), all_folders(lug)), in_memory)
        self.assert_clean(lug)
        return lug

    def test_a_batch_boundary_does_not_change_the_result(self):
        lug = self.prepared()
        source, expected = self.disk_tree(23)
        with counting_index_use() as counts:
            lug.encrypted_fs["in"] = source
        self.assertGreaterEqual(counts["write"], 6)
        self.assertEqual(all_files(lug), {"already": b"here", **expected})
        self.assert_consistent(lug)

    def test_a_batch_is_bounded_in_bytes(self):
        lug = self.prepared()
        source, _expected = self.disk_tree(12)
        with unittest.mock.patch.object(Luggage, "v2_import_batch_files", 1000), \
                unittest.mock.patch.object(Luggage, "v2_import_batch_bytes", 1), counting_index_use() as counts:
            lug.encrypted_fs["in"] = source
        self.assertGreaterEqual(counts["write"], 12)

    def test_ctrl_c_leaves_the_luggage_as_it_was(self):
        for n in (1, 4, 5, 11, 23):
            with self.subTest(n=n):
                if os.path.exists(self.path):
                    os.remove(self.path)
                lug = self.prepared()
                source, _ = self.disk_tree(23, name=f"s{n}")
                before = (all_files(lug), all_folders(lug))
                with self.fail_on_nth_file(lug, n, KeyboardInterrupt()), self.assertRaises(KeyboardInterrupt):
                    lug.encrypted_fs["in"] = source
                self.assertEqual((all_files(lug), all_folders(lug) - {"in"}), before)
                self.assert_consistent(lug).close()

    def test_a_database_failure_keeps_the_committed_batches(self):
        lug = self.prepared()
        source, expected = self.disk_tree(23)
        with self.fail_on_nth_file(lug, 11, RuntimeError("disk full")), self.assertRaises(RuntimeError):
            lug.encrypted_fs["in"] = source
        files = all_files(lug)
        self.assertEqual(len(files), 1 + 8)         # two batches of four had been committed
        for name, data in files.items():
            self.assertEqual(data, b"here" if name == "already" else expected[name])
        self.assert_consistent(lug)

    def test_a_refused_file_keeps_what_came_before_it(self):
        """As when files were imported one by one: here one of the names is already taken."""
        lug = self.prepared()
        source, expected = self.disk_tree(23)
        names = []
        original = lug.encrypted_fs.insert_disk_file.__func__

        def refusing(this, virtual_path, file_or_path, cursor=None):
            names.append(virtual_path)
            if len(names) == 7:
                raise OverwriteRefuseError("name", "path")
            return original(this, virtual_path, file_or_path, cursor=cursor)
        with unittest.mock.patch.object(L.EncryptedFS, "insert_disk_file", refusing), \
                self.assertRaises(OverwriteRefuseError):
            lug.encrypted_fs["in"] = source
        self.assertEqual(len(all_files(lug)), 1 + 6)
        self.assert_consistent(lug)

    def test_ctrl_c_that_arrives_during_a_commit(self):
        for commit_number in (1, 3):
            with self.subTest(commit_number):
                if os.path.exists(self.path):
                    os.remove(self.path)
                lug = self.prepared()
                source, _ = self.disk_tree(23, name=f"c{commit_number}")
                before = all_files(lug)
                real = lug.db_conn
                commits = []

                class CommitThenInterrupt:
                    def commit(self):
                        real.commit()
                        commits.append(1)
                        if len(commits) == commit_number:
                            raise KeyboardInterrupt

                    def __getattr__(self, name):
                        return getattr(real, name)
                lug.db_conn = CommitThenInterrupt()
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        lug.encrypted_fs["in"] = source
                finally:
                    # (undoing the import removes content, which rebuilds the file and replaces the connection)
                    if isinstance(lug.db_conn, CommitThenInterrupt):
                        lug.db_conn = real
                self.assertEqual(all_files(lug), before)
                self.assert_consistent(lug).close()

    def test_nothing_else_can_be_written_while_a_batch_is_pending(self):
        lug = self.prepared()
        before = None
        with lug.encrypted_fs._import_batch():
            lug.encrypted_fs.insert_disk_file("pending", io.BytesIO(b"x"))
            before = table(lug)
            for write in (lambda: lug.secrets.__setitem__("s", "w"),
                          lambda: lug.secrets.__delitem__("s"),
                          lambda: lug.secrets.set_many({"s": "w"}),
                          lambda: lug.secrets.write_to_db(),
                          lambda: lug.encrypted_fs.__delitem__("already"),
                          lambda: lug.encrypted_fs.move("already", "moved"),
                          lambda: lug.encrypted_fs._replace_root_dumps(lug.db_conn.cursor(), commit=True),
                          lambda: lug._v2_write_file_content(b"y"),
                          lambda: lug.enroll_keyslot(L.PassphraseFactor("another-throwaway")),
                          lambda: lug.revoke_keyslot(lug.list_keyslots()[0]["slot_id"]),
                          lambda: lug.change_passphrase("another-throwaway"),
                          *([] if sys.platform == "win32" else [lambda: lug.compact(force=True)])):
                with self.assertRaises((RuntimeError, L.KeyslotError)):
                    write()
                self.assertEqual(table(lug), before)
                self.assertTrue(lug.db_conn.in_transaction)
        self.assertEqual(dict(lug.secrets), {"s": "v"})
        self.assertEqual(all_files(lug), {"already": b"here", "pending": b"x"})
        self.assert_consistent(lug)

    def test_a_rollback_under_a_batch_commits_nothing_of_it(self):
        """Should anything ever roll the pending transaction back, the index must not be written as if the rows were
        still there."""
        lug = self.prepared()
        with self.assertRaises(L.LuggageIntegrityError):
            with lug.encrypted_fs._import_batch():
                lug.encrypted_fs.insert_disk_file("pending", io.BytesIO(b"x" * 100000))
                lug.db_conn.rollback()
        self.assertEqual(all_files(lug), {"already": b"here"})
        self.assert_consistent(lug)

    def test_closing_with_a_batch_pending_discards_it(self):
        lug = self.prepared()
        batch = lug.encrypted_fs._import_batch()
        batch.__enter__()
        lug.encrypted_fs.insert_disk_file("pending", io.BytesIO(b"x" * 100000))
        lug.close()
        lug = self.open()
        self.assertEqual(all_files(lug), {"already": b"here"})
        self.assert_clean(lug)

    @unittest.skipIf(sys.platform == "win32", "needs SIGKILL")
    def test_a_killed_import_leaves_whole_batches(self):
        lug = self.prepared()
        source, expected = self.disk_tree(23)
        lug.close()
        script = textwrap.dedent("""
            import os, signal, sys
            import isolated_env
            from cryptoluggage import Luggage
            Luggage.v2_import_batch_files = 4
            lug = Luggage(sys.argv[1], sys.argv[2])
            original = lug._v2_add_file_item
            calls = []
            def killing(*args):
                result = original(*args)
                calls.append(1)
                if len(calls) == 11:
                    os.kill(os.getpid(), signal.SIGKILL)
                return result
            lug._v2_add_file_item = killing
            lug.encrypted_fs["in"] = sys.argv[3]
        """)
        env = dict(os.environ)
        env["PYTHONPATH"] = isolated_env.child_pythonpath(
            os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            *env.get("PYTHONPATH", "").split(os.pathsep))
        result = subprocess.run([sys.executable, "-c", script, self.path, PASSWORD, source], env=env,
                                capture_output=True, text=True, cwd=self.dir)
        self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
        lug = self.open()
        files = all_files(lug)
        self.assertEqual(len(files), 1 + 8)
        for name, data in files.items():
            self.assertEqual(data, b"here" if name == "already" else expected[name])
        self.assert_clean(lug)

    def test_undoing_a_partial_import_is_one_transaction(self):
        lug = self.prepared()
        before = {id(n) for n in lug.encrypted_fs.root.get_descendents(get_files=True, get_dirs=True)}
        for i in range(9):
            lug.encrypted_fs.insert_disk_file(f"new{i}", io.BytesIO(b"x"))
        with counting_index_use() as counts:
            lug.encrypted_fs._undo_partial_import(before)
        self.assertEqual(counts["write"], 2)
        self.assertEqual(all_files(lug), {"already": b"here"})
        self.assert_clean(lug)


if __name__ == "__main__":
    unittest.main()
