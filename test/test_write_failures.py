"""No write that fails or is interrupted may leave something behind for a later write to save: no transaction left open,
no half of a change in the file, nothing in memory that the file does not have.

Also here: what a killed compaction leaves next to the file."""
import io
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import textwrap
import unittest
import unittest.mock
import warnings

import isolated_env  # noqa: F401

import portalocker

from cryptoluggage import Luggage
from cryptoluggage import luggage as L
from test_delete_space import Base, FIXTURE, KDF, PASSWORD, old_fixture, table, all_files, all_folders

OTHER_PASSWORD = "throwaway-other-passphrase"


class Injector:
    """Fails the n-th sqlite statement (commits count as statements) of what runs while it is armed, before the
    statement or right after it (as a Ctrl+C that arrives while sqlite is at work does)."""

    def __init__(self):
        self.armed = False

    def arm(self, number, after, exception):
        self.armed, self.count, self.fired = True, 0, None
        self.number, self.after, self.exception = number, after, exception

    def run(self, what, statement):
        if not self.armed:
            return statement()
        self.count += 1
        if self.count != self.number:
            return statement()
        self.armed, self.fired = False, what
        if self.after:
            statement()
        raise self.exception(f"injected at statement {self.number}: {what}")


INJECTOR = Injector()


class _Cursor(sqlite3.Cursor):
    def execute(self, sql, *args):
        run = super().execute
        return INJECTOR.run(sql, lambda: run(sql, *args))

    def executemany(self, sql, *args):
        run = super().executemany
        return INJECTOR.run(sql, lambda: run(sql, *args))


class _Connection(sqlite3.Connection):
    def cursor(self, factory=_Cursor):
        return super().cursor(factory)

    def execute(self, sql, *args):
        return self.cursor().execute(sql, *args)

    def executemany(self, sql, *args):
        return self.cursor().executemany(sql, *args)

    def commit(self):
        return INJECTOR.run("COMMIT", super().commit)


_REAL_CONNECT = sqlite3.connect


def _injectable_connect(*args, **kwargs):
    kwargs.setdefault("factory", _Connection)
    return _REAL_CONNECT(*args, **kwargs)


def leftover_dirs(directory):
    return sorted(name for name in os.listdir(directory) if name.startswith(".cryptoluggage-compact-"))


class _CompactionBase(Base):
    def setUp(self):
        super().setUp()
        patches = [unittest.mock.patch.object(sqlite3, "connect", _injectable_connect),
                   unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 10 ** 9),
                   # a removal does not rebuild the file here: these tests delete content to leave room for compaction
                   unittest.mock.patch.object(Luggage, "_compact_after_removal", Luggage._maybe_auto_compact)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(setattr, INJECTOR, "armed", False)
        self.pristine = self.path + ".pristine"

    def build(self):
        """A Luggage worth compacting whose central index takes several rows."""
        lug = self.new()
        with lug.encrypted_fs._import_batch():
            for i in range(60):
                lug.encrypted_fs.insert_disk_file(f"f{i}", io.BytesIO(bytes([i]) * 40000))
        lug.secrets["keep"] = "me"
        lug.encrypted_fs._delete_nodes([lug.encrypted_fs.get_node(f"f{i}") for i in range(0, 60, 2)])
        self.assertGreater(len(L.CentralIndex._walk_chain(lug.db_conn.cursor(), lug.master_aead, 2)), 2)
        expected = (dict(lug.secrets), all_files(lug))
        lug.close()
        shutil.copy(self.path, self.pristine)
        return expected

    def build_old(self):
        """A Luggage from before the decoy list: compaction first removes what was deleted back then."""
        shutil.copy(FIXTURE, self.pristine)
        shutil.copy(self.pristine, self.path)
        lug = Luggage(self.path, old_fixture.PASSWORD)
        expected = (dict(lug.secrets), all_files(lug))
        lug.close()
        return expected

    def start_over(self, password):
        """The pristine Luggage again, opened: older than what the last round left, as the rollback detector sees."""
        shutil.copy(self.pristine, self.path)
        return Luggage(self.path, password, accept_rollback=True)

    def check_afterwards(self, lug, password, secrets_, files, context):
        """After a failure: one more write, close, reopen."""
        if lug.db_conn is None:
            lug = Luggage(self.path, password)
        self.assertFalse(lug.db_conn.in_transaction, context)
        with unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 10 ** 9):
            lug.secrets["next"] = "the next ordinary write"
        lug.close()
        reopened = Luggage(self.path, password)
        self.assertEqual(dict(reopened.secrets), dict(secrets_, next="the next ordinary write"), context)
        self.assertEqual(all_files(reopened), files, context)
        self.assert_clean(reopened)
        reopened.close()
        self.assertEqual(leftover_dirs(self.dir), [], context)

    def every_statement(self, password, expected, trigger, committed_first=None):
        """Run trigger(lug, arm) once per statement, per kind of failure, failing there. committed_first: the secrets
        that trigger writes before anything it arms."""
        secrets_, files = expected
        total = 0
        for exception in (sqlite3.OperationalError, KeyboardInterrupt):
            for after in (False, True):
                number = 1
                while True:
                    lug = self.start_over(password)
                    try:
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore")
                            trigger(lug, lambda: INJECTOR.arm(number, after, exception))
                    except exception:
                        pass
                    finally:
                        INJECTOR.armed = False
                    if INJECTOR.fired is None:
                        lug.close()
                        break
                    context = (exception.__name__, after, number, INJECTOR.fired)
                    self.check_afterwards(lug, password, dict(secrets_, **(committed_first or {})), files, context)
                    INJECTOR.fired = None
                    number += 1
                    total += 1
        return total


@unittest.skipIf(sys.platform == "win32", "compaction is not available on Windows")
class TestCompactionFailsAtEveryStep(_CompactionBase):
    @staticmethod
    def forced(lug, arm):
        arm()
        lug.compact(force=True)

    @staticmethod
    def automatic(lug, arm):
        real = Luggage._maybe_auto_compact

        def armed(self):
            arm()
            try:
                real(self)
            finally:
                INJECTOR.armed = False

        with unittest.mock.patch.object(Luggage, "_maybe_auto_compact", armed), \
                unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 1), \
                unittest.mock.patch.object(Luggage, "compaction_min_reclaimable_fraction", 0.01):
            lug.secrets["trigger"] = "written"

    def test_a_forced_compaction(self):
        expected = self.build()
        self.assertGreater(self.every_statement(PASSWORD, expected, self.forced), 60)

    def test_an_automatic_compaction(self):
        expected = self.build()
        # The write that sets off an automatic compaction is committed before it starts.
        total = self.every_statement(PASSWORD, expected, self.automatic, committed_first={"trigger": "written"})
        self.assertGreater(total, 60)

    def test_a_compaction_of_a_luggage_from_before_the_decoy_list(self):
        expected = self.build_old()
        self.assertGreater(self.every_statement(old_fixture.PASSWORD, expected, self.forced), 60)

    def test_failures_between_the_statements(self):
        """The steps of a compaction that are not sqlite statements, the swap and the reconnection among them."""
        secrets_, files = self.build()
        points = [(L.tempfile, "mkdtemp"), (Luggage, "_write_compaction_record"), (L.os, "chmod"), (L.os, "replace"),
                  (L, "_remove_own_compaction_dir"), (Luggage, "_reconnect_after_swap"), (portalocker.Lock, "acquire"),
                  (L.CentralIndex, "write")]
        for owner, name in points:
            for exception in (OSError, KeyboardInterrupt):
                for after in (False, True):
                    # What these leave when the failure comes in place of them is the business of other tests.
                    if not after and name in ("_remove_own_compaction_dir", "_reconnect_after_swap"):
                        continue
                    if after and name == "mkdtemp":
                        continue
                    context = (name, exception.__name__, after)
                    lug = self.start_over(PASSWORD)
                    original = getattr(owner, name)
                    calls = []

                    def failing(*args, **kwargs):
                        if calls:
                            return original(*args, **kwargs)
                        calls.append(1)
                        if after:
                            result = original(*args, **kwargs)
                            if name == "_write_compaction_record":
                                result.close()
                        raise exception("injected")

                    with unittest.mock.patch.object(owner, name, failing):
                        with self.assertRaises(exception, msg=context):
                            lug.compact(force=True)
                    self.assertTrue(calls, context)
                    self.check_afterwards(lug, PASSWORD, secrets_, files, context)

    def test_compaction_does_not_commit_what_it_finds_pending(self):
        self.build()
        lug = self.start_over(PASSWORD)
        before = table(lug)
        lug.db_conn.execute("DELETE FROM token_store WHERE id = ?", (next(i for i in before if abs(i) > 1),))
        for force in (True, False):
            with self.assertRaises(L.LuggageUnfinishedWriteError):
                lug.compact(force=force)
        lug.close()
        self.assertEqual(table(self.open()), before)


class _InterruptingConnection:
    """lug.db_conn with a commit that fails before committing, or raises after it has."""

    def __init__(self, real, exception, committed):
        self.real, self.exception, self.committed = real, exception, committed

    def commit(self):
        if self.committed:
            self.real.commit()
        raise self.exception("injected")

    def __getattr__(self, name):
        return getattr(self.real, name)


class _CheapKeys(Base):
    """The operations here that derive keys with the library's defaults (2 GiB each) get cheap ones."""

    def setUp(self):
        super().setUp()
        for name, value in (("default_argon2_memory_cost_kib", 8192), ("default_argon2_parallelism", 1)):
            patch = unittest.mock.patch.object(L.LuggageParams, name, value)
            patch.start()
            self.addCleanup(patch.stop)


class TestEveryWriteWhenTheCommitFails(_CheapKeys):
    def source(self):
        folder = os.path.join(self.dir, "source")
        if not os.path.isdir(folder):
            os.makedirs(os.path.join(folder, "empty"))
            os.makedirs(os.path.join(folder, "sub"))
            with open(os.path.join(folder, "sub", "a"), "wb") as handle:
                handle.write(b"a" * 9000)
        return folder

    def operations(self, lug):
        fs = lug.encrypted_fs
        operations = {
            "add a secret": lambda: lug.secrets.__setitem__("new", "n"),
            "change a secret": lambda: lug.secrets.__setitem__("s", "changed"),
            "delete a secret": lambda: lug.secrets.__delitem__("s"),
            "set several secrets": lambda: lug.secrets.set_many({"s": "other", "t": "u"}),
            "add a file in new folders": lambda: fs.insert_disk_file("n1/n2/file", io.BytesIO(b"f" * 9000)),
            "import a folder": lambda: fs.insert_disk_dir("imported/here", self.source()),
            "delete a folder": lambda: fs.__delitem__("d"),
            "move into new folders": lambda: fs.move("d/one", "m1/m2/moved"),
            "make folders": lambda: fs._make_dir("x1/x2"),
        }
        if lug.params.format_version == 2:
            operations.update({
                "add a keyslot": lambda: lug.enroll_keyslot(L.PassphraseFactor(OTHER_PASSWORD)),
                "remove a keyslot": lambda: lug.revoke_keyslot(
                    next(s["slot_id"] for s in lug.list_keyslots() if s["slot_id"] != lug._unlocked_slot_id)),
                "change the passphrase": lambda: lug.change_passphrase(OTHER_PASSWORD),
            })
        else:
            operations["change the passphrase"] = lambda: lug.change_passphrase(OTHER_PASSWORD)
            operations["upgrade the format"] = lambda: lug.upgrade_format(PASSWORD)
        return operations

    def prepare(self, version):
        previous, self._prepared = getattr(self, "_prepared", None), None
        if previous is not None:
            previous.close()
        if os.path.exists(self.path):
            os.remove(self.path)
        if version == 2:
            lug = self.new()
            lug.enroll_keyslot(L.PassphraseFactor("throwaway-second-slot"))
        else:
            lug = Luggage._create_new_for_tests(self.path, PASSWORD, format_version=1)
            self.addCleanup(lug.close)
        lug.encrypted_fs.insert_disk_file("d/one", io.BytesIO(b"one" * 3000))
        lug.secrets["s"] = "value"
        self._prepared = lug
        return lug

    @staticmethod
    def state(lug):
        return dict(lug.secrets), all_files(lug), all_folders(lug)

    def reopen(self, password):
        lug = Luggage(self.path, password)
        self.addCleanup(lug.close)
        return lug

    def run_all(self, version, exception, committed):
        names = list(self.operations(self.prepare(version)))
        for name in names:
            with self.subTest(name, version=version, exception=exception.__name__, committed=committed):
                lug = self.prepare(version)
                before_state, before_table = self.state(lug), table(lug)
                real = lug.db_conn
                lug.db_conn = _InterruptingConnection(real, exception, committed)
                try:
                    with self.assertRaises(exception):
                        self.operations(lug)[name]()
                finally:
                    lug.db_conn = real
                self.assertFalse(lug.db_conn.in_transaction)
                if not committed:
                    self.assertEqual(table(lug), before_table)
                    # An interrupted folder import takes back what it had committed: nothing of it stays.
                    self.assertEqual(self.state(lug), before_state)
                password = PASSWORD
                if name == "change the passphrase" and committed:
                    password = OTHER_PASSWORD
                # One more write, which must not carry anything of the failed one with it.
                lug.secrets["next"] = "w"
                in_memory = self.state(lug)
                lug.close()
                reopened = self.reopen(password)
                self.assertEqual(self.state(reopened), in_memory)
                if reopened.params.format_version == 2:
                    self.assert_clean(reopened)
                else:
                    reopened.check()        # raises if anything does not decrypt or is missing
                reopened.close()

    def test_format_2_commit_fails(self):
        self.run_all(2, sqlite3.OperationalError, committed=False)

    def test_format_2_interrupt_before_the_commit(self):
        self.run_all(2, KeyboardInterrupt, committed=False)

    def test_format_2_interrupt_during_the_commit(self):
        self.run_all(2, KeyboardInterrupt, committed=True)

    def test_format_1_commit_fails(self):
        self.run_all(1, sqlite3.OperationalError, committed=False)

    def test_format_1_interrupt_before_the_commit(self):
        self.run_all(1, KeyboardInterrupt, committed=False)

    def test_format_1_interrupt_during_the_commit(self):
        self.run_all(1, KeyboardInterrupt, committed=True)


class TestInterruptsWhileDerivingAKey(_CheapKeys):
    def test_a_format_1_passphrase_change(self):
        """The new parameters used to be pending while the new key was derived, which takes seconds: an interrupt left
        them there, and the next write saved them over content still encrypted with the old key."""
        lug = Luggage._create_new_for_tests(self.path, PASSWORD, format_version=1)
        self.addCleanup(lug.close)
        lug.secrets["s"] = "v"
        with unittest.mock.patch.object(L.LuggageFernet, "key_from_password", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                lug.change_passphrase(OTHER_PASSWORD)
        self.assertFalse(lug.db_conn.in_transaction)
        lug.secrets["next"] = "w"
        lug.close()
        self.assertEqual(dict(self.open().secrets), {"s": "v", "next": "w"})

    def test_an_upgrade_interrupted_half_way(self):
        lug = Luggage._create_new_for_tests(self.path, PASSWORD, format_version=1)
        self.addCleanup(lug.close)
        lug.encrypted_fs.insert_disk_file("a", io.BytesIO(b"content"))
        before = table(lug)
        with unittest.mock.patch.object(L, "_write_node_or_chain", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                lug.upgrade_format(PASSWORD)
        self.assertFalse(lug.db_conn.in_transaction)
        self.assertEqual(table(lug), before)


class TestUnfinishedWritesAreRefused(_CheapKeys):
    """Should a transaction be left open all the same (a second Ctrl+C during the rollback), nothing is added to it and
    nothing of it is ever saved."""

    def prepared(self):
        lug = self.new()
        lug.encrypted_fs.insert_disk_file("d/one", io.BytesIO(b"one"))
        lug.secrets["s"] = "v"
        return lug

    def test_no_write_starts(self):
        lug = self.prepared()
        before = table(lug)
        index = L.CentralIndex.read(lug.db_conn.cursor(), lug.master_aead, 2)
        index.generation += 7
        index.all_node_ids.pop()
        index.write(lug.db_conn.cursor(), lug.master_aead, 2)       # pending, never committed
        source = os.path.join(self.dir, "folder")
        os.mkdir(source)
        writes = [lambda: lug.secrets.__setitem__("s", "w"),
                  lambda: lug.secrets.__delitem__("s"),
                  lambda: lug.secrets.set_many({"s": "w"}),
                  lambda: lug.secrets.write_to_db(),
                  lambda: lug.encrypted_fs.insert_disk_file("new/file", io.BytesIO(b"x")),
                  lambda: lug.encrypted_fs.insert_disk_dir("new", source),
                  lambda: lug.encrypted_fs.__delitem__("d"),
                  lambda: lug.encrypted_fs.move("d/one", "new/two"),
                  lambda: lug.encrypted_fs._make_dir("new"),
                  lambda: lug.enroll_keyslot(L.PassphraseFactor(OTHER_PASSWORD)),
                  lambda: lug.revoke_keyslot(lug.list_keyslots()[0]["slot_id"]),
                  lambda: lug.change_passphrase(OTHER_PASSWORD),
                  *([] if sys.platform == "win32" else [lambda: lug.compact(force=True)]),   # does nothing there
                  lambda: lug.backup(os.path.join(self.dir, "backup.lug")),
                  lambda: lug.clone_to(os.path.join(self.dir, "clone.lug"), OTHER_PASSWORD),
                  lambda: lug._save_params(lug.params, lug.db_conn)]
        for number, write in enumerate(writes):
            with self.subTest(number):
                with self.assertRaises(L.LuggageUnfinishedWriteError):
                    write()
                self.assertTrue(lug.db_conn.in_transaction)
                self.assertEqual(all_folders(lug), {"d"})
        lug.close()
        # Nothing of it was saved, and the local rollback record did not take its generation: no false alarm.
        reopened = self.open()
        self.assertEqual(table(reopened), before)
        self.assertFalse(reopened.rollback_check_at_open["rollback_detected"])

    def test_a_write_that_leaves_the_transaction_to_its_caller_undoes_only_itself_when_it_fails(self):
        lug = self.prepared()
        cursor = lug.db_conn.cursor()
        lug.encrypted_fs.insert_disk_file("kept", io.BytesIO(b"kept"), cursor=cursor)
        with self.assertRaises(L.LuggageUnfinishedWriteError):
            lug.secrets["s"] = "not while the caller has not committed"
        for failing in (lambda: lug.encrypted_fs.insert_disk_file("lost/file", io.BytesIO(b"x" * 9000), cursor=cursor),
                        lambda: lug.secrets.write_to_db(commit=False),
                        lambda: lug.encrypted_fs._replace_root_dumps(cursor, commit=False)):
            with unittest.mock.patch.object(L.CentralIndex, "write", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    failing()
        lug.db_conn.commit()
        self.assertEqual(all_folders(lug), {"d"})
        lug.close()
        reopened = self.open()
        self.assertEqual(all_files(reopened), {"d/one": b"one", "kept": b"kept"})
        self.assert_clean(reopened)

    def test_one_that_fails_alone_leaves_no_transaction(self):
        lug = self.prepared()
        before = table(lug)
        with unittest.mock.patch.object(L.CentralIndex, "write", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                lug.secrets.write_to_db(commit=False)
        self.assertFalse(lug.db_conn.in_transaction)
        self.assertEqual(table(lug), before)


class TestFoldersOfWhatFailed(Base):
    """A folder created in memory for something that did not make it into the file would be saved, empty, by the next
    write."""

    def prepared(self):
        lug = self.new()
        lug.encrypted_fs.insert_disk_file("already", io.BytesIO(b"here"))
        return lug

    def next_write_and_folders(self, lug):
        lug.secrets["next"] = "w"
        lug.encrypted_fs.insert_disk_file("after", io.BytesIO(b"x"))
        lug.close()
        reopened = self.open()
        self.assert_clean(reopened)
        return all_folders(reopened)

    def tree_of_files(self):
        folder = os.path.join(self.dir, "source")
        os.makedirs(os.path.join(folder, "empty"))
        os.makedirs(os.path.join(folder, "a", "b"))
        for name in ("a/one", "a/b/two"):
            with open(os.path.join(folder, name), "wb") as handle:
                handle.write(b"x")
        return folder

    def test_a_batch_that_is_rolled_back(self):
        lug = self.prepared()
        source = self.tree_of_files()
        # The database fails: the batch is dropped, and nobody takes the import back afterwards.
        with unittest.mock.patch.object(Luggage, "_v2_write_item_with_decoys",
                                        side_effect=sqlite3.OperationalError("database or disk is full")):
            with self.assertRaises(sqlite3.OperationalError):
                lug.encrypted_fs.insert_disk_dir("into/here", source)
        self.assertEqual(all_folders(lug), set())
        self.assertEqual(self.next_write_and_folders(lug), set())

    def test_a_batch_after_one_that_was_committed(self):
        lug = self.prepared()
        with self.assertRaises(KeyboardInterrupt):
            with unittest.mock.patch.object(Luggage, "v2_import_batch_files", 1), lug.encrypted_fs._import_batch():
                lug.encrypted_fs.insert_disk_file("saved/file", io.BytesIO(b"x"))
                created = []
                lug.encrypted_fs.dir_from_path("dropped/empty", create=True, created=created)
                lug._v2_batch.new_folders += created
                lug._v2_batch.tree_changed = True
                raise KeyboardInterrupt
        self.assertEqual(all_folders(lug), {"saved"})
        self.assertEqual(self.next_write_and_folders(lug), {"saved"})

    def test_a_file_that_cannot_be_read_during_an_import(self):
        lug = self.prepared()

        class Unreadable:
            def read(self):
                raise PermissionError("injected")

        with self.assertRaises(PermissionError):
            with lug.encrypted_fs._import_batch():
                lug.encrypted_fs.insert_disk_file("good/file", io.BytesIO(b"x"))
                lug.encrypted_fs.insert_disk_file("bad/file", Unreadable())
        self.assertEqual(all_folders(lug), {"good"})
        self.assertEqual(self.next_write_and_folders(lug), {"good"})

    def test_a_single_file_and_a_move_that_fail(self):
        lug = self.prepared()
        for failing in (lambda: lug.encrypted_fs.insert_disk_file("a/b/c", io.BytesIO(b"x")),
                        lambda: lug.encrypted_fs.move("already", "d/e/f"),
                        lambda: lug.encrypted_fs._make_dir("g/h")):
            with unittest.mock.patch.object(L.CentralIndex, "write", side_effect=_Failure):
                with self.assertRaises(_Failure):
                    failing()
            self.assertEqual(all_folders(lug), set())
        self.assertEqual(self.next_write_and_folders(lug), set())


class _Failure(Exception):
    pass


class TestMovingAFolderBelowItself(Base):
    def test_to_a_new_path(self):
        """A destination that does not exist yet used to take the folder out of the tree, and save it like that: the
        folder and all in it were gone, with no error."""
        lug = self.new()
        lug.encrypted_fs.insert_disk_file("d/inner/file", io.BytesIO(b"x"))
        before = table(lug)
        for source, target in (("d", "d/new"), ("d", "d/new/deeper/name"), ("d", "d/inner/new"),
                               ("d/inner", "d/inner/new/")):
            with self.subTest(source=source, target=target):
                with self.assertRaises(L.BadPathException):
                    lug.encrypted_fs.move(source, target)
                self.assertEqual(all_files(lug), {"d/inner/file": b"x"})
                self.assertEqual(all_folders(lug), {"d", "d/inner"})
        self.assertEqual(table(lug), before)
        lug.encrypted_fs.move("d", "da/new")        # a name that only begins like the folder's is not below it
        lug.close()
        self.assertEqual(all_files(self.open()), {"da/new/inner/file": b"x"})


class TestMovingTheRoot(Base):
    def test_it_is_refused(self):
        lug = self.new()
        lug.encrypted_fs.insert_disk_file("d/inner/file", io.BytesIO(b"x"))
        before = table(lug)
        for filesystem, source in ((lug.encrypted_fs, "/"), (lug.encrypted_fs, ""), (lug.encrypted_fs["d"], "/")):
            for target in ("elsewhere", "d", "d/inner/file"):
                with self.subTest(source=source, target=target):
                    with self.assertRaises(L.BadPathException):
                        filesystem.move(source, target)
        self.assertEqual(table(lug), before)
        self.assertEqual(all_files(lug), {"d/inner/file": b"x"})
        self.assertEqual(all_folders(lug), {"d", "d/inner"})


@unittest.skipIf(sys.platform == "win32", "compaction is not available on Windows")
class TestCompactionLeftovers(Base):
    KILLED = textwrap.dedent("""
        import os, signal, sys
        import isolated_env
        from cryptoluggage import Luggage
        from cryptoluggage import luggage as L
        path, password, point = sys.argv[1:]
        lug = Luggage(path, password)
        def die(*args, **kwargs):
            os.kill(os.getpid(), signal.SIGKILL)
        if point == "copy made":
            L.os.chmod = die
        elif point == "swapped":
            real = L.os.replace
            def replace_and_die(*args):
                real(*args)
                die()
            L.os.replace = replace_and_die
        lug.compact(force=True)
    """)

    def setUp(self):
        super().setUp()
        for patch in (unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 10 ** 9),
                      # as in _CompactionBase: the delete below must leave the room for the compaction to be killed
                      unittest.mock.patch.object(Luggage, "_compact_after_removal", Luggage._maybe_auto_compact)):
            patch.start()
            self.addCleanup(patch.stop)

    def luggage_to_compact(self):
        lug = self.new()
        for i in range(30):
            lug.encrypted_fs.insert_disk_file(f"f{i}", io.BytesIO(os.urandom(30000)))
        lug.secrets["s"] = "v"
        lug.encrypted_fs._delete_nodes([lug.encrypted_fs.get_node(f"f{i}") for i in range(1, 30)])
        lug.close()

    def kill_a_compaction(self, point="copy made"):
        env = dict(os.environ)
        env["PYTHONPATH"] = isolated_env.child_pythonpath(
            os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            *env.get("PYTHONPATH", "").split(os.pathsep))
        result = subprocess.run([sys.executable, "-c", self.KILLED, self.path, PASSWORD, point],
                                env=env, capture_output=True, text=True, cwd=self.dir)
        self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
        found = leftover_dirs(self.dir)
        self.assertEqual(len(found), 1)
        return os.path.join(self.dir, found[0])

    def open_recording_warnings(self, **kwargs):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            lug = Luggage(self.path, PASSWORD, **kwargs)
        self.addCleanup(lug.close)
        return lug, [str(w.message) for w in caught if "was left behind" in str(w.message)]

    def assert_kept(self, leftover, reason):
        contents = sorted(os.listdir(leftover))
        lug, told = self.open_recording_warnings()
        self.assertEqual(sorted(os.listdir(leftover)), contents)
        self.assertEqual([path for path, _why in lug.compaction_leftovers_kept], [leftover])
        self.assertIn(reason, lug.compaction_leftovers_kept[0][1])
        self.assertEqual(lug.compaction_leftovers_removed, [])
        self.assertEqual(len(told), 1)
        lug.close()

    def test_opening_removes_what_a_killed_compaction_left(self):
        for point in ("copy made", "swapped"):
            with self.subTest(point):
                if os.path.exists(self.path):
                    os.remove(self.path)
                self.luggage_to_compact()
                leftover = self.kill_a_compaction(point)
                has_copy = os.path.exists(os.path.join(leftover, os.path.basename(self.path)))
                self.assertEqual(has_copy, point == "copy made")
                lug, told = self.open_recording_warnings()
                self.assertFalse(os.path.exists(leftover))
                self.assertEqual(lug.compaction_leftovers_removed, [leftover])
                self.assertEqual(told, [])
                self.assertEqual(dict(lug.secrets), {"s": "v"})
                lug.close()

    def test_compacting_removes_it_too_and_an_open_that_changes_nothing_does_not(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        lug, _told = self.open_recording_warnings(update_rollback_detector=False)
        self.assertTrue(os.path.exists(leftover))
        self.assertTrue(lug.compact(force=True)["compacted"])
        self.assertEqual(leftover_dirs(self.dir), [])

    def test_a_journal_in_it_goes_too(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        with open(os.path.join(leftover, os.path.basename(self.path) + "-journal"), "wb") as handle:
            handle.write(b"half")
        self.open_recording_warnings()
        self.assertFalse(os.path.exists(leftover))

    def test_one_that_is_in_use_is_left_alone(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        with open(os.path.join(leftover, L._COMPACT_RECORD_NAME), "rb") as handle:
            portalocker.lock(handle, portalocker.LOCK_EX | portalocker.LOCK_NB)
            lug, told = self.open_recording_warnings()
            self.assertEqual((lug.compaction_leftovers_removed, lug.compaction_leftovers_kept, told), ([], [], []))
            self.assertEqual(len(os.listdir(leftover)), 2)
            lug.close()

    def test_one_with_something_else_in_it_is_kept(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        with open(os.path.join(leftover, "notes.txt"), "w") as handle:
            handle.write("mine")
        self.assert_kept(leftover, "files that compaction does not make")

    def test_a_copy_of_the_directory_is_kept(self):
        """What a synced folder or a hand-made copy shows is not the directory the compaction made."""
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        elsewhere = os.path.join(self.dir, "aside")
        shutil.copytree(leftover, elsewhere)
        shutil.rmtree(leftover)
        os.mkdir(os.path.join(self.dir, "taking-the-inode"))
        shutil.copytree(elsewhere, leftover)
        record = os.path.join(leftover, L._COMPACT_RECORD_NAME)
        self.assertTrue(os.path.exists(record))
        self.assert_kept(leftover, "not the very directory")
        renamed = leftover + " (conflicted copy)"
        os.rename(leftover, renamed)
        self.assert_kept(renamed, "not the very directory")

    def test_one_of_another_machine_is_kept(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        with unittest.mock.patch.object(L.platform, "node", return_value="some-other-host"):
            self.assert_kept(leftover, "another machine")

    def test_one_newer_than_the_luggage_is_kept(self):
        self.luggage_to_compact()
        older = self.path + ".older"
        shutil.copy(self.path, older)
        lug = self.open()
        lug.secrets["only in the newer"] = "x"
        lug.close()
        leftover = self.kill_a_compaction()
        shutil.copy(older, self.path)       # put back from an older backup
        with unittest.mock.patch.object(Luggage, "_check_rollback_detector_at_open"):
            self.assert_kept(leftover, "newer than the Luggage")

    def test_one_of_another_luggage_at_the_same_path_is_kept(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        os.remove(self.path)
        self.new().close()
        self.assert_kept(leftover, "not one this Luggage wrote")

    def test_one_without_a_record_is_kept(self):
        self.luggage_to_compact()
        leftover = os.path.join(self.dir, ".cryptoluggage-compact-earlier")
        os.mkdir(leftover)
        shutil.copy(self.path, leftover)
        self.assert_kept(leftover, "nothing in it says what made it")

    def test_what_has_nothing_to_do_with_this_luggage_is_not_touched_or_reported(self):
        self.luggage_to_compact()
        leftover = self.kill_a_compaction()
        other_path = os.path.join(self.dir, "other.lug")
        other = Luggage.create_new(other_path, OTHER_PASSWORD, **KDF)
        other.close()
        empty = os.path.join(self.dir, ".cryptoluggage-compact-empty")
        os.mkdir(empty)
        linked = os.path.join(self.dir, ".cryptoluggage-compact-linked")
        os.symlink(leftover, linked)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with Luggage(other_path, OTHER_PASSWORD) as other:
                self.assertEqual((other.compaction_leftovers_removed, other.compaction_leftovers_kept), ([], []))
        self.assertEqual([w for w in caught if "was left behind" in str(w.message)], [])
        self.assertEqual(len(os.listdir(leftover)), 2)
        lug, _told = self.open_recording_warnings()
        self.assertEqual(lug.compaction_leftovers_removed, [leftover])
        self.assertTrue(os.path.islink(linked))
        self.assertTrue(os.path.isdir(empty))


if __name__ == "__main__":
    unittest.main()
