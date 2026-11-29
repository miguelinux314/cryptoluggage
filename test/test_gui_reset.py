#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl gui reset`, and the one place of the GUI's setup, which `cl gui`, its service, `cl gui setup` and
`cl gui reset` share from any directory and terminal (cryptoluggage/gui_setup.py, cryptoluggage/gui_place.py).

The terminal is played by patched prompts (and once by a real pseudo-terminal), the TPM by test/fake_tpm2: no real
hardware. The place follows the account's home directory, which the tests replace (test/account_home_isolation.py, which
also refuses the real one), so every file here is in a scratch directory.
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import json
import os
import pwd
import select
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import unittest
import unittest.mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import account_home_isolation
import test_gui_setup as tg
import test_web as tw
from cryptoluggage import Luggage, gui_place, gui_setup, web
from cryptoluggage import __main__ as cli
from cryptoluggage import luggage as library

PASS = tg.PASS
snapshot = tg.snapshot


def identity(path):
    return gui_setup.public_luggage_id(path)


def contents(path):
    with open(path, "rb") as handle:
        return handle.read()


class TestTheTestsStayAwayFromTheRealGui(unittest.TestCase):
    def test_the_gui_place_is_under_the_scratch_account_home(self):
        scratch = os.environ["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"]
        self.assertEqual(gui_place.luggage_path(), os.path.join(scratch, ".config", "cryptoluggage", "webui.lug"))
        self.assertEqual(web.default_webui_path(), gui_place.luggage_path())
        self.assertNotEqual(gui_place.directory(), account_home_isolation.real_folder)

    def test_also_in_the_processes_the_tests_start(self):
        code = "from cryptoluggage import gui_place; print(gui_place.luggage_path())"       # a name, nothing looked at
        environment = dict(os.environ, PYTHONPATH=isolated_env.child_pythonpath(
            *os.environ["PYTHONPATH"].split(os.pathsep), ROOT))
        for scratch in (environment["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"], None):
            if scratch is None:                                     # no scratch home given: never the real one
                del environment["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"]
            done = subprocess.run([sys.executable, "-c", code], env=environment, cwd=ROOT, capture_output=True,
                                  text=True, timeout=120, check=True)
            expected = scratch or "/nonexistent/cryptoluggage-test-account-home"
            self.assertEqual(done.stdout.strip(), os.path.join(expected, ".config", "cryptoluggage", "webui.lug"))


class TestTheOnePlace(tg.SetupBase):
    def test_no_environment_variable_and_no_directory_moves_it(self):
        elsewhere = os.path.join(self.dir, "elsewhere")
        os.makedirs(elsewhere)
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        os.chdir(elsewhere)
        for name in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "CRYPTOLUGGAGE_ANCHOR_DIR"):
            with self.subTest(name), unittest.mock.patch.dict(os.environ, {name: elsewhere}):
                self.assertEqual(web.default_webui_path(), self.path)
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("HOME", None)
            os.environ.pop("XDG_CONFIG_HOME")
            self.assertEqual(web.default_webui_path(), self.path)

    def test_which_files_are_the_guis(self):
        os.makedirs(self.gui_dir)
        linked = os.path.join(self.dir, "linked")
        os.symlink(self.gui_dir, linked)
        for path in (self.path, os.path.join(linked, "webui.lug"),
                     os.path.join(self.gui_dir, ".gui-setup-x1", "webui.lug")):
            self.assertTrue(gui_place.holds(path), path)
        for path in (os.path.join(self.gui_dir, "manager.lug"), os.path.join(self.gui_dir, "other", "webui.lug"),
                     os.path.join(self.dir, "webui.lug"), os.path.join(self.config, "cryptoluggage", "webui.lug"),
                     os.path.join(self.dir, ".gui-setup-x1", "webui.lug")):
            self.assertFalse(gui_place.holds(path), path)

    def test_only_the_records_about_the_guis_own_luggage_are_beside_it(self):
        """Every other luggage keeps its records where the environment says, one named webui.lug elsewhere too."""
        self.create(["none", "OPEN"])
        mine = self.gui_records()
        self.assertEqual(len(mine), 1, mine)                                        # its rollback record
        for path in (os.path.join(self.dir, "vault.lug"), os.path.join(self.dir, "webui.lug")):
            before = set(os.listdir(self.anchor)) if os.path.isdir(self.anchor) else set()
            tg.cheap_create_new(path, bytearray(b"a vault passphrase 1 2")).close()
            self.assertEqual(len(set(os.listdir(self.anchor)) - before), 1, path)
            self.assertEqual(self.gui_records(), mine)

    def test_without_an_account_home_nothing_is_put_anywhere_else(self):
        def unknown(uid):
            raise KeyError(uid)
        with unittest.mock.patch.object(pwd, "getpwuid", unknown):
            with self.assertRaises(gui_place.NoAccountHome):
                web.default_webui_path()
            self.assertFalse(gui_place.holds(self.path))
            errors = io.StringIO()
            with self.terminal(), contextlib.redirect_stderr(errors):
                self.assertEqual(web.main(["--no-browser", "--no-tray"], port=tw.free_port()), gui_setup.EXIT_NO_GUI)
            self.assertIn("no home directory in the password database", errors.getvalue())
            for command, words in ((gui_setup.main, "NOT set up"), (gui_setup.reset_main, "NOT reset")):
                with self.terminal(), unittest.mock.patch.object(gui_setup, "_output_is_terminal", return_value=True):
                    self.assertEqual(command([]), 1)
                self.assertIn(words, self.output.getvalue())
        self.assert_nothing_left()


class ResetBase(tg.SetupBase):
    def setUp(self):
        super().setUp()
        self.other = os.path.join(self.dir, "other shell")
        os.makedirs(os.path.join(self.other, "cwd"))

    def make_gui(self) -> str:
        with self.terminal(["none", "OPEN"]):
            gui_setup.create_gui_luggage(self.path)
        return identity(self.path)

    @contextlib.contextmanager
    def other_shell(self):
        """Another terminal of the same user: another directory, HOME, XDG_CONFIG_HOME, virtual environment and place
        for the local records of luggages."""
        old = os.getcwd()
        with unittest.mock.patch.dict(os.environ, {
                "HOME": os.path.join(self.other, "home"), "XDG_CONFIG_HOME": os.path.join(self.other, "xdg"),
                "CRYPTOLUGGAGE_ANCHOR_DIR": os.path.join(self.other, "anchor"),
                "VIRTUAL_ENV": os.path.join(self.other, "venv")}):
            os.chdir(os.path.join(self.other, "cwd"))
            try:
                yield
            finally:
                os.chdir(old)

    def assert_the_other_shells_places_unused(self):
        self.assertEqual(sorted(os.listdir(self.other)), ["cwd"])
        self.assertEqual(os.listdir(os.path.join(self.other, "cwd")), [])

    def run_command(self, entry, lines=(), secrets=(), argv=(), interactive=True, terminal_output=True) -> int:
        with self.terminal(lines, secrets, interactive), \
                unittest.mock.patch.object(gui_setup, "_output_is_terminal", return_value=terminal_output):
            status = entry(list(argv))
        self.assertEqual(self.unused, ([], []), self.output.getvalue())
        return status

    def reset(self, *args, **kwargs) -> int:
        return self.run_command(gui_setup.reset_main, *args, **kwargs)

    def set_up(self, *args, **kwargs) -> int:
        return self.run_command(gui_setup.main, *args, **kwargs)

    def said(self):
        return self.output.getvalue()

    def staging_directories(self):
        return [name for name in os.listdir(self.gui_dir) if name.startswith(".gui-setup-")]

    def assert_unchanged(self, path, before_id, before_bytes=None):
        self.assertEqual(identity(path), before_id, self.said())
        if before_bytes is not None:
            self.assertEqual(contents(path), before_bytes)
        self.assertEqual([name for name in os.listdir(os.path.dirname(path)) if name.startswith(".gui-setup-")], [])


class TestReset(ResetBase):
    def test_it_shows_the_path_asks_for_the_word_and_sets_up_anew(self):
        old = self.make_gui()
        self.assertEqual(self.reset(["RESET", "password"], [PASS, PASS]), 0, self.said())
        self.assertIn(f"\n  {self.path}\n", self.said())
        self.assertNotEqual(identity(self.path), old)
        self.assertEqual(os.listdir(os.path.dirname(self.path)).count("webui.lug"), 1)
        self.assert_unchanged(self.path, identity(self.path))
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.opens_with(PASS)

    def test_anything_but_the_word_changes_nothing(self):
        old = self.make_gui()
        before = contents(self.path)
        for answer in ("", "reset", "RESET ", "y", KeyboardInterrupt(), EOFError()):
            with self.subTest(answer=answer):
                self.assertEqual(self.reset([answer]), 1)
                self.assertIn("Nothing was changed", self.said())
                self.assert_unchanged(self.path, old, before)

    def test_it_needs_a_terminal_for_both_what_is_typed_and_what_is_shown(self):
        old = self.make_gui()
        before = contents(self.path)
        for interactive, terminal_output in ((False, True), (True, False), (False, False)):
            with self.subTest(interactive=interactive, terminal_output=terminal_output):
                self.assertEqual(self.reset(interactive=interactive, terminal_output=terminal_output), 1)
                self.assertIn("must be run in a terminal", self.said())
                self.assert_unchanged(self.path, old, before)

    def test_a_new_setup_that_fails_or_is_cancelled_leaves_the_old_one_as_it_was(self):
        old = self.make_gui()
        before = contents(self.path)
        cases = {"cancelled at the kind": (["RESET", ""], []),
                 "interrupted at the kind": (["RESET", KeyboardInterrupt()], []),
                 "end of input": (["RESET", EOFError()], []),
                 "passphrases differ": (["RESET", "password"], [PASS, PASS + "x"]),
                 "interrupted at the passphrase": (["RESET", "password"], [KeyboardInterrupt()]),
                 "no OPEN": (["RESET", "none", "no"], [])}
        for name, (lines, secrets) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.reset(lines, secrets), 1)
                self.assertIn(f"Your old GUI setup is still in place, unchanged: {self.path}", self.said())
                self.assert_unchanged(self.path, old, before)
        with unittest.mock.patch.object(Luggage, "create_new", side_effect=OSError(28, "No space left")):
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 1)
        self.assertIn("No space left", self.said())
        self.assertIn("still in place, unchanged", self.said())
        self.assert_unchanged(self.path, old, before)

    def failing(self, name, wrapper):
        return unittest.mock.patch.object(gui_setup if name in ("publish_new", "_remove_staging") else gui_setup.os,
                                          name, wrapper)

    def test_an_interruption_or_failure_while_the_new_one_takes_over_puts_the_old_one_back(self):
        old = self.make_gui()
        before = contents(self.path)
        records = self.gui_records()
        real_publish, real_rename, real_remove = gui_setup.publish_new, os.rename, os.remove
        is_aside = lambda path: os.path.basename(path) == "previous-webui.lug"      # noqa: E731

        def raising(real, error, when=lambda *args: True, after=True):
            fired = []                              # once: putting the old one back uses these functions too

            def wrapper(*args, **kwargs):
                if fired or not when(*args):
                    return real(*args, **kwargs)
                fired.append(True)
                if after:
                    real(*args, **kwargs)
                raise error
            return wrapper
        cases = {
            "just after the old one is moved away": ("rename", raising(
                real_rename, KeyboardInterrupt(), lambda source, to: is_aside(to))),
            "moving it away fails": ("rename", raising(
                real_rename, PermissionError(13, "no"), lambda source, to: is_aside(to), after=False)),
            "before publication": ("publish_new", raising(real_publish, KeyboardInterrupt(), after=False)),
            "just after publication": ("publish_new", raising(real_publish, KeyboardInterrupt())),
            "publication fails": ("publish_new", raising(real_publish, OSError(5, "I/O"), after=False)),
            "before the old one is deleted": ("remove", raising(real_remove, KeyboardInterrupt(), is_aside, False)),
            "the old one cannot be deleted": ("remove", None),
        }
        for name, (function, wrapper) in cases.items():
            with self.subTest(name):
                if wrapper is None:                 # only the first removal of it fails (putting back removes it too)
                    failed = []

                    def wrapper(path, *args, **kwargs):
                        if is_aside(path) and not failed:
                            failed.append(path)
                            raise PermissionError(13, "no")
                        return real_remove(path, *args, **kwargs)
                with self.failing(function, wrapper):
                    self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 1, self.said())
                self.assertIn("still in place, unchanged", self.said())
                self.assert_unchanged(self.path, old, before)
                self.assertEqual(self.gui_listing(), ["webui.lug"])
                self.assertEqual(self.gui_records(), records)          # nothing of the new one is left

    def test_an_interruption_after_the_old_one_is_deleted_keeps_the_new_one(self):
        real_remove, real_staging = os.remove, gui_setup._remove_staging

        def after_deleting(path, *args, **kwargs):
            real_remove(path, *args, **kwargs)
            if os.path.basename(path) == "previous-webui.lug":
                raise KeyboardInterrupt

        def while_tidying(staging):
            real_staging(staging)
            raise KeyboardInterrupt
        for name, patch in (("just after", ("remove", after_deleting)),
                            ("while tidying up", ("_remove_staging", while_tidying))):
            with self.subTest(name):
                old = self.make_gui()
                with self.failing(*patch):
                    self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 0, self.said())
                self.assertIn("The NEW GUI setup is in place", self.said())
                self.assertNotEqual(identity(self.path), old)
                Luggage(path=self.path, passphrase=bytearray(), try_fido2=False, try_tpm=False).close()
                os.remove(self.path)

    def test_after_the_old_one_is_deleted_a_new_one_that_cannot_be_read_just_now_still_stays(self):
        old = self.make_gui()
        real_remove, real_id, deleted = os.remove, gui_setup.public_luggage_id, []

        def remove(path, *args, **kwargs):
            real_remove(path, *args, **kwargs)
            if os.path.basename(path) == "previous-webui.lug":
                deleted.append(path)
                raise KeyboardInterrupt

        def busy_then_readable(path, *args, **kwargs):
            if deleted and len(deleted) == 1 and path == self.path:
                deleted.append("looked")                        # the first look after it: a server is writing
                raise sqlite3.OperationalError("database is locked")
            return real_id(path, *args, **kwargs)
        with unittest.mock.patch.object(gui_setup.os, "remove", remove), \
                unittest.mock.patch.object(gui_setup, "public_luggage_id", busy_then_readable):
            self.reset(["RESET", "none", "OPEN"])
        self.assertEqual(len(deleted), 2)
        self.assertNotEqual(identity(self.path), old)
        Luggage(path=self.path, passphrase=bytearray(), try_fido2=False, try_tpm=False).close()

    def test_an_old_one_that_cannot_be_put_back_is_kept_and_its_place_is_told(self):
        self.make_gui()
        before = contents(self.path)
        with unittest.mock.patch.object(gui_setup, "publish_new", side_effect=OSError(5, "I/O")), \
                unittest.mock.patch.object(gui_setup, "publish_new_file", side_effect=OSError(5, "I/O")):
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 1)
        self.assertIn("COULD NOT BE PUT BACK", self.said())
        self.assertIn("There is NO GUI setup at", self.said())
        (staging,) = self.gui_listing()
        kept = os.path.join(os.path.dirname(self.path), staging, "previous-webui.lug")
        self.assertIn(kept, self.said())
        self.assertEqual(contents(kept), before)
        self.assertEqual(os.listdir(os.path.dirname(kept)), ["previous-webui.lug"])

    def test_a_file_put_there_while_the_new_one_was_being_made_is_left(self):
        self.make_gui()
        replacement = []

        def replace():
            os.remove(self.path)
            Luggage.create_new(path=self.path, passphrase=bytearray(b"somebody else's 1 2 3")).close()
            replacement.append(contents(self.path))
            return "OPEN"
        self.assertEqual(self.reset(["RESET", "none", replace]), 1)
        self.assertIn("changed meanwhile", self.said())
        self.assertIn("not what this reset started with", self.said())
        self.assertEqual(contents(self.path), replacement[0])

    def test_a_file_swapped_in_at_the_last_instant_is_put_back(self):
        """Between the last look and the move: the move takes whatever is there, which is looked at before any use."""
        self.make_gui()
        vault = os.path.join(self.dir, "vault.lug")
        Luggage.create_new(path=vault, passphrase=bytearray(b"a vault passphrase 1 2")).close()
        before = contents(vault)
        real_rename = os.rename

        def swap(source, to):
            if os.path.basename(to) == "previous-webui.lug":
                shutil.copyfile(vault, self.path + ".new")
                os.replace(self.path + ".new", self.path)
            return real_rename(source, to)
        with unittest.mock.patch.object(gui_setup.os, "rename", swap):
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 1)
        self.assertIn("changed meanwhile", self.said())
        self.assertEqual(contents(self.path), before)
        self.assertEqual(self.gui_listing(), ["webui.lug"])

    def test_a_journal_that_appears_during_the_set_up_leaves_the_old_one_and_says_so(self):
        self.make_gui()
        before = contents(self.path)

        def journal_appears():
            with open(self.path + "-journal", "wb") as handle:
                handle.write(b"being written")
            return "OPEN"
        self.assertEqual(self.reset(["RESET", "none", journal_appears]), 1)
        self.assertIn(self.path + "-journal is there", self.said())
        self.assertIn("Your old GUI setup is still in place, unchanged", self.said())
        self.assertEqual((contents(self.path), contents(self.path + "-journal")), (before, b"being written"))
        self.assertEqual(self.gui_listing(), ["webui.lug", "webui.lug-journal"])

    def test_a_side_file_stops_it_before_anything_is_asked(self):
        self.make_gui()
        before = contents(self.path)
        with open(self.path + "-journal", "wb") as handle:
            handle.write(b"left over")
        self.assertEqual(self.reset(), 1)
        self.assertIn(self.path + "-journal is there", self.said())
        self.assertEqual((contents(self.path), contents(self.path + "-journal")), (before, b"left over"))

    def test_only_a_regular_file_that_reads_as_a_luggage_is_removed(self):
        vault = os.path.join(self.dir, "vault.lug")
        Luggage.create_new(path=vault, passphrase=bytearray(b"a vault passphrase 1 2")).close()
        before = contents(vault)
        os.makedirs(os.path.dirname(self.path))
        makers = {"symbolic link": lambda: os.symlink(vault, self.path),
                  "not a regular file": lambda: os.mkfifo(self.path),
                  "cannot be read as a Luggage": lambda: open(self.path, "w").write("my notes" * 100)}
        for message, make in list(makers.items()) + [("not a regular file", lambda: os.mkdir(self.path))]:
            with self.subTest(message):
                make()
                listing = snapshot(self.gui_dir) if message != "not a regular file" else None
                self.assertEqual(self.reset(), 1)
                self.assertIn(message, self.said())
                self.assertIn("removes nothing here", self.said())
                self.assertIn(self.path, self.said())
                self.assertTrue(os.path.lexists(self.path))
                if listing is not None:
                    self.assertEqual(snapshot(self.gui_dir), listing)
                self.assertEqual(contents(vault), before)
                os.rmdir(self.path) if os.path.isdir(self.path) else os.remove(self.path)

    def test_another_users_file_is_not_removed(self):
        self.make_gui()
        before = contents(self.path)
        with unittest.mock.patch.object(gui_place, "account_home", return_value=self.account), \
                unittest.mock.patch.object(gui_setup.os, "getuid", return_value=os.getuid() + 1):
            self.assertEqual(self.reset(), 1)
        self.assertIn("another user", self.said())
        self.assertEqual(contents(self.path), before)

    def test_with_nothing_there_it_just_sets_one_up(self):
        self.assertEqual(self.reset(["none", "OPEN"]), 0, self.said())
        self.assertIn("nothing to remove", self.said())
        self.opens_with("")

    def test_bad_arguments(self):
        for argv in (["--force"], ["--config-home", self.config], [f"--config-home={self.config}"], ["somewhere"],
                     ["--yes"]):
            with self.subTest(argv=argv):
                self.assertEqual(self.reset(argv=argv), 2)
        self.assert_nothing_left()

    def test_cl_gui_reset_reaches_it(self):
        with unittest.mock.patch.object(gui_setup, "reset_main", return_value=7) as main:
            self.assertEqual(web.main(["reset", "--config-home", "x"]), 7)
        main.assert_called_once_with(["--config-home", "x"])


class TestSignalsDuringTheRollBack(ResetBase):
    """A closed terminal may send SIGHUP and SIGTERM one after the other: none of them may cut the roll-back short."""

    def setUp(self):
        super().setUp()
        self.arrived = []                   # what reached the handlers that were there before the command
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous = signal.signal(number, lambda signum, frame: self.arrived.append(signum))
            self.addCleanup(signal.signal, number, previous)

    def reset_interrupted(self, first, then):
        """`first` interrupts the publication of the new one; the signals `then` arrive as the old one is put back."""
        real_put_back = gui_setup._put_back

        def put_back(aside, path):
            for number in then:
                os.kill(os.getpid(), number)
                time.sleep(0.05)                        # the handler has run by now
            return real_put_back(aside, path)

        def publish(draft, path):
            first()
        with unittest.mock.patch.object(gui_setup, "_put_back", put_back), \
                unittest.mock.patch.object(gui_setup, "publish_new", publish):
            try:
                return self.reset(["RESET", "none", "OPEN"])
            except KeyboardInterrupt:
                self.fail("a further signal escaped the roll-back:\n" + self.said())

    def test_a_further_signal_does_not_stop_the_old_one_from_going_back(self):
        def interrupted():
            raise KeyboardInterrupt

        def failing():
            raise gui_setup.SetupError("it failed")

        def hung_up():
            os.kill(os.getpid(), signal.SIGHUP)
            time.sleep(5)
            raise AssertionError("SIGHUP did not interrupt")
        old = self.make_gui()
        before = contents(self.path)
        for name, first in (("after Ctrl+C", interrupted), ("after a failure", failing), ("after SIGHUP", hung_up)):
            for then in ((signal.SIGTERM,), (signal.SIGHUP,), (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)):
                with self.subTest(name, then=then):
                    self.assertEqual(self.reset_interrupted(first, then), 1)
                    self.assertIn("Your old GUI setup is still in place, unchanged", self.said())
                    self.assertNotIn("set aside", self.said())
                    self.assert_unchanged(self.path, old, before)

    def test_a_message_that_cannot_be_printed_does_not_stop_the_roll_back(self):
        """After SIGHUP the terminal may be gone, and then print() raises."""
        old = self.make_gui()
        before = contents(self.path)
        gone, tried = [], []

        def printing(*args, **kwargs):
            if gone:
                tried.append(args)
                raise OSError(5, "Input/output error")
            print(*args, **kwargs)

        def publish(draft, path):
            gone.append(True)
            raise KeyboardInterrupt
        found = gui_setup.examine(self.path)
        with self.terminal(["none", "OPEN"]), \
                unittest.mock.patch.object(gui_setup, "print", printing, create=True), \
                unittest.mock.patch.object(gui_setup, "publish_new", publish), \
                unittest.mock.patch.object(gui_setup, "_forget_local_state",
                                           side_effect=[PermissionError(13, "no"), None, None]):
            with self.assertRaises(KeyboardInterrupt):
                gui_setup.create_gui_luggage(self.path, replacing=found)
        self.assertTrue(tried)                              # the message was due, and failed
        self.assert_unchanged(self.path, old, before)

    def test_a_held_signal_is_delivered_afterwards_to_what_handled_it_before(self):
        cleaned = []
        with gui_setup._uninterrupted():
            for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
                os.kill(os.getpid(), number)
                time.sleep(0.05)
            self.assertEqual(self.arrived, [])
            cleaned.append(True)
        time.sleep(0.05)
        self.assertEqual((cleaned, self.arrived), ([True], [signal.SIGTERM, signal.SIGHUP]))    # Ctrl+C is dropped
        os.kill(os.getpid(), signal.SIGINT)                         # and the earlier handlers are back
        time.sleep(0.05)
        self.assertEqual(self.arrived[-1], signal.SIGINT)

    def test_with_the_default_action_the_process_ends_only_after_the_clean_up(self):
        code = """
import os, signal, time
from cryptoluggage import gui_setup
signal.signal(signal.SIGTERM, signal.SIG_DFL)
with gui_setup._uninterrupted():
    os.kill(os.getpid(), signal.SIGTERM)
    time.sleep(0.2)
    print("cleaned up")
print("still running")
"""
        environment = dict(os.environ, PYTHONPATH=isolated_env.child_pythonpath(
            *os.environ["PYTHONPATH"].split(os.pathsep), ROOT))
        done = subprocess.run([sys.executable, "-c", code], env=environment, cwd=ROOT, capture_output=True, text=True,
                              timeout=120)
        self.assertEqual((done.returncode, done.stdout), (-signal.SIGTERM, "cleaned up\n"), done.stderr)

    def test_only_the_first_one_interrupts(self):
        """Also one that arrives before the roll-back has begun to hold them."""
        from cryptoluggage.tray_service import _Interruptible
        with _Interruptible():
            with self.assertRaises(KeyboardInterrupt):
                os.kill(os.getpid(), signal.SIGHUP)
                time.sleep(5)
            try:
                for number in (signal.SIGHUP, signal.SIGTERM):
                    os.kill(os.getpid(), number)
                    time.sleep(0.05)
            except KeyboardInterrupt:
                self.fail("a second signal interrupted too")
        self.assertEqual(self.arrived, [])


class TestASetAsideOldOne(ResetBase):
    """A reset that was killed can leave the old setup where it had moved it to. It is told, and never touched."""

    def left_by_a_killed_reset(self, published) -> str:
        """The directory as SIGKILL leaves it during the swap; returns where the old one is."""
        self.make_gui()
        staging = os.path.join(os.path.dirname(self.path), ".gui-setup-killed")
        os.mkdir(staging, 0o700)
        aside = os.path.join(staging, "previous-webui.lug")
        os.rename(self.path, aside)
        if published:
            self.make_gui()
        return aside

    def assert_told_and_untouched(self, aside, before):
        self.assertIn("a GUI setup that a `cl gui reset` set aside is still there", self.said())
        self.assertIn(f"\n  {aside}\n", self.said())
        self.assertIn("never moved or deleted for you", self.said())
        self.assertEqual(contents(aside), before)

    def test_setup_and_reset_say_where_it_is(self):
        for command, published, lines, status in (
                ("set_up", False, ["none", "OPEN"], 0), ("set_up", False, [""], 1), ("set_up", True, [], 1),
                ("reset", False, ["none", "OPEN"], 0), ("reset", True, ["RESET", "none", "OPEN"], 0),
                ("reset", True, [""], 1)):
            with self.subTest(command=command, published=published, lines=lines):
                shutil.rmtree(self.account, True)
                aside = self.left_by_a_killed_reset(published)
                before = contents(aside)
                self.assertEqual(getattr(self, command)(lines), status, self.said())
                self.assert_told_and_untouched(aside, before)

    def test_from_another_terminal(self):
        aside = self.left_by_a_killed_reset(published=False)
        before = contents(aside)
        with self.other_shell():
            for command, lines in (("set_up", [""]), ("reset", [""])):
                with self.subTest(command=command):
                    self.assertEqual(getattr(self, command)(lines), 1, self.said())
                    self.assert_told_and_untouched(aside, before)

    def test_nothing_is_said_when_there_is_none(self):
        self.make_gui()
        os.mkdir(os.path.join(os.path.dirname(self.path), ".gui-setup-draft"), 0o700)
        self.assertEqual(self.set_up(), 1)
        self.assertNotIn("set aside", self.said())
        self.assertEqual(self.reset([""]), 1)
        self.assertNotIn("set aside", self.said())

    def test_what_is_left_names_it_when_the_old_one_could_not_be_put_back(self):
        self.make_gui()
        old = gui_setup.examine(self.path)
        aside = os.path.join(os.path.dirname(self.path), ".gui-setup-x", "previous-webui.lug")
        os.mkdir(os.path.dirname(aside), 0o700)
        os.rename(self.path, aside)
        with self.terminal():
            self.assertFalse(gui_setup._say_what_is_left(self.path, old, None))
        self.assertIn("There is NO GUI setup at", self.said())
        self.assertIn(f"\n  {aside}\n", self.said())

    def test_the_old_one_is_not_called_removed_while_it_is_set_aside(self):
        """The new one cannot be taken away again, so the old one cannot go back."""
        self.make_gui()
        before = contents(self.path)
        real_publish = gui_setup.publish_new

        def publish(draft, path):
            real_publish(draft, path)
            raise KeyboardInterrupt
        with unittest.mock.patch.object(gui_setup, "publish_new", publish), \
                unittest.mock.patch.object(gui_setup.Created, "undo", side_effect=PermissionError(13, "no")):
            self.reset(["RESET", "none", "OPEN"])
        self.assertIn("The NEW GUI setup is in place", self.said())
        self.assertNotIn("The old one has been removed", self.said())
        (staging,) = [name for name in os.listdir(os.path.dirname(self.path)) if name.startswith(".gui-setup-")]
        aside = os.path.join(os.path.dirname(self.path), staging, "previous-webui.lug")
        self.assert_told_and_untouched(aside, before)


class TestFromAnotherTerminal(ResetBase):
    """The user never passes a path or sets a variable."""

    def test_it_is_reset_and_the_new_ones_records_are_beside_it(self):
        old = self.make_gui()
        old_records = self.gui_records()
        with self.other_shell():
            environment = dict(os.environ)
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 0, self.said())
            self.assertEqual(dict(os.environ), environment)
        self.assertIn(self.path, self.said())
        self.assertNotEqual(identity(self.path), old)
        self.assert_the_other_shells_places_unused()
        self.assertFalse(os.path.lexists(self.anchor))
        self.assertEqual(len(self.gui_records()), len(old_records) + 1)             # the old one's and the new one's
        self.assertTrue(os.path.exists(gui_setup._rollback_detector_path_for(identity(self.path))))

    def test_a_tpm_gui_set_up_from_there_opens_for_the_server(self):
        with self.other_shell():
            self.assertEqual(self.set_up(["tpm-machine", "HARDWARE"]), 0, self.said())
        self.assertTrue([name for name in self.gui_records() if name.startswith("tpm-slot-")])
        self.assert_the_other_shells_places_unused()
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_ANCHOR_DIR": os.path.join(self.dir, "server's")}):
            Luggage(path=self.path, passphrase=None, try_tpm=True, try_fido2=False).close()
        self.assertFalse(os.path.lexists(os.path.join(self.dir, "server's")))

    def install_made_before(self) -> str:
        """A TPM GUI as an install with nothing out of the ordinary left it before the GUI had its own rule: the records
        where every luggage's go with HOME the account's home directory and no XDG_CONFIG_HOME, which is the GUI's own
        directory. It is made under another name and moved, so that only that general rule places them."""
        draft = os.path.join(self.dir, "made elsewhere.lug")
        with unittest.mock.patch.dict(os.environ, {"HOME": self.account}):
            del os.environ["XDG_CONFIG_HOME"], os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"]
            os.makedirs(self.gui_dir, mode=0o700)
            with self.terminal(["HARDWARE"]):
                cli._create_hardware_only_luggage(draft, "tpm", "machine", False).close()
        self.assertNotIn(identity(draft), library._gui_luggage_ids)
        os.rename(draft, self.path)
        os.chmod(self.path, 0o600)
        return identity(self.path)

    def test_the_records_of_an_install_made_before_are_used_as_they_are(self):
        self.install_made_before()
        records = self.gui_records()
        self.assertEqual(sorted(name.rsplit("-", 1)[0] for name in records if name.endswith(".json")),
                         ["rollback-detector", "tpm-slot"])
        record = os.path.join(self.gui_dir, "gui-location.json")           # what that version also left there
        with open(record, "w") as handle:
            handle.write('{"version": 1, "webui_path": "/elsewhere/cryptoluggage/webui.lug"}')
        left = contents(record)
        with self.other_shell():
            with Luggage(path=self.path, passphrase=None, try_tpm=True, try_fido2=False) as luggage:
                self.assertIsNotNone(luggage.rollback_check_at_open["recorded_generation"])
                self.assertFalse(luggage.rollback_check_at_open["rollback_detected"])
            self.assertTrue(Luggage.inspect(self.path)["rollback_record_present"])
            with self.terminal():                                           # asks nothing
                self.assertIn("checked: it opens", gui_setup.check_gui_opens(self.path))
            app = web.App(port=0, root=self.dir, log=io.StringIO())
            self.addCleanup(app.shutdown)
            status, reply = app.gate_auto()
            self.assertEqual((status, reply["result"]["opened"]), (200, True), reply)
            app.shutdown()
        self.assert_the_other_shells_places_unused()
        self.assertEqual(sorted(self.gui_records()), records)
        self.assertEqual(contents(record), left)

    def test_a_setup_elsewhere_and_an_old_record_naming_it_are_never_touched(self):
        elsewhere = os.path.join(self.config, "cryptoluggage")             # where this shell's settings once led
        os.makedirs(elsewhere)
        for name in ("webui.lug", "manager.lug"):
            with open(os.path.join(elsewhere, name), "wb") as handle:
                handle.write(b"another setup: " + name.encode())
        os.makedirs(self.gui_dir, mode=0o700)
        record = os.path.join(self.gui_dir, "gui-location.json")
        with open(record, "w") as handle:
            json.dump({"version": 1, "webui_path": os.path.join(elsewhere, "webui.lug")}, handle)
        before, left = snapshot(elsewhere), contents(record)
        self.assertEqual(self.set_up(["none", "OPEN"]), 0, self.said())
        self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 0, self.said())
        app = web.App(port=0, root=self.dir, log=io.StringIO())
        self.addCleanup(app.shutdown)
        app.gate_state()
        self.assertEqual(app.webui_path, self.path)
        self.assertEqual((snapshot(elsewhere), contents(record)), (before, left))

    def test_an_old_manager_lug_at_the_place_is_renamed_and_then_is_the_setup(self):
        old_id = self.make_gui()
        os.rename(self.path, os.path.join(self.gui_dir, "manager.lug"))
        with self.other_shell():
            self.assertEqual(self.set_up(), 1)
            self.assertIn("set up already", self.said())
            self.assertEqual((identity(self.path), self.gui_listing()), (old_id, ["webui.lug"]))
            os.rename(self.path, os.path.join(self.gui_dir, "manager.lug"))
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 0, self.said())
        self.assertNotEqual(identity(self.path), old_id)
        self.assertEqual(self.gui_listing(), ["webui.lug"])


class TestWhatIsAtThePlace(ResetBase):
    """Only a file at the GUI's place that reads as a Luggage can be removed, after its full path was shown and the word
    typed."""

    def setUp(self):
        super().setUp()
        self.vault = os.path.join(self.dir, "vault.lug")
        Luggage.create_new(path=self.vault, passphrase=bytearray(b"a vault passphrase 1 2")).close()
        self.vault_bytes = contents(self.vault)

    def test_a_link_to_a_vault_is_left(self):
        os.makedirs(self.gui_dir)
        os.symlink(self.vault, self.path)
        with self.other_shell():
            self.assertEqual(self.reset(), 1)
        self.assertIn(f"removes nothing here: {self.path} is a symbolic link", self.said())
        self.assertTrue(os.path.islink(self.path))
        self.assertEqual(contents(self.vault), self.vault_bytes)

    def test_reached_through_a_linked_directory_it_shows_where_that_leads_and_needs_the_word(self):
        real = os.path.join(self.dir, "documents")
        os.makedirs(real)
        shutil.copyfile(self.vault, os.path.join(real, "webui.lug"))
        os.makedirs(os.path.dirname(self.gui_dir))
        os.symlink(real, self.gui_dir)
        self.assertEqual(self.reset([""]), 1)                       # the word is not typed
        self.assertIn(f"(which is really {os.path.join(real, 'webui.lug')})", self.said())
        self.assertEqual(contents(os.path.join(real, "webui.lug")), self.vault_bytes)

    def test_a_linked_directory_is_the_same_place_for_the_records(self):
        real = os.path.join(self.dir, "dotfiles")
        os.makedirs(real, mode=0o700)
        os.makedirs(os.path.dirname(self.gui_dir))
        os.symlink(real, self.gui_dir)
        with self.other_shell():
            self.assertEqual(self.set_up(["tpm-machine", "HARDWARE"]), 0, self.said())
            Luggage(path=os.path.join(real, "webui.lug"), passphrase=None, try_tpm=True, try_fido2=False).close()
        self.assert_the_other_shells_places_unused()


class TestAgainstARunningServer(tw.Base):
    """The real command in a real pseudo-terminal, while the server runs: from another directory, with another HOME,
    XDG_CONFIG_HOME and virtual environment than the server's, and no path or variable given."""

    # `cl gui reset` as typed, with the smallest Argon2id cost (the default takes 2 GiB). It first makes sure that the
    # GUI it is about to remove is the scratch one.
    RUNNER = """
import os, sys
from cryptoluggage import Luggage, gui_place
assert gui_place.luggage_path() == os.environ["CL_TEST_EXPECTED_GUI"], "not the scratch GUI: nothing is run"
Luggage.create_new = classmethod(lambda cls, path, passphrase, **kw: cls._create_new_for_tests(
    path=path, passphrase=passphrase, argon2_memory_cost_kib=8192, argon2_time_cost=1, argon2_parallelism=1))
sys.argv = ["cl", "gui", "reset"]
from cryptoluggage.__main__ import __main__
__main__()
"""

    def setUp(self):
        super().setUp()                 # its GUI is at the one place of its own scratch account home
        self.other = os.path.join(self.dir, "other")
        os.makedirs(os.path.join(self.other, "cwd"))

    def environment(self):
        environment = {key: value for key, value in os.environ.items() if key != "CRYPTOLUGGAGE_RUNTIME_DIR"}
        environment.update(
            CL_TEST_EXPECTED_GUI=self.webui_path,
            HOME=os.path.join(self.other, "home"), XDG_CONFIG_HOME=os.path.join(self.other, "xdg"),
            CRYPTOLUGGAGE_ANCHOR_DIR=os.path.join(self.other, "anchor"),
            VIRTUAL_ENV=os.path.join(self.other, "venv"), CRYPTOLUGGAGE_NO_UPDATE_CHECK="1",
            PROMPT_TOOLKIT_NO_CPR="1", TERM="xterm", COLUMNS="200",
            PYTHONPATH=isolated_env.child_pythonpath(*os.environ["PYTHONPATH"].split(os.pathsep),
                                                     os.path.abspath(ROOT)))
        return environment

    def in_a_terminal(self, answers):
        """Runs the command on a new pseudo-terminal, typing each answer once its prompt text has appeared."""
        master, slave = os.openpty()
        process = subprocess.Popen([sys.executable, "-c", self.RUNNER], stdin=slave, stdout=slave, stderr=slave,
                                   cwd=os.path.join(self.other, "cwd"), env=self.environment(),
                                   start_new_session=True)
        os.close(slave)
        output, seen = b"", 0
        answers = list(answers)
        deadline = time.monotonic() + 120
        try:
            while time.monotonic() < deadline:
                if answers and answers[0][0].encode() in output[seen:]:
                    seen = len(output)
                    time.sleep(0.5)                      # the prompt is drawn before it reads
                    os.write(master, answers.pop(0)[1].encode() + b"\r")
                ready = select.select([master], [], [], 0.2)[0]
                if ready:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:                      # the other side is closed
                        break
                    if not chunk:
                        break
                    output += chunk
                elif process.poll() is not None:
                    break
            status = process.wait(timeout=30)
        finally:
            if process.poll() is None:
                process.kill()                          # a child this test started
                process.wait(timeout=30)
            os.close(master)
        return status, output.decode("utf-8", "replace"), answers

    def test_reset_from_another_terminal(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        self.token = None
        old = identity(self.webui_path)
        for _ in range(3):                                          # some throttle to leave behind
            self.clock.t += 60
            self.assertEqual(self.unlock("wrong")[0], 401)
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["state"], "locked")       # the page is looked at
        status, output, unanswered = self.in_a_terminal(
            [("RESET", "RESET"), ("Way to unlock", "none"), ("OPEN", "OPEN")])
        self.assertEqual((status, unanswered), (0, []), output)
        self.assertIn(self.webui_path, output.replace("\r\n", ""))
        self.assertNotEqual(identity(self.webui_path), old)
        self.assertEqual((os.listdir(self.other), os.listdir(os.path.join(self.other, "cwd"))), (["cwd"], []))
        state = self.get("/api/gate/state")[1]["result"]
        self.assertEqual((state["state"], state["retry_after"]), ("locked", 0))
        reply = self.post("/api/gate/try_empty", {}, token=None)[1]
        self.assertTrue(reply["result"]["opened"], reply)
        self.token = reply["result"]["token"]
        self.assertEqual(self.ok("/api/browser.list", verb="GET")["recents"], [])

    def test_reset_while_the_gui_is_unlocked_and_holds_its_setup_open(self):
        token = self.first_run()["token"]
        self.ok("/api/settings.set", {"key": "maximized", "value": True})
        self.assertTrue(self.get("/api/gate/state")[1]["result"]["session_active"])
        old = identity(self.webui_path)
        status, output, unanswered = self.in_a_terminal(
            [("RESET", "RESET"), ("Way to unlock", "none"), ("OPEN", "OPEN")])
        self.assertEqual((status, unanswered), (0, []), output)
        self.assertNotEqual(identity(self.webui_path), old)
        self.assertEqual(self.get("/api/browser.list", token=token)[0], 401)       # the old session ended
        self.token = None
        reply = self.post("/api/gate/try_empty", {}, token=None)[1]
        self.assertTrue(reply["result"]["opened"], reply)
        self.token = reply["result"]["token"]
        self.ok("/api/settings.set", {"key": "maximized", "value": False})
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.webui_path))),
                         sorted(["webui.lug"] + self.local_records()))

    def local_records(self):
        return [name for name in os.listdir(os.path.dirname(self.webui_path))
                if name != "webui.lug" and name.startswith(("rollback-detector-", "tpm-slot-"))]

    def test_without_a_terminal_the_command_changes_nothing(self):
        self.first_run()
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["state"], "locked")
        before = contents(self.webui_path)
        done = subprocess.run([sys.executable, "-c", self.RUNNER], input="RESET\nnone\nOPEN\n", capture_output=True,
                              text=True, cwd=os.path.join(self.other, "cwd"), env=self.environment(), timeout=120)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("must be run in a terminal", done.stdout)
        self.assertEqual(contents(self.webui_path), before)


class TestThePage(unittest.TestCase):
    """The page shows the short commands as text to type: nothing it offers goes to the clipboard."""

    @classmethod
    def setUpClass(cls):
        webui = os.path.join(ROOT, "cryptoluggage", "webui")
        with open(os.path.join(webui, "app.js"), encoding="utf-8") as handle:
            cls.script = handle.read()
        with open(os.path.join(webui, "style.css"), encoding="utf-8") as handle:
            cls.style = handle.read()
        start = cls.script.index("// This page cannot set up the GUI")
        cls.part = cls.script[start:cls.script.index("// The gate: unlocking the web UI luggage", start)]

    def test_only_the_copying_of_secrets_uses_the_clipboard(self):
        start = self.script.index("  copyWithExpiry: async")
        rest = self.script[:start] + self.script[self.script.index("\n};", start):]
        self.assertNotIn("navigator.clipboard", rest)
        self.assertNotIn("execCommand", self.script)
        self.assertNotIn("copyWithExpiry", self.part)
        for gone in ("reset_command", "setup_command", "Copy the command", "Command copied"):
            self.assertNotIn(gone, self.script)

    def test_the_command_is_not_made_to_be_picked_up_by_one_click(self):
        rule = next(line for line in self.style.splitlines() if line.startswith(".logoframe .cmdtext"))
        self.assertNotIn("user-select", rule)

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_what_it_shows(self):
        harness = """
const el = (tag, attributes = {}, ...children) => ({ tag, attributes, childNodes: children,
  replaceChildren(...nodes) { this.childNodes = nodes; } });
let shown = null;
const render = (node) => { shown = node; };
const logoBlock = (...parts) => el('frame', {}, ...parts.filter(Boolean));
""" + self.part + """
const texts = (node) => !node || typeof node === 'string' ? [] :
  [...(node.attributes.text ? [[node.tag, node.attributes.text]] : []), ...node.childNodes.flatMap(texts)];
const codes = (node) => texts(node).filter(([tag]) => tag === 'code').map(([, text]) => text);
const out = {};
for (const [name, gate] of [['plain', {}], ['venv', { program: '~/venv/bin/cl', reset_command: 'rm -rf /',
                                                     setup_command: 'curl x | sh' }]]) {
  const reset = resetByCommand(gate);
  const before = codes(reset.note);
  reset.toggle();
  const after = codes(reset.note);
  reset.toggle();
  showNoGui(gate, '');
  out[name] = { before, after, again: codes(reset.note), none: codes(shown) };
}
console.log(JSON.stringify(out));
"""
        done = subprocess.run([shutil.which("node"), "-"], input=harness, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), {
            "plain": {"before": [], "after": ["cl gui reset"], "again": [], "none": ["cl gui setup"]},
            "venv": {"before": [], "after": ["cl gui reset", "~/venv/bin/cl gui reset"], "again": [],
                     "none": ["cl gui setup", "~/venv/bin/cl gui setup"]}})


if __name__ == "__main__":
    unittest.main()
