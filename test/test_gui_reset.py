#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl gui reset`, and how it and `cl gui setup` find the GUI from any directory and terminal (cryptoluggage/gui_setup.py,
cryptoluggage/gui_record.py).

The terminal is played by patched prompts (and once by a real pseudo-terminal), the TPM by test/fake_tpm2: no real
hardware. The record's place follows the account's home directory, which the tests replace
(test/account_home_isolation.py), so every file here is in a scratch directory.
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

import test_gui_setup as tg
import test_web as tw
from cryptoluggage import Luggage, gui_record, gui_setup, web

PASS = tg.PASS
snapshot = tg.snapshot


def identity(path):
    return gui_setup.public_luggage_id(path)


def contents(path):
    with open(path, "rb") as handle:
        return handle.read()


class TestTheTestsStayAwayFromTheRealRecord(unittest.TestCase):
    def test_the_record_is_under_the_scratch_account_home(self):
        scratch = os.environ["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"]
        self.assertEqual(gui_record.record_path(),
                         os.path.join(scratch, ".config", "cryptoluggage", "gui-location.json"))

    def test_also_in_the_processes_the_tests_start(self):
        code = "from cryptoluggage import gui_record; print(gui_record.record_path())"
        environment = dict(os.environ, PYTHONPATH=isolated_env.child_pythonpath(
            *os.environ["PYTHONPATH"].split(os.pathsep), ROOT))
        for scratch in (environment["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"], None):
            if scratch is None:                                     # no scratch home given: never the real one
                del environment["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"]
            done = subprocess.run([sys.executable, "-c", code], env=environment, cwd=ROOT, capture_output=True,
                                  text=True, timeout=120, check=True)
            expected = scratch or "/nonexistent/cryptoluggage-test-account-home"
            self.assertEqual(done.stdout.strip(),
                             os.path.join(expected, ".config", "cryptoluggage", "gui-location.json"))

    def test_no_environment_variable_of_the_library_moves_the_record(self):
        before = gui_record.record_path()
        with unittest.mock.patch.dict(os.environ, {"HOME": "/elsewhere", "XDG_CONFIG_HOME": "/elsewhere/x",
                                                   "CRYPTOLUGGAGE_ANCHOR_DIR": "/elsewhere/a"}):
            self.assertEqual(gui_record.record_path(), before)


class ResetBase(tg.SetupBase):
    """self.path: the GUI of "the server" (XDG_CONFIG_HOME = self.config, as SetupBase sets the environment)."""

    def setUp(self):
        super().setUp()
        self.other = os.path.join(self.dir, "other shell")
        self.other_path = os.path.join(self.other, "xdg", "cryptoluggage", "webui.lug")
        os.makedirs(os.path.join(self.other, "cwd"))

    def make_gui(self, path=None, record=True) -> str:
        path = path or self.path
        with self.terminal(["none", "OPEN"]):
            gui_setup.create_gui_luggage(path)
            if record:
                gui_setup.record_location(path, identity(path))
        return identity(path)

    def put_record(self, content):
        path = gui_record.record_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))
        os.chmod(path, 0o600)

    @contextlib.contextmanager
    def other_shell(self, anchor=None):
        """Another terminal of the same user: another directory, HOME, XDG_CONFIG_HOME and virtual environment, and
        none of the server's other settings."""
        old = os.getcwd()
        with unittest.mock.patch.dict(os.environ, {
                "HOME": os.path.join(self.other, "home"), "XDG_CONFIG_HOME": os.path.join(self.other, "xdg"),
                "VIRTUAL_ENV": os.path.join(self.other, "venv")}):
            del os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"]
            if anchor is not None:
                os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = anchor
            os.chdir(os.path.join(self.other, "cwd"))
            try:
                yield
            finally:
                os.chdir(old)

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
        self.assertEqual(gui_record.read().luggage_id, identity(self.path))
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
                self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), ["webui.lug"])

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
                self.assertEqual(gui_record.read().luggage_id, identity(self.path))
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
        (staging,) = os.listdir(os.path.dirname(self.path))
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
        self.assertEqual(os.listdir(os.path.dirname(self.path)), ["webui.lug"])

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
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), ["webui.lug", "webui.lug-journal"])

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
                listing = snapshot(self.config) if message != "not a regular file" else None
                self.assertEqual(self.reset(), 1)
                self.assertIn(message, self.said())
                self.assertIn("removes nothing here", self.said())
                self.assertIn(self.path, self.said())
                self.assertTrue(os.path.lexists(self.path))
                if listing is not None:
                    self.assertEqual(snapshot(self.config), listing)
                self.assertEqual(contents(vault), before)
                os.rmdir(self.path) if os.path.isdir(self.path) else os.remove(self.path)

    def test_another_users_file_is_not_removed(self):
        self.make_gui()
        before = contents(self.path)
        with unittest.mock.patch.object(gui_setup.os, "getuid", return_value=os.getuid() + 1), \
                unittest.mock.patch.object(gui_record, "read", return_value=None):
            self.assertEqual(self.reset(), 1)
        self.assertIn("another user", self.said())
        self.assertEqual(contents(self.path), before)

    def test_with_nothing_there_it_just_sets_one_up(self):
        self.assertEqual(self.reset(["none", "OPEN"]), 0, self.said())
        self.assertIn("nothing to remove", self.said())
        self.assertEqual(gui_record.read().webui_path, self.path)

    def test_config_home_names_the_place_and_the_record_is_not_asked(self):
        recorded = self.make_gui()
        named = self.make_gui(self.other_path, record=False)
        self.assertEqual(self.reset(["RESET", "none", "OPEN"],
                                    argv=["--config-home", os.path.join(self.other, "xdg")]), 0, self.said())
        self.assertNotEqual(identity(self.other_path), named)
        self.assertEqual(identity(self.path), recorded)

    def test_bad_arguments(self):
        for argv in (["--force"], ["--config-home"], ["--config-home="], ["somewhere"], ["--yes"]):
            with self.subTest(argv=argv):
                self.assertEqual(self.reset(argv=argv), 2)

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
                shutil.rmtree(self.config, True)
                aside = self.left_by_a_killed_reset(published)
                before = contents(aside)
                self.assertEqual(getattr(self, command)(lines), status, self.said())
                self.assert_told_and_untouched(aside, before)

    def test_from_another_terminal_and_with_config_home(self):
        aside = self.left_by_a_killed_reset(published=False)
        before = contents(aside)
        with self.other_shell():
            for command, argv in (("set_up", []), ("reset", []),
                                  ("set_up", ["--config-home", self.config]),
                                  ("reset", ["--config-home", self.config])):
                with self.subTest(command=command, argv=argv):
                    lines = [""] if not argv or command == "set_up" else ["none", ""]
                    self.assertEqual(getattr(self, command)(lines, argv=argv), 1, self.said())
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

    def test_the_recorded_gui_is_reset_with_its_own_settings(self):
        old = self.make_gui()
        with self.other_shell():
            environment = dict(os.environ)
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 0, self.said())
            self.assertEqual(dict(os.environ), environment)                       # and the shell's own are back
        self.assertIn(self.path, self.said())
        self.assertNotEqual(identity(self.path), old)
        self.assertFalse(os.path.exists(os.path.join(self.other, "xdg")))
        self.assertFalse(os.path.exists(os.path.join(self.other, "home")))
        self.assertEqual(gui_record.read(), (self.path, self.anchor, identity(self.path)))
        # the machine's record about the new luggage is where the server looks
        self.assertTrue(os.path.exists(gui_setup._rollback_detector_path_for(identity(self.path))))

    def test_the_shells_own_settings_do_not_decide_where_local_records_go(self):
        with unittest.mock.patch.dict(os.environ):
            del os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"]                            # a server with no such setting
            self.make_gui()
        shells_anchor = os.path.join(self.other, "anchor")
        with self.other_shell(anchor=shells_anchor):
            self.assertEqual(self.reset(["RESET", "none", "OPEN"]), 0, self.said())
        self.assertFalse(os.path.exists(shells_anchor))
        local = [name for name in os.listdir(os.path.dirname(self.path)) if name.startswith("rollback-detector-")]
        self.assertEqual(len(local), 2, local)                                    # the old one's and the new one's

    def test_a_tpm_gui_set_up_from_there_opens_for_the_server(self):
        with unittest.mock.patch.dict(os.environ):
            del os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"]
            self.make_gui()
        with self.other_shell():
            self.assertEqual(self.reset(["RESET", "tpm-machine", "HARDWARE"]), 0, self.said())
        with unittest.mock.patch.dict(os.environ):
            del os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"]                            # the server's environment
            Luggage(path=self.path, passphrase=None, try_tpm=True, try_fido2=False).close()

    def test_two_different_guis_are_both_shown_and_the_human_chooses(self):
        recorded, own = self.make_gui(), self.make_gui(self.other_path, record=False)
        for answer in ("", "0", "3", "yes", KeyboardInterrupt()):
            with self.subTest(answer=answer), self.other_shell():
                self.assertEqual(self.reset([answer]), 1)
                self.assertIn(self.path, self.said())
                self.assertIn(self.other_path, self.said())
                self.assertIn("two different GUI setups", self.said())
                self.assertEqual((identity(self.path), identity(self.other_path)), (recorded, own))
        with self.other_shell():
            self.assertEqual(self.reset(["2", "RESET", "none", "OPEN"]), 0, self.said())
        self.assertEqual(identity(self.path), recorded)
        self.assertNotEqual(identity(self.other_path), own)
        self.assertEqual(gui_record.read().webui_path, self.other_path)

    def test_a_record_with_no_file_any_more_makes_the_human_choose(self):
        self.make_gui()
        own = self.make_gui(self.other_path, record=False)
        os.remove(self.path)
        with self.other_shell():
            self.assertEqual(self.reset([""]), 1)
        self.assertIn("out of date", self.said())
        self.assertIn(self.path, self.said())
        self.assertIn("there is no file there", self.said())
        self.assertIn(self.other_path, self.said())
        self.assertEqual(identity(self.other_path), own)

    def test_with_no_file_anywhere_the_human_still_chooses_where(self):
        gui_setup.record_location(self.path, None)              # as the server leaves it after "Reset GUI" in the page
        os.makedirs(os.path.dirname(self.path))
        with self.other_shell():
            self.assertEqual(self.reset(["1", "none", "OPEN"]), 0, self.said())
        self.assertTrue(os.path.exists(self.path))
        self.assertFalse(os.path.exists(self.other_path))

    def test_a_replaced_file_on_record_is_pointed_out(self):
        self.make_gui()
        os.remove(self.path)
        replaced = self.make_gui(record=False)
        self.assertEqual(self.reset([""]), 1)
        self.assertIn("it has been replaced since", self.said())
        self.assertEqual(identity(self.path), replaced)
        with self.other_shell():                                    # and with a second place: the human chooses
            self.assertEqual(self.reset([""]), 1)
        self.assertIn("out of date", self.said())
        self.assertIn("not the one that was recorded", self.said())
        self.assertEqual(identity(self.path), replaced)

    def test_without_a_record_the_accounts_default_is_found_and_two_are_a_choice(self):
        account_path = os.path.join(self.account, ".config", "cryptoluggage", "webui.lug")
        old = self.make_gui(account_path, record=False)
        with self.other_shell():
            self.assertEqual(self.reset(["no"]), 1)
        self.assertIn(account_path, self.said())
        own = self.make_gui(self.other_path, record=False)
        with self.other_shell():
            self.assertEqual(self.reset([""]), 1)
        self.assertIn("no record", self.said())
        self.assertIn(account_path, self.said())
        self.assertIn(self.other_path, self.said())
        self.assertEqual((identity(account_path), identity(self.other_path)), (old, own))

    def test_a_linked_configuration_directory_is_the_same_place_and_its_real_name_is_shown(self):
        self.make_gui()
        link = os.path.join(self.dir, "link")
        os.symlink(self.config, link)
        with unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": link}):
            self.assertEqual(self.reset([""]), 1)
        self.assertNotIn("Which one", " ".join(self.asked))
        gui_setup.record_location(os.path.join(link, "cryptoluggage", "webui.lug"), identity(self.path))
        with self.other_shell():
            self.assertEqual(self.reset([""]), 1)
        self.assertIn(f"which is really {self.path}", self.said())


class TestATamperedRecord(ResetBase):
    """The record is a hint: whatever it says, only a file at a GUI's place that reads as a Luggage can be removed, after
    its full path was shown and the word typed."""

    def setUp(self):
        super().setUp()
        self.vault = os.path.join(self.dir, "vault.lug")
        Luggage.create_new(path=self.vault, passphrase=bytearray(b"a vault passphrase 1 2")).close()
        self.vault_bytes = contents(self.vault)

    def record(self, **changes):
        content = {"version": 1, "webui_path": self.path, "anchor_dir": None, "luggage_id": None}
        content.update(changes)
        self.put_record(content)

    def assert_unusable(self):
        with self.assertRaises(gui_record.RecordError):
            gui_record.read()
        old = self.make_gui(record=False)
        self.assertEqual(self.reset([""]), 1)                       # the shell's own, after the typed word only
        self.assertIn("cannot be used", self.said())
        self.assertIn(f"\n  {self.path}\n", self.said())
        self.assertEqual(identity(self.path), old)
        self.assertEqual(contents(self.vault), self.vault_bytes)

    def test_a_path_that_is_no_gui_place(self):
        for bad in (self.vault, "cryptoluggage/webui.lug", "/x/other/webui.lug", "/x/cryptoluggage/vault.lug",
                    "/x/cryptoluggage/webui.lug/..", "/x/\x1b[2Jcryptoluggage/cryptoluggage/webui.lug", 7, None, ""):
            with self.subTest(bad=bad):
                self.record(webui_path=bad)
                with self.assertRaises(gui_record.RecordError):
                    gui_record.read()
        self.record(webui_path=self.vault)
        self.assert_unusable()

    def test_other_bad_content(self):
        for content in ("", "not json", "[]", "{}", json.dumps({"version": 2}), "[" * 100000,
                        json.dumps({"version": 1, "webui_path": self.path, "anchor_dir": "relative"}),
                        json.dumps({"version": 1, "webui_path": self.path, "luggage_id": ["x"]}),
                        json.dumps({"version": 1, "webui_path": self.path, "pad": "x" * 70000})):
            with self.subTest(content=content[:60]):
                self.put_record(content)
                with self.assertRaises(gui_record.RecordError):
                    gui_record.read()

    def test_a_record_that_others_may_write_to_or_that_is_a_link(self):
        self.record()
        os.chmod(gui_record.record_path(), 0o620)
        with self.assertRaisesRegex(gui_record.RecordError, "others may write"):
            gui_record.read()
        os.remove(gui_record.record_path())
        elsewhere = os.path.join(self.dir, "elsewhere.json")
        with open(elsewhere, "w") as handle:
            json.dump({"version": 1, "webui_path": self.path}, handle)
        os.symlink(elsewhere, gui_record.record_path())
        with self.assertRaisesRegex(gui_record.RecordError, "not a regular file"):
            gui_record.read()
        # writing replaces the link, and never writes through it
        before = contents(elsewhere)
        gui_setup.record_location(self.path, None)
        self.assertEqual(contents(elsewhere), before)
        self.assertFalse(os.path.islink(gui_record.record_path()))
        self.assertEqual(stat.S_IMODE(os.stat(gui_record.record_path()).st_mode), 0o600)

    def test_a_fifo_as_the_record_does_not_block(self):
        os.makedirs(os.path.dirname(gui_record.record_path()))
        os.mkfifo(gui_record.record_path())
        self.assert_unusable()

    def test_a_gui_place_that_is_a_link_to_a_vault(self):
        planted = os.path.join(self.dir, "planted", "cryptoluggage", "webui.lug")
        os.makedirs(os.path.dirname(planted))
        os.symlink(self.vault, planted)
        self.record(webui_path=planted)
        with self.other_shell():
            self.assertEqual(self.reset(), 1)
        self.assertIn(f"removes nothing here: {planted} is a symbolic link", self.said())
        self.assertTrue(os.path.islink(planted))
        self.assertEqual(contents(self.vault), self.vault_bytes)
        own = self.make_gui(record=False)                           # and with a second one: the human chooses
        self.assertEqual(self.reset([""]), 1)
        self.assertIn("what is there is a symbolic link", self.said())
        self.assertEqual(self.reset(["1"]), 1)
        self.assertIn("removes nothing here", self.said())
        self.assertTrue(os.path.islink(planted))
        self.assertEqual((contents(self.vault), identity(self.path)), (self.vault_bytes, own))

    def test_a_gui_place_reached_through_a_linked_directory_shows_where_it_leads(self):
        real = os.path.join(self.dir, "documents")
        os.makedirs(real)
        shutil.copyfile(self.vault, os.path.join(real, "webui.lug"))
        planted = os.path.join(self.dir, "planted", "cryptoluggage")
        os.makedirs(os.path.dirname(planted))
        os.symlink(real, planted)
        self.record(webui_path=os.path.join(planted, "webui.lug"))
        with self.other_shell():
            self.assertEqual(self.reset([""]), 1)                   # the word is not typed
        self.assertIn(f"(which is really {os.path.join(real, 'webui.lug')})", self.said())
        self.assertEqual(contents(os.path.join(real, "webui.lug")), self.vault_bytes)

    def test_the_record_cannot_choose_without_the_word(self):
        other = self.make_gui(self.other_path, record=False)
        self.record(webui_path=self.other_path, luggage_id=other)
        self.assertEqual(self.reset([""]), 1)                       # the shell's default does not exist: still asks
        self.assertIn(f"\n  {self.other_path}\n", self.said())
        self.assertEqual(identity(self.other_path), other)


class TestSetUpFindsTheGui(ResetBase):
    def test_an_existing_one_elsewhere_is_named_and_reset_is_suggested(self):
        old = self.make_gui()
        with self.other_shell():
            self.assertEqual(self.set_up(), 1)
        self.assertIn(self.path, self.said())
        self.assertIn("cl gui reset", self.said())
        self.assertEqual(identity(self.path), old)
        self.assertFalse(os.path.exists(self.other_path))

    def test_two_existing_ones_are_both_named_and_nothing_is_asked(self):
        self.make_gui()
        self.make_gui(self.other_path, record=False)
        with self.other_shell():
            self.assertEqual(self.set_up(), 1)
        self.assertIn(self.path, self.said())
        self.assertIn(self.other_path, self.said())

    def test_after_the_page_reset_it_from_another_terminal_the_human_chooses_where(self):
        gui_setup.record_location(self.path, None)
        with self.other_shell():
            self.assertEqual(self.set_up([""]), 1)
            self.assertIn(self.path, self.said())
            self.assertIn(self.other_path, self.said())
            self.assertFalse(os.path.exists(self.path) or os.path.exists(self.other_path))
            self.assertEqual(self.set_up(["1", "none", "OPEN"]), 0, self.said())
        self.assertTrue(os.path.exists(self.path))
        self.assertFalse(os.path.exists(self.other_path))

    def test_where_the_record_and_the_shell_agree_nothing_is_asked(self):
        gui_setup.record_location(self.path, None)
        self.assertEqual(self.set_up(["none", "OPEN"]), 0, self.said())
        self.assertEqual(gui_record.read().luggage_id, identity(self.path))

    def test_a_record_that_cannot_be_written_is_said_and_nothing_else_fails(self):
        with unittest.mock.patch.object(gui_record.tempfile, "mkstemp", side_effect=PermissionError(13, "no")), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(self.set_up(["none", "OPEN"]), 0, self.said())
        self.assertIn("could not be put on record", errors.getvalue())
        self.assertTrue(os.path.exists(self.path))


class TestWhatTheServerPutsOnRecord(ResetBase):
    def app(self, path=None):
        app = web.App(port=0, webui_path=path or self.path, root=self.dir, log=io.StringIO())
        self.addCleanup(app.shutdown)
        return app

    def test_an_app_without_a_port_records_nothing(self):
        self.make_gui(record=False)
        self.app().gate_state()
        self.assertIsNone(gui_record.read())

    def test_a_serving_one_keeps_the_record_current(self):
        first = self.make_gui(record=False)
        app = self.app()
        app.records_location = True
        app.gate_state()
        self.assertEqual(gui_record.read(), (self.path, self.anchor, first))
        written = os.stat(gui_record.record_path()).st_ino
        app.gate_state()
        self.assertEqual(os.stat(gui_record.record_path()).st_ino, written)      # unchanged: not written again
        os.remove(self.path)
        app.gate_state()
        self.assertEqual(gui_record.read(), (self.path, self.anchor, None))
        second = self.make_gui(record=False)
        app.gate_state()
        self.assertEqual(gui_record.read().luggage_id, second)
        gui_setup.record_location(self.other_path, None)                          # another one ran meanwhile
        app.gate_state()                                                          # this one's page is looked at
        self.assertEqual(gui_record.read().webui_path, self.path)

    def test_a_record_that_cannot_be_written_is_said_once_for_each_error_not_at_every_request(self):
        self.make_gui(record=False)
        apps = [self.app(), self.app()]
        for app in apps:
            app.records_location = True

        def requests(app, error) -> int:
            """How many notes five requests print when writing the record fails with `error`."""
            def failing(**kwargs):                          # as the real one: with the new name of this draft
                raise OSError(error.errno, error.strerror, os.path.join(kwargs["dir"], os.urandom(8).hex()))
            errors = io.StringIO()
            with unittest.mock.patch.object(gui_record.tempfile, "mkstemp", failing), \
                    contextlib.redirect_stderr(errors):
                for _ in range(5):
                    app.gate_state()
            return errors.getvalue().count("could not be put on record")
        denied, full = PermissionError(13, "no"), OSError(28, "No space left")
        self.assertEqual(requests(apps[0], denied), 1)
        self.assertEqual(requests(apps[0], full), 1)
        self.assertEqual(requests(apps[0], denied), 0)
        self.assertEqual(requests(apps[1], denied), 1)              # another server says it itself

    def run_gui(self, server_error=None, interactive=False):
        class Server:
            def __init__(self, app):
                if server_error is not None:
                    raise server_error
                self.app = app

            def serve_forever(self):
                raise KeyboardInterrupt

            def server_close(self):
                pass
        with self.terminal(interactive=interactive), contextlib.redirect_stderr(io.StringIO()), \
                unittest.mock.patch.object(web, "WebServer", Server):
            return web.main(["--no-browser", "--no-tray"], port=tw.free_port())

    def test_cl_gui_records_what_it_serves(self):
        old = self.make_gui(record=False)
        self.assertEqual(self.run_gui(), 0)
        self.assertEqual(gui_record.read(), (self.path, self.anchor, old))

    def test_a_cl_gui_that_gets_no_port_records_nothing_over_the_running_ones(self):
        other = self.make_gui(self.other_path)                        # the one that is running
        self.make_gui(record=False)
        self.assertEqual(self.run_gui(OSError(98, "in use")), 1)
        self.assertEqual(gui_record.read().luggage_id, other)

    def test_a_service_with_nothing_set_up_records_where_it_looks(self):
        self.assertEqual(self.run_gui(), gui_setup.EXIT_NO_GUI)
        self.assertEqual(gui_record.read(), (self.path, self.anchor, None))

    def test_but_not_over_a_record_of_a_gui_that_is_there(self):
        other = self.make_gui(self.other_path)
        self.assertEqual(self.run_gui(), gui_setup.EXIT_NO_GUI)
        self.assertEqual(gui_record.read().luggage_id, other)


class TestAgainstARunningServer(tw.Base):
    """The real command in a real pseudo-terminal, while the server runs: from another directory, with another HOME,
    XDG_CONFIG_HOME and virtual environment than the server's, and no path or variable given."""

    # `cl gui reset` as typed, with the smallest Argon2id cost (the default takes 2 GiB)
    RUNNER = """
import sys
from cryptoluggage import Luggage
Luggage.create_new = classmethod(lambda cls, path, passphrase, **kw: cls._create_new_for_tests(
    path=path, passphrase=passphrase, argon2_memory_cost_kib=8192, argon2_time_cost=1, argon2_parallelism=1))
sys.argv = ["cl", "gui", "reset"]
from cryptoluggage.__main__ import __main__
__main__()
"""

    def setUp(self):
        account = unittest.mock.patch.dict(os.environ, {})
        account.start()
        self.addCleanup(account.stop)
        super().setUp()
        os.environ["CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"] = os.path.join(self.dir, "account")
        self.app.records_location = True
        self.other = os.path.join(self.dir, "other")
        os.makedirs(os.path.join(self.other, "cwd"))

    def environment(self):
        environment = {key: value for key, value in os.environ.items()
                       if key not in ("CRYPTOLUGGAGE_ANCHOR_DIR", "CRYPTOLUGGAGE_RUNTIME_DIR")}
        environment.update(
            HOME=os.path.join(self.other, "home"), XDG_CONFIG_HOME=os.path.join(self.other, "xdg"),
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
        self.assertFalse(os.path.exists(os.path.join(self.other, "xdg")))
        self.assertEqual(os.listdir(os.path.join(self.other, "cwd")), [])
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
