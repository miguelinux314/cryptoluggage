#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Setting up the GUI in the terminal (cryptoluggage/gui_setup.py): `cl gui setup`, the first `cl gui`, and the command
the locked page offers.

The terminal is played by patched prompts, the security key by test/fake_fido2.py and the TPM by test/fake_tpm2: no
real hardware. Every command line that is run here, by a real shell, is checked to name files of a scratch directory
only.
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import errno
import io
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import test_tpmd
import test_web as tw
from fake_fido2 import FakeCtap2Device
from cryptoluggage import Luggage, gui_setup, web
from cryptoluggage.fido2_keyslot import Fido2Factor

REAL_ACCOUNT_HOME = getattr(gui_setup, "_account_home", None)
PASS = "a gui passphrase 1 two three"
PIN = "1234"


def cheap_create_new(path, passphrase, **kwargs):
    """Luggage.create_new with the smallest Argon2id cost the library takes (the default needs 2 GiB each time the
    passphrase keyslot is made or opened; the cost is not what is tested here)."""
    return Luggage._create_new_for_tests(path=path, passphrase=passphrase,
                                         argon2_memory_cost_kib=8 * 1024, argon2_time_cost=1, argon2_parallelism=1)


def snapshot(root):
    """Everything under `root`: kind, permissions and content or link target of each entry."""
    found = {}
    for current, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(current, name)
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                content = os.readlink(path)
            elif stat.S_ISREG(info.st_mode):
                with open(path, "rb") as handle:
                    content = handle.read()
            else:
                content = None
            found[os.path.relpath(path, root)] = (stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), content)
    return found


class SetupBase(test_tpmd.FakeTpmTestCase):
    def setUp(self):
        super().setUp()
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="cl-gui-setup-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.config = os.path.join(self.dir, "con fig's")
        self.path = os.path.join(self.config, "cryptoluggage", "webui.lug")
        self.anchor = os.path.join(self.dir, "anchor")
        os.makedirs(os.path.join(self.dir, "run"), mode=0o700)
        env = unittest.mock.patch.dict(os.environ, {
            "XDG_CONFIG_HOME": self.config, "CRYPTOLUGGAGE_ANCHOR_DIR": self.anchor,
            "CRYPTOLUGGAGE_RUNTIME_DIR": os.path.join(self.dir, "run"), "CRYPTOLUGGAGE_NO_TPM": ""})
        env.start()
        self.addCleanup(env.stop)
        patch = unittest.mock.patch.object(Luggage, "create_new", side_effect=cheap_create_new)
        patch.start()
        self.addCleanup(patch.stop)
        self.device = FakeCtap2Device(product_name="Fake Key", pin=PIN)

    @contextlib.contextmanager
    def terminal(self, lines=(), secrets=(), interactive=True):
        """A user at the terminal: `lines` answer the typed prompts in order, `secrets` the hidden ones. An entry
        that is an exception is raised; one that is a function is called first and then gives the answer."""
        lines, secrets = list(lines), list(secrets)
        self.asked = []

        def answer(queue, what):
            self.asked.append(what)
            if not queue:
                raise AssertionError(f"unexpected prompt: {what!r}")
            value = queue.pop(0)
            if callable(value):
                value = value()
            if isinstance(value, BaseException):
                raise value
            return value

        def factor(interaction=None, timeout_ms=None, **kwargs):
            return Fido2Factor(device=self.device, interaction=interaction,
                               allow_low_pin_retries=kwargs.get("allow_low_pin_retries", False),
                               uv=kwargs.get("uv", "discouraged"))
        self.output = io.StringIO()
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                 side_effect=lambda text, *a, **k: answer(lines, str(text))), \
                unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                    side_effect=lambda prompt="": bytearray(answer(secrets, prompt).encode())), \
                unittest.mock.patch("cryptoluggage.__main__.Fido2Factor", side_effect=factor), \
                unittest.mock.patch("cryptoluggage.__main__._print_message_box",
                                    side_effect=lambda text, **kw: print(text)), \
                unittest.mock.patch.object(gui_setup, "is_interactive", return_value=interactive), \
                contextlib.redirect_stdout(self.output):
            yield
        self.unused = (lines, secrets)

    def create(self, lines, secrets=()):
        with self.terminal(lines, secrets):
            return gui_setup.create_gui_luggage(self.path)

    def assert_nothing_left(self):
        self.assertFalse(os.path.lexists(self.config), snapshot(self.dir))
        self.assertEqual(os.listdir(self.anchor) if os.path.isdir(self.anchor) else [], [])

    def opens_with(self, passphrase):
        Luggage(path=self.path, passphrase=bytearray(passphrase.encode()), try_fido2=False, try_tpm=False).close()

    def assert_private_and_alone(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.path)).st_mode), 0o700)
        self.assertEqual(os.listdir(os.path.dirname(self.path)), ["webui.lug"])       # no draft left over
        self.assertEqual(os.lstat(self.path).st_nlink, 1)


class TestKinds(SetupBase):
    def test_no_browser_passkey_is_offered(self):
        self.assertEqual([kind for kind, _ in gui_setup.KINDS],
                         ["password", "fido2-nopin", "fido2-pin", "tpm-machine", "tpm-os", "none"])

    def test_password(self):
        created = self.create(["password"], [PASS, PASS])
        self.assertEqual(created.path, self.path)
        self.assert_private_and_alone()
        self.opens_with(PASS)
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"passphrase": 1})
        self.assertNotIn(gui_setup.AUTOMATIC_ACCESS, self.output.getvalue())

    def test_passwords_that_differ_set_nothing_up(self):
        with self.assertRaisesRegex(gui_setup.SetupError, "do not match"):
            self.create(["password"], [PASS, PASS + "x"])
        self.assert_nothing_left()

    def test_a_choice_by_number_and_wrong_answers_are_asked_again(self):
        self.create(["9", "passkey", "6", "OPEN"])
        self.opens_with("")

    def test_every_automatic_way_says_what_it_gives_away_and_needs_its_word(self):
        for lines, secrets in ((["none", "OPEN"], []), (["password", "OPEN"], [""]),
                               (["tpm-machine", "HARDWARE"], []), (["tpm-os", "HARDWARE"], [])):
            with self.subTest(lines=lines):
                self.create(lines, secrets).undo()
                said = self.output.getvalue()
                self.assertIn(gui_setup.AUTOMATIC_ACCESS, said)
                self.assertEqual(self.unused, ([], []))                       # the word was asked for
                self.assert_nothing_left()
                with self.assertRaises(gui_setup.SetupError):
                    self.create(lines[:-1] + ["yes"], secrets)
                self.assert_nothing_left()

    def test_the_warning_states_the_access_plainly(self):
        for kind in ("none", "tpm-machine", "tpm-os"):
            text = gui_setup.gui_warning(kind)
            for words in ("Anyone who can reach the GUI's port gets in without typing", "other accounts on this machine",
                          "sandboxed apps", "read and overwrite your files as you",
                          "open luggages that need no typing"):
                self.assertIn(words, text, kind)
        for kind in ("fido2-nopin", "fido2-pin"):
            self.assertNotIn("without typing", gui_setup.gui_warning(kind))

    def test_tpm(self):
        for kind in ("tpm-machine", "tpm-os"):
            with self.subTest(kind=kind):
                created = self.create([kind, "HARDWARE"])
                self.assert_private_and_alone()
                self.assertEqual(Luggage.public_keyslot_counts(self.path), {"tpm2": 1})
                Luggage(path=self.path, passphrase=None, try_tpm=True, try_fido2=False).close()
                self.assertNotIn("data is gone", self.output.getvalue())      # the GUI's wording, not a luggage's
                created.undo()
                self.assert_nothing_left()                                    # the TPM slot's local secret too

    def test_fido2(self):
        for kind, secrets in (("fido2-nopin", [PIN]), ("fido2-pin", [PIN])):
            with self.subTest(kind=kind):
                self.device = FakeCtap2Device(product_name="Fake Key", pin=PIN)
                created = self.create([kind], secrets)
                self.assert_private_and_alone()
                self.assertEqual(Luggage.public_keyslot_counts(self.path), {"fido2": 1})
                self.assertIn("The GUI will be unlocked with this security key.", self.output.getvalue())
                self.assertNotIn("data is gone", self.output.getvalue())
                created.undo()

    def test_hardware_that_fails_leaves_nothing(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "none"}):
            with self.assertRaises(gui_setup.SetupError):
                self.create(["tpm-machine", "HARDWARE"])
        self.assert_nothing_left()

    def test_a_cancel_or_an_interrupt_leaves_nothing(self):
        with self.assertRaisesRegex(gui_setup.SetupError, "Cancelled"):
            self.create([""])
        self.assert_nothing_left()
        for lines, secrets in (([KeyboardInterrupt()], []), (["password"], [KeyboardInterrupt()]),
                               (["password"], [PASS, KeyboardInterrupt()]), (["none", KeyboardInterrupt()], [])):
            with self.subTest(lines=lines, secrets=secrets):
                with self.assertRaises(KeyboardInterrupt):
                    self.create(lines, secrets)
                self.assert_nothing_left()

    def test_an_interrupt_after_the_draft_exists_leaves_nothing(self):
        with unittest.mock.patch.object(gui_setup, "publish_new", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.create(["password"], [PASS, PASS])
        self.assert_nothing_left()

    def test_set_up_new_reports_and_does_not_raise(self):
        for answers in ([""], [KeyboardInterrupt()]):
            with self.terminal(answers):
                self.assertFalse(gui_setup.set_up_new(self.path))
            self.assertIn("NOT set up", self.output.getvalue())


class TestNothingIsOverwritten(SetupBase):
    """Whatever is at the GUI luggage's place, before the set-up or put there while it runs, stays as it is, and so
    does what a link there points at."""

    def setUp(self):
        super().setUp()
        os.makedirs(os.path.dirname(self.path), mode=0o700)
        self.victim = os.path.join(self.dir, "victim")
        with open(self.victim, "wb") as handle:
            handle.write(b"precious")

    def plants(self):
        def file():
            with open(self.path, "wb") as handle:
                handle.write(b"already here")
        return {"file": file, "empty file": lambda: open(self.path, "wb").close(),
                "directory": lambda: os.mkdir(self.path), "fifo": lambda: os.mkfifo(self.path),
                "link to a file": lambda: os.symlink(self.victim, self.path),
                "dangling link": lambda: os.symlink(os.path.join(self.dir, "not there"), self.path),
                "link to a directory": lambda: os.symlink(self.dir, self.path)}

    def clear(self):
        if os.path.isdir(self.path) and not os.path.islink(self.path):
            os.rmdir(self.path)
        elif os.path.lexists(self.path):
            os.remove(self.path)

    def place(self):
        directory = os.path.dirname(self.path)
        info = os.lstat(self.path)
        content = os.readlink(self.path) if stat.S_ISLNK(info.st_mode) else \
            open(self.path, "rb").read() if stat.S_ISREG(info.st_mode) else None
        with open(self.victim, "rb") as handle:
            self.assertEqual(handle.read(), b"precious")
        self.assertFalse(os.path.lexists(os.path.join(self.dir, "not there")))
        self.assertEqual(os.listdir(directory), ["webui.lug"])
        return (info.st_dev, info.st_ino, info.st_mode, content)

    def test_there_before(self):
        for name, plant in self.plants().items():
            with self.subTest(what=name):
                plant()
                before = self.place()
                with self.assertRaisesRegex(gui_setup.SetupError, "never overwritten"):
                    self.create([])                                   # refused before anything is asked
                self.assertEqual(self.place(), before)
                self.clear()

    def test_put_there_while_the_questions_are_asked_or_just_before_publishing(self):
        real_publish = gui_setup.publish_new
        for moment in ("asking", "publishing"):
            for name, plant in self.plants().items():
                with self.subTest(moment=moment, what=name):
                    planted = {}

                    def intrude(plant=plant):
                        plant()
                        planted["is"] = os.lstat(self.path).st_ino
                        return PASS

                    def publish(draft, path):
                        intrude()
                        real_publish(draft, path)
                    if moment == "asking":
                        with self.assertRaisesRegex(gui_setup.SetupError, "never overwritten"):
                            self.create(["password"], [PASS, intrude])
                    else:
                        # past the last look: only the publishing call itself stands in the way
                        with unittest.mock.patch.object(gui_setup, "publish_new", side_effect=publish):
                            with self.assertRaisesRegex(gui_setup.SetupError, "never overwritten"):
                                self.create(["password"], [PASS, PASS])
                    self.assertEqual(self.place()[1], planted["is"])
                    self.assertEqual(os.listdir(self.anchor), [])
                    self.clear()

    def test_without_hard_links_the_file_is_created_exclusively(self):
        no_links = unittest.mock.patch.object(gui_setup.os, "link",
                                              side_effect=OSError(errno.EPERM, "Operation not permitted"))
        with no_links:
            self.create(["password"], [PASS, PASS]).undo()
            for name, plant in self.plants().items():
                with self.subTest(what=name):
                    plant()
                    before = self.place()
                    draft = os.path.join(self.dir, "draft")
                    with open(draft, "wb") as handle:
                        handle.write(b"new content")
                    with self.assertRaisesRegex(gui_setup.SetupError, "never overwritten"):
                        gui_setup.publish_new(draft, self.path)
                    self.assertEqual(self.place(), before)
                    self.clear()
            # a copy that fails half way removes the file it made
            with unittest.mock.patch.object(gui_setup.shutil, "copyfileobj", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError):
                    self.create(["password"], [PASS, PASS])
            self.assertEqual(os.listdir(os.path.dirname(self.path)), [])
            self.create(["password"], [PASS, PASS])
        self.assert_private_and_alone()
        self.opens_with(PASS)

    def interruptions_once_published(self):
        """Where a Ctrl+C can arrive when the luggage has its name already: name -> a patch that raises it there."""
        real_link, real_publish, real_remove_staging = os.link, gui_setup.publish_new, gui_setup._remove_staging
        real_create = gui_setup.create_gui_luggage

        def after(real, applies=lambda *args: True):
            raised = []

            def then_ctrl_c(*args, **kwargs):
                result = real(*args, **kwargs)
                if applies(*args) and not raised:
                    raised.append(True)
                    raise KeyboardInterrupt
                return result
            return then_ctrl_c
        return {
            "in the link": lambda: unittest.mock.patch.object(
                gui_setup.os, "link", after(real_link, lambda source, destination: destination == self.path)),
            "after publishing": lambda: unittest.mock.patch.object(gui_setup, "publish_new", after(real_publish)),
            "after removing the draft": lambda: unittest.mock.patch.object(gui_setup, "_remove_staging",
                                                                           after(real_remove_staging)),
            "as it returns": lambda: unittest.mock.patch.object(gui_setup, "create_gui_luggage", after(real_create))}

    def test_an_interruption_once_it_is_published_leaves_nothing_as_it_says(self):
        for moment, seam in self.interruptions_once_published().items():
            with self.subTest(moment=moment):
                with self.terminal(["password"], [PASS, PASS]), seam():
                    self.assertFalse(gui_setup.set_up_new(self.path))
                self.assertIn("NOT set up (interrupted)", self.output.getvalue())
                self.assert_directory_and_records_empty()

    def assert_directory_and_records_empty(self):
        """assert_nothing_left for this class, whose set-up made the (empty) directory itself."""
        self.assertEqual(os.listdir(os.path.dirname(self.path)), [])
        self.assertEqual(os.listdir(self.anchor) if os.path.isdir(self.anchor) else [], [])

    def test_whoever_may_have_to_undo_it_is_told_before_it_is_published(self):
        seen = []
        with self.terminal(["password"], [PASS, PASS]):
            created = gui_setup.create_gui_luggage(
                self.path, record=lambda made: seen.append((made, os.path.lexists(self.path))))
        self.assertEqual(seen, [(created, False)])
        created.undo()
        created.undo()                                                  # a second time does nothing
        self.assert_directory_and_records_empty()

    def test_undo_never_reads_or_removes_what_is_not_a_regular_file(self):
        created = self.create(["password"], [PASS, PASS])
        moved = os.path.join(self.dir, "moved.lug")
        os.rename(self.path, moved)
        os.symlink(moved, self.path)                                    # leads to the same luggage_id
        created.undo()
        self.assertTrue(os.path.islink(self.path) and os.path.isfile(moved))
        os.remove(self.path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        os.mkfifo(self.path)
        with unittest.mock.patch.object(gui_setup, "public_luggage_id",
                                        side_effect=AssertionError("a FIFO was read")) as read:
            created.undo()
        read.assert_not_called()
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.path).st_mode))

    def test_leftover_side_files_are_refused_and_kept(self):
        for suffix in ("-journal", "-wal", "-shm"):
            with self.subTest(suffix=suffix):
                with open(self.path + suffix, "wb") as handle:
                    handle.write(b"left over")
                before = snapshot(self.config)
                with self.assertRaisesRegex(gui_setup.SetupError, "left over"):
                    self.create([])
                self.assertEqual(snapshot(self.config), before)
                os.remove(self.path + suffix)

    def test_a_backup_next_to_it_is_not_touched(self):
        with open(self.path + ".bak", "wb") as handle:
            handle.write(b"the user's backup")
        with self.assertRaises(gui_setup.SetupError):
            self.create([""])
        self.create(["password"], [PASS, PASS]).undo()
        with open(self.path + ".bak", "rb") as handle:
            self.assertEqual(handle.read(), b"the user's backup")

    def test_undo_leaves_another_luggage_alone(self):
        created = self.create(["password"], [PASS, PASS])
        os.remove(self.path)
        tw._fast_create_new(self.path, bytearray(b"someone else's")).close()
        before = snapshot(self.config)
        created.undo()
        self.assertEqual(snapshot(self.config), before)

    def test_a_loose_directory_is_tightened_and_one_of_another_user_refused(self):
        directory = os.path.dirname(self.path)
        os.chmod(directory, 0o755)
        with unittest.mock.patch.object(gui_setup.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaisesRegex(gui_setup.SetupError, "another user"):
                self.create([])
        self.assertEqual((os.listdir(directory), stat.S_IMODE(os.stat(directory).st_mode)), ([], 0o755))
        self.create(["password"], [PASS, PASS])
        self.assert_private_and_alone()


class TestCommands(unittest.TestCase):
    """The commands shown to the user. They are run here by a real shell, with a stand-in for `cl`, only ever on files
    of a scratch directory."""

    NASTY = ["plain", "with space", "it's", 'say "hi"', "$HOME", "$(touch pwned)", "`touch pwned`", "a;touch pwned",
             "a && touch pwned", "back\\slash", "star*", "-rf", "~", "#x", "né"]

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="cl-rm-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.home = os.path.join(self.dir, "home of 'us' $x")
        self.cwd = os.path.join(self.dir, "elsewhere")
        os.makedirs(os.path.join(self.home, "my bin's"))
        os.makedirs(self.cwd)
        # stands for `cl`: notes the words it is given
        self.cl = os.path.join(self.home, "my bin's", "cl")
        self.log = os.path.join(self.dir, "argv")
        with open(self.cl, "w") as handle:
            handle.write(f"#!/bin/sh\nfor word in \"$@\"; do printf '%s\\0' \"$word\"; done > {shlex.quote(self.log)}\n")
        os.chmod(self.cl, 0o755)
        env = unittest.mock.patch.dict(os.environ, {"HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        # the scratch HOME stands for the account's home directory too (test_..._another_home changes that)
        account = unittest.mock.patch.object(gui_setup, "_account_home", return_value=self.home, create=True)
        self.account_home = account.start()
        self.addCleanup(account.stop)
        started = unittest.mock.patch.object(sys, "argv", [self.cl, "gui"])
        started.start()
        self.addCleanup(started.stop)

    def run_shell(self, command, target):
        self.assertNotIn("\n", command)
        words = shlex.split(command)
        self.assertEqual(words[:2], ["rm", "--"], command)
        self.assertEqual(words[3], "&&", command)                                # one file and no more
        self.assertEqual(os.path.expanduser(words[2]), target, command)
        self.assertTrue(target.startswith(self.dir + os.sep), command)           # checked before it is run
        done = subprocess.run(["/bin/sh", "-c", command], cwd=self.cwd, env={"HOME": self.home, "PATH": os.defpath},
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, (command, done.stderr))
        self.assertEqual(os.listdir(self.cwd), [], command)                      # nothing else was run
        with open(self.log, "rb") as handle:
            return [word.decode() for word in handle.read().split(b"\0")[:-1]]

    def check(self, base):
        for name in self.NASTY:
            with self.subTest(base=base, name=name):
                config = os.path.join(base, name)
                directory = os.path.join(config, "cryptoluggage")
                os.makedirs(directory)
                path, keep = os.path.join(directory, "webui.lug"), os.path.join(directory, "keep.lug")
                for each in (path, keep):
                    open(each, "w").close()
                command = gui_setup.reset_command(path)
                self.assertEqual(self.run_shell(command, path), ["gui", "setup", "--config-home", config])
                self.assertEqual(os.listdir(directory), ["keep.lug"])
                self.assertTrue(command.endswith(gui_setup.setup_command(path)), command)
                yield command

    def test_under_the_home_directory_without_naming_it(self):
        for command in self.check(self.home):
            self.assertTrue(command.startswith("rm -- ~/"), command)
            self.assertNotIn("home of", command)

    def test_a_server_with_another_home_than_the_account_names_the_files_in_full(self):
        """The pasting shell has its own HOME (the account's): a `~` written for the server's would name other files,
        another GUI's setup among them."""
        account = os.path.join(self.dir, "the account's home")
        self.account_home.return_value = account
        relative = os.path.join("x", "cryptoluggage", "webui.lug")
        path, other = os.path.join(self.home, relative), os.path.join(account, relative)
        for each in (path, other):
            os.makedirs(os.path.dirname(each))
            open(each, "w").close()
        command = gui_setup.reset_command(path)
        self.assertNotIn("~", command)
        self.assertEqual(shlex.split(command)[2], path)
        self.assertTrue(path.startswith(self.dir + os.sep))                      # checked before it is run
        done = subprocess.run(["/bin/sh", "-c", command], cwd=self.cwd, env={"HOME": account, "PATH": os.defpath},
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, (command, done.stderr))
        self.assertEqual((os.path.exists(path), os.path.exists(other)), (False, True))
        with open(self.log, "rb") as handle:
            self.assertEqual(handle.read().split(b"\0")[-2].decode(), os.path.join(self.home, "x"))

    def test_when_the_account_has_no_known_home_nothing_is_abbreviated(self):
        self.account_home.return_value = None
        self.assertEqual(gui_setup.shell_word(os.path.join(self.home, "a")),
                         shlex.quote(os.path.join(self.home, "a")))

    def test_the_account_home_comes_from_the_password_database_not_from_HOME(self):
        import pwd
        entry = unittest.mock.Mock(pw_dir=self.home + os.sep)                    # a trailing separator is the same
        with unittest.mock.patch.object(pwd, "getpwuid", return_value=entry) as lookup:
            self.assertEqual(REAL_ACCOUNT_HOME(), self.home + os.sep)
        lookup.assert_called_once_with(os.getuid())
        with unittest.mock.patch.object(pwd, "getpwuid", side_effect=KeyError("no such user")):
            self.assertIsNone(REAL_ACCOUNT_HOME())
        self.account_home.return_value = self.home + os.sep
        self.assertTrue(gui_setup.shell_word(os.path.join(self.home, "a")).startswith("~/"))

    def test_outside_the_home_directory(self):
        for command in self.check(os.path.join(self.dir, "x dg")):
            self.assertTrue(command.startswith("rm -- '"), command)

    def test_the_home_directory_as_configuration_home(self):
        path = os.path.join(self.home, "cryptoluggage", "webui.lug")
        self.assertTrue(gui_setup.setup_command(path).endswith("--config-home ~"))

    def test_without_a_cl_script_the_interpreter_runs_the_package(self):
        with unittest.mock.patch.object(sys, "argv", ["/somewhere/pytest"]):
            self.assertEqual(gui_setup.cl_command()[0], sys.executable)
            self.assertEqual(gui_setup.cl_command()[-2:], ["-m", "cryptoluggage"])

    def test_the_cl_script_in_use_is_named_even_when_started_by_a_relative_path(self):
        self.assertEqual(gui_setup.cl_command(), [self.cl])
        old = os.getcwd()
        os.chdir(os.path.dirname(self.cl))
        try:
            with unittest.mock.patch.object(sys, "argv", ["./cl"]):
                self.assertEqual(gui_setup.cl_command(), [self.cl])
        finally:
            os.chdir(old)

    def test_a_relative_configuration_directory_is_made_absolute(self):
        old = os.getcwd()
        os.chdir(self.dir)
        try:
            command = gui_setup.reset_command(os.path.join("re l", "cryptoluggage", "webui.lug"))
        finally:
            os.chdir(old)
        self.assertEqual(shlex.split(command)[2], os.path.join(self.dir, "re l", "cryptoluggage", "webui.lug"))
        self.assertEqual(shlex.split(command)[-1], os.path.join(self.dir, "re l"))

    def test_a_path_that_is_not_text_gives_no_command(self):
        path = os.fsdecode(b"/nowhere/\xff/cryptoluggage/webui.lug")
        self.assertIsNone(gui_setup.reset_command(path))
        self.assertIsNone(gui_setup.setup_command(path))

    def test_the_server_names_the_file_it_really_uses(self):
        config = os.path.join(self.dir, "con fig's")
        with unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": config}):
            app = web.App(port=0, root=self.dir, log=io.StringIO())
        self.assertEqual(app.webui_path, os.path.join(config, "cryptoluggage", "webui.lug"))
        self.assertEqual(shlex.split(app.reset_command)[:3], ["rm", "--", app.webui_path])
        self.assertEqual(shlex.split(app.reset_command)[-3:], ["setup", "--config-home", config])


class TestGuiSetupCommand(SetupBase):
    def run_main(self, argv, lines=(), secrets=(), interactive=True):
        with self.terminal(lines, secrets, interactive):
            return gui_setup.main(argv)

    def test_it_sets_up_at_the_configuration_home_it_is_given(self):
        other = os.path.join(self.dir, "the user's other shell")
        for argv in (["--config-home", self.config], [f"--config-home={self.config}"]):
            with self.subTest(argv=argv):
                with unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": other}):
                    self.assertEqual(self.run_main(argv, ["password"], [PASS, PASS]), 0, self.output.getvalue())
                self.opens_with(PASS)
                self.assertFalse(os.path.exists(other))
                os.remove(self.path)

    def test_without_a_terminal_it_does_nothing(self):
        self.assertEqual(self.run_main([], interactive=False), 1)
        self.assertIn("terminal", self.output.getvalue())
        self.assert_nothing_left()

    def test_an_existing_setup_is_never_replaced(self):
        self.create(["password"], [PASS, PASS])
        before = snapshot(self.config)
        self.assertEqual(self.run_main([]), 1)
        self.assertIn("never overwritten", self.output.getvalue())
        self.assertIn(gui_setup.reset_command(self.path), self.output.getvalue())
        self.assertEqual(snapshot(self.config), before)

    def test_bad_arguments(self):
        for argv in (["--force"], ["--config-home"], ["--config-home="], ["somewhere"]):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_main(argv), 2)
        self.assert_nothing_left()

    def test_cl_gui_setup_reaches_it(self):
        with unittest.mock.patch.object(gui_setup, "main", return_value=7) as main:
            self.assertEqual(web.main(["setup", "--config-home", "x"]), 7)
        main.assert_called_once_with(["--config-home", "x"])


class TestFirstClGui(SetupBase):
    """A plain `cl gui` with no GUI luggage sets it up in the terminal before there is a port to reach."""

    def run_gui(self, lines=(), secrets=(), interactive=True):
        order = []
        real_create = gui_setup.create_gui_luggage

        def create(path, **kwargs):
            order.append("setup")
            return real_create(path, **kwargs)

        class Server:
            def __init__(self, app):
                self.app = app
                order.append(("server", os.path.exists(app.webui_path)))

            def serve_forever(self):
                raise KeyboardInterrupt

            def server_close(self):
                pass
        errors = io.StringIO()
        with self.terminal(lines, secrets, interactive), contextlib.redirect_stderr(errors), \
                unittest.mock.patch.object(gui_setup, "create_gui_luggage", side_effect=create), \
                unittest.mock.patch.object(web, "WebServer", Server):
            code = web.main(["--no-browser", "--no-tray"], port=tw.free_port())
        return code, order, errors.getvalue()

    def test_it_sets_up_first_and_only_then_opens_the_port(self):
        code, order, _ = self.run_gui(["password"], [PASS, PASS])
        self.assertEqual((code, order), (0, ["setup", ("server", True)]), self.output.getvalue())
        self.opens_with(PASS)

    def test_without_a_terminal_it_refuses_with_its_own_exit_status(self):
        code, order, errors = self.run_gui(interactive=False)
        self.assertEqual((code, order), (gui_setup.EXIT_NO_GUI, []))
        self.assertIn("not set up", errors)
        self.assertIn("gui setup --config-home", errors)
        self.assert_nothing_left()

    def test_a_set_up_that_fails_or_is_cancelled_opens_no_port(self):
        for lines in ([""], [KeyboardInterrupt()]):
            with self.subTest(lines=lines):
                code, order, _ = self.run_gui(lines)
                self.assertEqual((code, order), (1, ["setup"]))
                self.assert_nothing_left()

    def test_an_existing_setup_is_used_as_it_is(self):
        self.create(["password"], [PASS, PASS])
        for interactive in (True, False):
            code, order, _ = self.run_gui(interactive=interactive)
            self.assertEqual((code, order), (0, [("server", True)]))


class TestCheckExisting(SetupBase):
    """`cl tray install` keeps an existing setup and checks that it opens."""

    def check(self, lines=(), secrets=(), interactive=True):
        with self.terminal(lines, secrets, interactive):
            return gui_setup.check_gui_opens(self.path)

    def identity(self):
        return gui_setup.public_luggage_id(self.path)

    def test_one_that_opens_by_itself_asks_nothing(self):
        for lines in (["none", "OPEN"], ["tpm-machine", "HARDWARE"]):
            with self.subTest(lines=lines):
                created = self.create(lines)
                before = self.identity()
                self.assertIn("checked: it opens", self.check(interactive=lines[0] == "tpm-machine"))
                self.assertEqual(self.identity(), before)
                created.undo()

    def test_a_passphrase_one_is_unlocked_once(self):
        self.create(["password"], [PASS, PASS])
        before = self.identity()
        self.assertIn("checked: it opens", self.check(secrets=[PASS]))
        with self.assertRaisesRegex(gui_setup.SetupError, "left as it is"):
            self.check(secrets=["wrong"])
        with self.assertRaisesRegex(gui_setup.SetupError, "needs a terminal"):
            self.check(interactive=False)
        self.assertEqual(self.identity(), before)
        self.opens_with(PASS)

    def test_one_held_open_by_a_running_gui_is_reported(self):
        self.create(["none", "OPEN"])
        with Luggage(path=self.path, passphrase=bytearray(), try_fido2=False, try_tpm=False):
            with self.assertRaisesRegex(gui_setup.SetupError, "lock the GUI there"):
                self.check()

    def test_a_damaged_one_fails_and_is_left(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "wb") as handle:
            handle.write(b"garbage" * 100)
        before = snapshot(self.config)
        with self.assertRaises(gui_setup.SetupError):
            self.check()
        self.assertEqual(snapshot(self.config), before)

    def test_a_passkey_only_one_is_kept_and_said_to_be_unchecked(self):
        from cryptoluggage import serve
        from fake_webauthn import FakeBrowserPasskeys
        os.makedirs(os.path.dirname(self.path))
        server = serve.Server(None, None, log=io.StringIO())
        server.luggage_create(self.path, "passkey", passkey=FakeBrowserPasskeys().enrol_payload(), confirm="PASSKEY")
        server._close_luggage()
        self.assertIn("NOT checked", self.check())


class TestTheCopiedCommandAgainstARunningServer(tw.Base):
    """From the locked page's command to the new gate, with the server running all along."""

    def test_remove_and_set_up_anew(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        self.token = None
        for _ in range(3):                                          # some throttle to leave behind
            self.clock.t += 60
            self.assertEqual(self.unlock("wrong")[0], 401)
        command = self.get("/api/gate/state")[1]["result"]["reset_command"]
        removal, setup = command.split(" && ")
        words = shlex.split(removal)
        self.assertEqual((words[:2], [os.path.expanduser(words[2])]), (["rm", "--"], [self.webui_path]))
        self.assertTrue(self.webui_path.startswith(self.dir + os.sep))
        subprocess.run(["/bin/sh", "-c", removal], check=True, timeout=30)
        state = self.get("/api/gate/state")[1]["result"]
        self.assertEqual((state["state"], state["retry_after"]), ("no_gui", 0))
        self.assertTrue(setup.endswith(state["setup_command"].split(" gui setup ")[1]))
        arguments = shlex.split(setup)
        arguments = [os.path.expanduser(word) for word in arguments[arguments.index("setup") + 1:]]
        # the user's shell does not share the server's configuration home
        with unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.dir, "shell")}), \
                unittest.mock.patch.object(gui_setup, "is_interactive", return_value=True), \
                unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt", side_effect=["password"]), \
                unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                    side_effect=lambda prompt="": bytearray(PASS.encode())), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gui_setup.main(arguments), 0)
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["state"], "locked")
        self.assertEqual(self.unlock(PASS)[0], 200)
        self.assertEqual(self.ok("/api/browser.list", verb="GET")["recents"], [])


if __name__ == "__main__":
    unittest.main()
