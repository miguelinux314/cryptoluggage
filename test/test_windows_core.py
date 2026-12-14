#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The core on Windows, played on Linux: the platform differences are replaced (hostos.is_windows, a missing fcntl /
termios / pwd / getuid, a stand-in msvcrt and console), so what runs here is OUR code on the Windows branch, not
Windows. Nothing in this file proves that the real Windows calls work: those are the checklist in the proposal
(windows-proposal.md), and the Windows-only parts are marked there."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import ntpath
import os
import sys
import tempfile
import types
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cryptoluggage
from cryptoluggage import hostos, model, tpm_keyslot
from cryptoluggage import __main__ as cli


def as_windows():
    return unittest.mock.patch.object(hostos, "is_windows", return_value=True)


@contextlib.contextmanager
def small_luggage():
    """A format 2 luggage with the cheapest key derivation, closed on leaving."""
    with tempfile.TemporaryDirectory() as folder:
        luggage = cryptoluggage.Luggage._create_new_for_tests(
            path=os.path.join(folder, "a.lug"), passphrase=bytearray(b"correct horse battery"),
            argon2_memory_cost_kib=8 * 1024, argon2_time_cost=1, argon2_parallelism=1)
        try:
            yield luggage
        finally:
            luggage.close()


class FakeConsole:
    """msvcrt.getwch() for a typist: the keys come out one at a time."""

    def __init__(self, keys):
        self.keys = list(keys)
        self.shown = []

    def getwch(self):
        return self.keys.pop(0)


class FakeStdin:
    def __init__(self, tty=True):
        self.tty = tty

    def isatty(self):
        return self.tty


@unittest.skipUnless(hasattr(os, "getuid"), "checks the Linux side")
class TestOwnership(unittest.TestCase):
    def test_a_system_without_owners_accepts_everything(self):
        info = os.stat_result((0o100600, 1, 2, 1, 12345, 0, 0, 0, 0, 0))
        with unittest.mock.patch.object(hostos.os, "getuid", create=True) as getuid:
            del hostos.os.getuid
            self.assertFalse(hasattr(os, "getuid"))
            self.assertTrue(hostos.owned_by_this_user(info))
            self.assertFalse(hostos.is_superuser())
        self.assertTrue(hasattr(os, "getuid"))
        del getuid

    def test_linux_compares_the_owner(self):
        mine = os.stat(".")
        self.assertTrue(hostos.owned_by_this_user(mine))
        other = os.stat_result((mine.st_mode, mine.st_ino, mine.st_dev, 1, os.getuid() + 1, 0, 0, 0, 0, 0))
        self.assertFalse(hostos.owned_by_this_user(other))


class TestConsolePreparation(unittest.TestCase):
    def test_windows_streams_replace_what_they_cannot_encode_and_linux_is_left_alone(self):
        class Stream(io.TextIOWrapper):
            pass
        for windows, otherwise in ((True, "replace"), (False, "strict")):
            raw = io.BytesIO()
            stream = Stream(raw, encoding="cp1252", errors="strict")
            with unittest.mock.patch.object(hostos, "is_windows", return_value=windows), \
                    unittest.mock.patch.object(sys, "stdout", stream), unittest.mock.patch.object(sys, "stderr", stream):
                hostos.prepare_console()
                self.assertTrue(stream.errors.startswith("cl-borders:") and stream.errors.endswith(otherwise))
                stream.write("\u250c\u2500")                       # box drawing: not in cp1252
                stream.flush()
                self.assertEqual(raw.getvalue(), b"+-")

    def test_a_stream_that_cannot_be_reconfigured_is_left_alone(self):
        with as_windows(), unittest.mock.patch.object(sys, "stdout", object()), \
                unittest.mock.patch.object(sys, "stderr", None):
            hostos.prepare_console()


class TestTerminalSize(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "checks the Linux side")
    def test_linux_is_asked_through_ioctl(self):
        result = hostos.terminal_window_size()
        self.assertTrue(result is None or len(result) == 4)

    def test_a_system_without_fcntl_has_no_answer_instead_of_an_error(self):
        with unittest.mock.patch.dict(sys.modules, {"fcntl": None, "termios": None}):
            self.assertIsNone(hostos.terminal_window_size())
            self.assertIsNone(cli._terminal_window_size())

    def test_windows_asks_the_console(self):
        with as_windows(), unittest.mock.patch.object(os, "get_terminal_size",
                                                       return_value=os.terminal_size((120, 40))):
            self.assertEqual(hostos.terminal_window_size(), (40, 120, 0, 0))

    def test_windows_without_a_console_has_no_answer(self):
        with as_windows(), unittest.mock.patch.object(os, "get_terminal_size", side_effect=OSError):
            self.assertIsNone(hostos.terminal_window_size())


class TestSecretTyping(unittest.TestCase):
    def read(self, keys, tty=True):
        console = FakeConsole(keys)
        shown = []
        fake_msvcrt = types.SimpleNamespace(getwch=console.getwch)
        with as_windows(), unittest.mock.patch.dict(sys.modules, {"msvcrt": fake_msvcrt}), \
                unittest.mock.patch.object(sys, "stdin", FakeStdin(tty)):
            return hostos.read_secret_bytes("Passphrase: ", shown.append), shown

    def test_a_typed_line_comes_out_as_bytes_and_the_prompt_is_shown(self):
        typed, shown = self.read(list("abc\r"))
        self.assertEqual(typed, bytearray(b"abc"))
        self.assertIsInstance(typed, bytearray)
        self.assertEqual(shown, ["Passphrase: ", "\n"])

    def test_backspace_arrow_keys_and_wide_characters(self):
        keys = ["a", "x", "\b", "\xe0", "H", "\x00", ";", "ñ", "\ud83d", "\ude00", "z", "\x7f"[:0] or "\r"]
        typed, _ = self.read(keys)
        self.assertEqual(bytes(typed).decode("utf-8"), "añ\U0001f600z")

    def test_backspace_removes_a_whole_wide_character(self):
        typed, _ = self.read(["a", "\ud83d", "\ude00", "\b", "\r"])
        self.assertEqual(bytes(typed), b"a")

    def test_ctrl_c_stops_and_the_line_is_ended_anyway(self):
        shown = []
        with as_windows(), unittest.mock.patch.dict(sys.modules, {"msvcrt": types.SimpleNamespace(
                getwch=FakeConsole(["a", "\x03"]).getwch)}), unittest.mock.patch.object(sys, "stdin", FakeStdin()):
            with self.assertRaises(KeyboardInterrupt):
                hostos.read_secret_bytes("p: ", shown.append)
        self.assertEqual(shown[-1], "\n")

    def test_no_console_means_the_caller_falls_back(self):
        typed, shown = self.read(list("abc\r"), tty=False)
        self.assertIsNone(typed)
        self.assertEqual(shown, [])

    @unittest.skipIf(sys.platform == "win32", "checks the Linux side")
    def test_linux_never_uses_it(self):
        self.assertIsNone(hostos.read_secret_bytes("p: ", lambda text: None))

    def test_getpass_bytes_uses_it_where_there_is_no_termios(self):
        with unittest.mock.patch.object(cli, "termios", None), \
                unittest.mock.patch.object(hostos, "read_secret_bytes", return_value=bytearray(b"pw")) as read, \
                unittest.mock.patch.object(cli.getpass, "getpass") as fallback:
            self.assertEqual(cli.getpass_bytes("P: "), bytearray(b"pw"))
        read.assert_called_once()
        fallback.assert_not_called()

    def test_getpass_bytes_falls_back_to_getpass_without_console(self):
        with unittest.mock.patch.object(cli, "termios", None), \
                unittest.mock.patch.object(hostos, "read_secret_bytes", return_value=None), \
                unittest.mock.patch.object(cli.getpass, "getpass", return_value="secret") as fallback:
            self.assertEqual(cli.getpass_bytes("P: "), bytearray(b"secret"))
        fallback.assert_called_once_with("P: ")


class TestPromptLines(unittest.TestCase):
    def test_a_windows_path_keeps_its_backslashes(self):
        with as_windows():
            self.assertEqual(hostos.split_command_line(r'icp C:\Users\me\a.txt "/my docs/a.txt"'),
                             ["icp", r"C:\Users\me\a.txt", "/my docs/a.txt"])

    def test_elsewhere_a_backslash_escapes(self):
        with unittest.mock.patch.object(hostos, "is_windows", return_value=False):
            self.assertEqual(hostos.split_command_line(r"scat my\ secret"), ["scat", "my secret"])


class TestTpmIsRefusedOnWindows(unittest.TestCase):
    def test_no_backend_whatever_the_environment_says(self):
        with as_windows(), unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "direct"}):
            self.assertIsNone(tpm_keyslot.select_backend())
        with as_windows(), unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "daemon"}):
            self.assertIsNone(tpm_keyslot.select_backend())

    @unittest.skipIf(sys.platform == "win32", "takes AF_UNIX and getuid away from a system that has them")
    def test_a_system_without_unix_sockets_or_getuid_does_not_crash(self):
        with as_windows(), unittest.mock.patch.object(tpm_keyslot.socket, "AF_UNIX", create=True):
            del tpm_keyslot.socket.AF_UNIX
            self.assertFalse(tpm_keyslot._socket_connectable("/run/x"))
        with unittest.mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CRYPTOLUGGAGE_RUNTIME_DIR", None)
            os.environ.pop("XDG_RUNTIME_DIR", None)
            with unittest.mock.patch.object(tpm_keyslot.os, "getuid", create=True):
                del tpm_keyslot.os.getuid
                self.assertIsNone(tpm_keyslot._runtime_dir_base(create=False))

    def test_the_status_report_and_the_installer_say_why(self):
        with as_windows():
            self.assertIn("not available on Windows", cli._tpm_status_report())
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
                cli._cli_tpm_install(print_only=True)
            self.assertIn("not available on Windows", output.getvalue())
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
                cli._cli_tpm_uninstall(print_only=True)
            self.assertIn("not available on Windows", output.getvalue())

    def test_the_info_box_says_so(self):
        with as_windows():
            rows = cli._system_info_rows()
        self.assertIn(("TPM support", "not available on Windows"), [row[:2] for row in rows])

    def test_a_tpm_keyslot_cannot_be_enrolled(self):
        with as_windows(), small_luggage() as luggage:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertFalse(cli.Main(luggage).trust_machine())
            self.assertIn("not available on Windows", output.getvalue())
            self.assertEqual([slot["type"] for slot in luggage.list_keyslots()], ["passphrase"])

    def test_the_factor_reports_it_as_the_reason(self):
        with as_windows():
            factor = tpm_keyslot.Tpm2Factor()
            self.assertIn("not available on Windows", factor._unavailable_reason())
            with self.assertRaises(tpm_keyslot.Tpm2BackendUnavailable):
                factor._get_backend()


class TestVirtualPathsAreSlashesOnEverySystem(unittest.TestCase):
    """A stored path is "/a/b" on every system: with the separators of Windows (os.sep, os.path) put in, the answers
    must not change."""

    def windows_separators(self):
        stack = contextlib.ExitStack()
        stack.enter_context(unittest.mock.patch.object(os, "sep", "\\"))
        stack.enter_context(unittest.mock.patch.object(os, "path", ntpath))
        return stack

    def build(self):
        root = model.Dir("")
        folder = model.Dir("docs", parent=root)
        root.children["docs"] = folder
        sub = model.Dir("deep", parent=folder)
        folder.children["deep"] = sub
        leaf = model.File("a.txt", parent=sub, token_id=1)
        sub.children["a.txt"] = leaf
        return root, leaf

    def test_node_paths(self):
        root, leaf = self.build()
        before = (root.path, leaf.path, leaf.parent.path)
        with self.windows_separators():
            self.assertEqual((root.path, leaf.path, leaf.parent.path), before)
        self.assertEqual(before, ("/", "/docs/deep/a.txt", "/docs/deep"))

    def test_splitting(self):
        split = cryptoluggage.luggage.EncryptedFS.split_path
        cases = ("/a/b/c.txt", "a/b/c.txt", "/c.txt", "c.txt", "/", "", "/a/b/", "//a//b")
        expected = [split(None, case) for case in cases]
        with self.windows_separators():
            self.assertEqual([split(None, case) for case in cases], expected)
        self.assertEqual(expected[0], (["a", "b"], "c.txt"))
        self.assertEqual(expected[4], ([], ""))


class TestCompactionOnWindows(unittest.TestCase):
    def test_it_is_skipped_and_says_so_and_the_file_is_untouched(self):
        with small_luggage() as luggage:
            before = open(luggage.path, "rb").read()
            with as_windows():
                self.assertFalse(luggage._compaction_is_due())
                result = luggage.compact(force=True)
            self.assertFalse(result["compacted"])
            self.assertIn("Windows", result["unsupported"])
            self.assertEqual(result["size_before"], result["size_after"])
            self.assertEqual(open(luggage.path, "rb").read(), before)
            output = io.StringIO()
            with as_windows(), contextlib.redirect_stdout(output):
                cli.Main(luggage).compact_luggage()
            self.assertIn("not available on Windows", output.getvalue())

    @unittest.skipIf(sys.platform == "win32", "checks the Linux side")
    def test_linux_still_compacts(self):
        with small_luggage() as luggage:
            result = luggage.compact(force=True)
            self.assertNotIn("unsupported", result)


if __name__ == "__main__":
    unittest.main()
