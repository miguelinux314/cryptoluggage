"""The interactive shell runs on the terminal's alternate screen, so its output (secrets included) does not stay
in the normal screen or its scrollback. One-shot commands (`cl secret cat`, ...) print normally."""
import io
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

import cryptoluggage.__main__ as cl_main
from cryptoluggage import Luggage

ENTER, LEAVE = "\x1b[?1049h", "\x1b[?1049l"


class _FakeTerminal(io.StringIO):
    def __init__(self, tty=True):
        super().__init__()
        self._tty = tty

    def isatty(self):
        return self._tty


class TestAlternateScreenHelpers(unittest.TestCase):
    def setUp(self):
        cl_main._alternate_screen_active = False
        self.addCleanup(setattr, cl_main, "_alternate_screen_active", False)

    def _run(self, term, tty=True, leave=True):
        out = _FakeTerminal(tty)
        with unittest.mock.patch.object(sys, "stdout", out), \
                unittest.mock.patch.dict(os.environ, {"TERM": term}):
            cl_main._enter_alternate_screen()
            entered = out.getvalue()
            if leave:
                cl_main._leave_alternate_screen()
        return entered, out.getvalue()

    def test_enters_and_leaves_on_a_terminal(self):
        entered, everything = self._run("xterm-256color")
        self.assertIn(ENTER, entered)
        self.assertTrue(everything.endswith(LEAVE))

    def test_nothing_when_not_a_tty_or_dumb(self):
        for term, tty in (("xterm", False), ("dumb", True), ("", True)):
            entered, everything = self._run(term, tty)
            self.assertEqual(everything, "", msg=(term, tty))

    def test_linux_console_is_cleared_instead(self):
        entered, everything = self._run("linux")
        self.assertNotIn(ENTER, everything)
        self.assertIn("\x1b[2J", everything)

    def test_leave_without_enter_writes_nothing(self):
        out = _FakeTerminal()
        with unittest.mock.patch.object(sys, "stdout", out):
            cl_main._leave_alternate_screen()
        self.assertEqual(out.getvalue(), "")

    def test_entering_twice_does_not_nest(self):
        out = _FakeTerminal()
        with unittest.mock.patch.object(sys, "stdout", out), \
                unittest.mock.patch.dict(os.environ, {"TERM": "xterm"}):
            cl_main._enter_alternate_screen()
            cl_main._enter_alternate_screen()
        self.assertEqual(out.getvalue().count(ENTER), 1)


class TestAlternateScreenEndToEnd(unittest.TestCase):
    def _session(self, *argv, typed):
        """Run `cl <argv>` on a pty, typing the given lines; return everything the terminal received."""
        master, slave = pty.openpty()
        env = dict(os.environ, TERM="xterm-256color", CRYPTOLUGGAGE_NO_UPDATE_CHECK="1",
                   CRYPTOLUGGAGE_NO_TPM="1", CRYPTOLUGGAGE_NO_FIDO2="1")
        proc = subprocess.Popen([sys.executable, "-m", "cryptoluggage", *argv], stdin=slave, stdout=slave,
                                stderr=slave, env=env, close_fds=True)
        os.close(slave)
        data = b""
        pending = list(typed)
        deadline = time.time() + 60
        while time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.3)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            if pending and (b"Passphrase" in data or b"\xe2\x97\x91" in data):
                os.write(master, (pending.pop(0) + "\r").encode())
                time.sleep(0.2)
            if proc.poll() is not None and not ready:
                break
        proc.kill()
        proc.wait()
        os.close(master)
        return data.decode("utf-8", "replace")

    def test_open_uses_the_alternate_screen_and_leaves_it_on_quit(self):
        d = tempfile.mkdtemp(prefix="cl-alt-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "x.lug")
        with Luggage.create_new(path=path, passphrase="correct-horse-battery-staple-9271", format_version=2):
            pass
        out = self._session("open", path, typed=["correct-horse-battery-staple-9271", "quit"])
        self.assertIn(ENTER, out)
        self.assertIn(LEAVE, out)
        self.assertLess(out.index(ENTER), out.index(LEAVE))
        self.assertTrue(out.rstrip().endswith("Bye"), msg=out[-200:])      # "Bye" is on the normal screen
        self.assertGreater(out.index("Bye"), out.index(LEAVE))


if __name__ == "__main__":
    unittest.main()
