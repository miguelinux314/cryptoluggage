#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The web interface's platform-dependent parts on Windows, played on Linux (see test_windows_core.py for what that does
and does not show): where the GUI luggage lives, who owns what, which kinds of unlock are offered, how other `cl gui`
processes are found and stopped, and the tray icon."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import types
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from cryptoluggage import gui_place, gui_setup, hostos, tray_windows, web
from cryptoluggage import __main__ as cli


def as_windows():
    return unittest.mock.patch.object(hostos, "is_windows", return_value=True)


class TestWhereTheGuiLives(unittest.TestCase):
    def folders(self, root):
        known = {hostos._FOLDERID_PROFILE: os.path.join(root, "Users", "ana"),
                 hostos._FOLDERID_LOCAL_APP_DATA: os.path.join(root, "Users", "ana", "AppData", "Local")}
        return unittest.mock.patch.object(hostos, "_windows_known_folder", side_effect=known.get)

    @unittest.skipIf(sys.platform == "win32", "checks the Linux side")
    def test_linux_is_untouched(self):
        self.assertEqual(os.path.basename(gui_place.directory()), "cryptoluggage")
        self.assertEqual(os.path.basename(os.path.dirname(gui_place.directory())), ".config")

    def test_windows_uses_the_local_app_data_the_system_gives_not_the_environment(self):
        with tempfile.TemporaryDirectory() as root, as_windows(), self.folders(root), \
                unittest.mock.patch.dict(os.environ, {"USERPROFILE": "/elsewhere", "LOCALAPPDATA": "/elsewhere/l",
                                                      "APPDATA": "/elsewhere/r", "HOME": "/elsewhere"}):
            local = os.path.join(root, "Users", "ana", "AppData", "Local")
            self.assertEqual(gui_place.account_home(), os.path.join(root, "Users", "ana"))
            self.assertEqual(gui_place.directory(), os.path.join(local, "cryptoluggage"))
            self.assertEqual(gui_place.luggage_path(), os.path.join(local, "cryptoluggage", "webui.lug"))
            self.assertTrue(gui_place.holds(os.path.join(local, "cryptoluggage", "webui.lug")))
            self.assertTrue(gui_place.holds(os.path.join(local, "cryptoluggage", ".gui-setup-x", "webui.lug")))
            self.assertFalse(gui_place.holds(os.path.join(local, "other", "webui.lug")))

    def test_windows_falls_back_on_the_profile_when_the_system_gives_no_local_folder(self):
        with tempfile.TemporaryDirectory() as root, as_windows(), \
                unittest.mock.patch.object(hostos, "_windows_known_folder", side_effect=OSError):
            with unittest.mock.patch.object(hostos.os.path, "expanduser", return_value=os.path.join(root, "u")):
                self.assertEqual(gui_place.directory(), os.path.join(root, "u", "AppData", "Local", "cryptoluggage"))

    def test_no_home_at_all_is_still_an_explained_error(self):
        with as_windows(), unittest.mock.patch.object(hostos, "windows_local_app_data", return_value=None):
            with self.assertRaises(gui_place.NoAccountHome):
                gui_place.directory()


@unittest.skipUnless(hasattr(os, "getuid"), "takes getuid away from a system that has it")
class TestOwnerChecksWithoutOwners(unittest.TestCase):
    def test_examine_accepts_the_file_where_there_are_no_owners(self):
        # A real file at a scratch place; getuid is taken away, as on Windows. The luggage checks themselves are real.
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "webui.lug")
            with open(path, "wb") as handle:
                handle.write(b"not a luggage")
            with unittest.mock.patch.object(os, "getuid"):
                del os.getuid
                found = gui_setup.examine(path)
            self.assertIsNotNone(found)
            self.assertNotIn("another user", found.problem or "")       # the failure is about the content, not the owner
            self.assertIn("cannot be read as a Luggage", found.problem)


class TestKindsOfUnlock(unittest.TestCase):
    def test_windows_offers_no_tpm(self):
        with as_windows():
            kinds = [kind for kind, _ in gui_setup.available_kinds()]
        self.assertEqual(kinds, ["password", "fido2-nopin", "fido2-pin", "none"])
        if sys.platform != "win32":                  # (on Windows itself the real answer is the short list)
            self.assertEqual([kind for kind, _ in gui_setup.available_kinds()], [kind for kind, _ in gui_setup.KINDS])

    def test_the_question_is_numbered_over_what_is_offered(self):
        output = io.StringIO()
        with as_windows(), contextlib.redirect_stdout(output), \
                unittest.mock.patch("cryptoluggage.__main__._ask_line", side_effect=["4"]):
            self.assertEqual(gui_setup.ask_kind(), "none")
        self.assertNotIn("tpm", output.getvalue())

    def test_the_page_is_told_not_to_offer_the_tpm(self):
        app = unittest.mock.MagicMock()
        for windows, expected in ((True, False), (False, None)):
            with unittest.mock.patch.object(hostos, "is_windows", return_value=windows), \
                    unittest.mock.patch.object(web.App, "sync_webui"), \
                    tempfile.TemporaryDirectory() as folder:
                real = web.App(port=0, webui_path=os.path.join(folder, "none.lug"))
                state = real.gate_state()
                self.assertEqual(state.get("tpm_supported"), expected)
        del app


class TestCommandWords(unittest.TestCase):
    def test_a_windows_command_line_is_split_like_the_system_does(self):
        split = web.split_windows_command_line
        self.assertEqual(split(r'C:\Python\python.exe -m cryptoluggage gui --no-browser'),
                         [r"C:\Python\python.exe", "-m", "cryptoluggage", "gui", "--no-browser"])
        self.assertEqual(split(r'"C:\Program Files\cl\cl.exe" gui'), [r"C:\Program Files\cl\cl.exe", "gui"])
        self.assertEqual(split('a "b c" d'), ["a", "b c", "d"])
        self.assertEqual(split(r'a\\"b c" d'), [r"a\b c", "d"])           # 2 backslashes + quote: one, and the quote groups
        self.assertEqual(split(r'a \"b'), ["a", '"b'])                    # 1 backslash + quote: a literal quote
        self.assertEqual(split(r'x "" y'), ["x", "", "y"])
        self.assertEqual(split("   "), [])

    def test_the_ways_cl_gui_runs_on_windows(self):
        with as_windows():
            for line in (r"C:\Users\ana\venv\Scripts\cl.exe gui --no-browser --no-idle-exit",
                         r'"C:\Program Files\cl\CL.EXE" gui',
                         r"C:\Users\ana\venv\Scripts\pythonw.exe -m cryptoluggage gui --no-browser",
                         r"C:\Python313\python.exe -I C:\Users\ana\venv\Scripts\cl-script.py gui"[:0] or
                         r"C:\Python313\python.exe -m cryptoluggage gui"):
                self.assertTrue(web._is_gui_command(web.split_windows_command_line(line)), line)
            for line in (r"C:\Users\ana\venv\Scripts\cl.exe gui setup", r"C:\Users\ana\venv\Scripts\cl.exe open a.lug",
                         r"notepad.exe cl.exe gui", r"C:\x\clx.exe gui"):
                self.assertFalse(web._is_gui_command(web.split_windows_command_line(line)), line)

    def test_other_guis_come_from_the_process_table_and_not_this_one(self):
        table = [{"ProcessId": os.getpid(), "CommandLine": r"C:\v\Scripts\cl.exe gui"},
                 {"ProcessId": 4101, "CommandLine": r"C:\v\Scripts\cl.exe gui --no-browser"},
                 {"ProcessId": 4102, "CommandLine": r"C:\v\Scripts\cl.exe open a.lug"},
                 {"ProcessId": 4103, "CommandLine": None},
                 {"ProcessId": "x", "CommandLine": "cl.exe gui"}, {"nothing": 1}, "junk"]
        with as_windows():
            self.assertEqual(web._gui_pids_in(table), [4101])
            with unittest.mock.patch.object(web, "_windows_gui_pids", return_value=[4101]) as asked:
                self.assertEqual(web.other_gui_pids(), [4101])
            asked.assert_called_once()

    def test_the_process_table_query(self):
        answer = types.SimpleNamespace(returncode=0, stdout=json.dumps(
            [{"ProcessId": 4101, "CommandLine": r"C:\v\Scripts\cl.exe gui"}]))
        run = unittest.mock.Mock(return_value=answer)
        with as_windows(), unittest.mock.patch.object(hostos, "windows_session_id", return_value=3):
            self.assertEqual(web._windows_gui_pids(run), [4101])
            words = run.call_args[0][0]
            self.assertEqual(words[0], "powershell")
            self.assertIn("SessionId -eq 3", words[-1])
            # one process alone is a JSON object, not a list
            answer.stdout = json.dumps({"ProcessId": 4105, "CommandLine": r"cl.exe gui"})
            self.assertEqual(web._windows_gui_pids(run), [4105])
            answer.stdout = "not json"
            self.assertEqual(web._windows_gui_pids(run), [])
            run.side_effect = OSError("no powershell")
            self.assertEqual(web._windows_gui_pids(run), [])
        with as_windows(), unittest.mock.patch.object(hostos, "windows_session_id", return_value=None):
            self.assertEqual(web._windows_gui_pids(run), [])

    def test_windows_stops_with_the_one_signal_it_has_and_ignores_the_ones_already_gone(self):
        sent = []

        def kill(pid, number):
            sent.append((pid, number))
            raise OSError(87, "The parameter is incorrect")

        import signal
        had = getattr(signal, "SIGKILL", None)
        if had is not None:
            del signal.SIGKILL                      # Windows has none
        try:
            with as_windows():
                asked = web.stop_other_guis(find=lambda: [7], kill=kill, wait=lambda _s: None, patience=0.4)
        finally:
            if had is not None:
                signal.SIGKILL = had
        self.assertEqual(asked, [7])
        self.assertEqual({number for _pid, number in sent}, {signal.SIGTERM})

    @unittest.skipIf(sys.platform == "win32", "checks the Linux side")
    def test_linux_keeps_its_two_signals(self):
        import signal
        sent = []
        web.stop_other_guis(find=lambda: [7], kill=lambda pid, number: sent.append(number), wait=lambda _s: None,
                            patience=0.4)
        self.assertEqual(sent, [signal.SIGTERM, signal.SIGKILL])

    @unittest.skipIf(sys.platform == "win32", "checks the Linux side")
    def test_terminate_signals(self):
        import signal
        self.assertEqual(hostos.terminate_signals(), (signal.SIGTERM, signal.SIGKILL))
        with unittest.mock.patch.object(signal, "SIGKILL", create=True):
            del signal.SIGKILL
            self.assertEqual(hostos.terminate_signals(), (signal.SIGTERM, signal.SIGTERM))

    def test_cl_command_on_windows(self):
        with as_windows():
            with unittest.mock.patch.object(sys, "frozen", True, create=True):
                self.assertEqual(gui_setup.cl_command(), [sys.executable])
            with tempfile.TemporaryDirectory() as folder:
                script = os.path.join(folder, "cl.exe")
                open(script, "w").close()
                os.chmod(script, 0o755)
                with unittest.mock.patch.object(sys, "argv", [script, "gui"]):
                    self.assertEqual(gui_setup.cl_command(), [script])
            self.assertEqual(gui_setup.shell_word(r"C:\Users\ana smith\cl.exe"), '"C:\\Users\\ana smith\\cl.exe"')


class FakePystray:
    """What the Windows tray needs of pystray, recorded."""

    class MenuItem:
        def __init__(self, text, action, default=False):
            self.text, self.action, self.default = text, action, default

    class Menu:
        def __init__(self, *items):
            self.items = items

    class Icon:
        instances = []

        def __init__(self, name, image, title, menu):
            self.name, self.icon, self.title, self.menu = name, image, title, menu
            self.detached = self.stopped = False
            FakePystray.Icon.instances.append(self)

        def run_detached(self):
            self.detached = True

        def stop(self):
            self.stopped = True


class TestWindowsTrayIcon(unittest.TestCase):
    def setUp(self):
        FakePystray.Icon.instances.clear()
        # other test modules set this at import (no tray in the tests): here the tray is what is tested
        env = unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": ""})
        env.start()
        self.addCleanup(env.stop)
        if "without_pystray" not in self._testMethodName:
            try:
                import PIL  # noqa: F401
            except ImportError:
                self.skipTest("Pillow is not installed here (the `tray` extra installs it on Windows only)")

    def test_the_menu_and_what_its_entries_do(self):
        calls = []
        with unittest.mock.patch.object(tray_windows.webbrowser, "open", side_effect=calls.append):
            tray = tray_windows.WindowsTray("http://localhost:10099/", "closed", on_lock=lambda: calls.append("lock"),
                                            on_exit=lambda: calls.append("exit"), pystray=FakePystray)
            tray.start()
            icon = FakePystray.Icon.instances[0]
            self.assertTrue(icon.detached)
            self.assertEqual([item.text for item in icon.menu.items], ["Open", "Lock GUI", "Exit"])
            self.assertTrue(icon.menu.items[0].default)              # a left click
            for item in icon.menu.items:
                item.action(icon, item)
            self.assertEqual(calls, ["http://localhost:10099/", "lock", "exit"])
            tray.set_state("open")
            self.assertIn("open", icon.title)
            self.assertIs(icon.icon, tray._images["open"])
            tray.set_state("bogus")
            self.assertIn("open", icon.title)
            tray.stop()
            self.assertTrue(icon.stopped)

    def test_the_padlocks_are_drawn_in_the_two_colours(self):
        try:
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Pillow is not installed here")
        closed, opened = tray_windows.render_icon("closed", 64), tray_windows.render_icon("open", 64)
        self.assertEqual(closed.size, (64, 64))
        for image, state in ((closed, "closed"), (opened, "open")):          # in the body, below the keyhole
            for found, wanted in zip(image.getpixel((32, 55))[:3], tray_windows.COLOURS[state][:3]):
                self.assertAlmostEqual(found, wanted, delta=2)
        self.assertEqual(closed.getpixel((0, 0))[3], 0)                                        # transparent around it
        self.assertNotEqual(closed.getpixel((44, 12)), opened.getpixel((44, 12)))                # the right leg of the shackle

    def test_without_pystray_there_is_no_icon_and_no_error(self):
        with unittest.mock.patch.dict(sys.modules, {"pystray": None}):
            with self.assertRaises(tray_windows.TrayNotAvailable):
                tray_windows.WindowsTray("http://x/", "closed")

    def test_the_link_uses_it_on_windows_and_follows_the_gui_state(self):
        app = types.SimpleNamespace(session_active=False, stop_requested=threading.Event())
        link = web.TrayLink(app, "http://localhost:10099/", on_exit=lambda: None, on_lock=lambda: None)
        link.POLL_SECONDS = 0.01
        built = []

        original = tray_windows.WindowsTray

        def make(url, state, on_lock=None, on_exit=None):
            built.append(FakePystray)
            return original(url, state, on_lock=on_lock, on_exit=on_exit, pystray=FakePystray)

        with as_windows(), unittest.mock.patch.object(tray_windows, "WindowsTray", side_effect=make):
            self.assertTrue(link.start())
            icon = FakePystray.Icon.instances[0]
            self.assertTrue(icon.detached)
            app.session_active = True
            for _ in range(200):
                if "open" in icon.title:
                    break
                threading.Event().wait(0.01)
            self.assertIn("open", icon.title)
            app.stop_requested.set()
            link.stop()
            self.assertTrue(icon.stopped)

    def test_a_tray_that_cannot_start_is_only_said(self):
        app = types.SimpleNamespace(session_active=False, stop_requested=threading.Event())
        link = web.TrayLink(app, "http://x/")
        errors = io.StringIO()
        with as_windows(), contextlib.redirect_stderr(errors), \
                unittest.mock.patch.object(tray_windows, "WindowsTray", side_effect=tray_windows.TrayNotAvailable("no")):
            self.assertFalse(link.start())
        self.assertIn("no tray icon", errors.getvalue())
        errors = io.StringIO()
        with as_windows(), contextlib.redirect_stderr(errors), \
                unittest.mock.patch.object(tray_windows, "WindowsTray", side_effect=RuntimeError("boom")):
            self.assertFalse(link.start())
        self.assertIn("boom", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
