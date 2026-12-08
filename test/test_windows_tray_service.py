#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl tray install` / `uninstall` on Windows (cryptoluggage/tray_service_windows.py), with a fake registry and a fake
process start. The real Run key and CreateProcess are not exercised: that needs Windows (see windows-proposal.md)."""
import isolated_env  # noqa: F401
import contextlib
import io
import os
import sys
import tempfile
import types
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cryptoluggage import gui_setup, hostos, tray_service, tray_service_windows as tsw  # noqa: E402


class FakeRegistry:
    def __init__(self, value=None):
        self.value, self.history = value, []

    def get(self):
        return self.value

    def set(self, text):
        self.history.append(("set", text))
        self.value = text

    def delete(self):
        self.history.append(("delete",))
        self.value = None


class FakeProcess:
    pid = 4242

    def __init__(self, ends_with=None):
        self.returncode, self.terminated = ends_with, False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True


class TestWindowsTrayService(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="cl-wints-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.folder, True))
        self.gui = os.path.join(self.folder, "gui.lug")
        patches = [unittest.mock.patch.object(tsw, "_default_gui_path", return_value=self.gui),
                   unittest.mock.patch.object(gui_setup, "cl_command", return_value=["C:\\Tools\\cl.exe"]),
                   unittest.mock.patch("cryptoluggage.web._migrate_old_name")]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def run_install(self, registry, process, setup=None):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), unittest.mock.patch.object(
                tray_service, "_set_up_or_check_gui", side_effect=setup or (lambda run, path: open(path, "w").close())):
            status = tsw.install(registry=registry, start=lambda words: process, sleep=lambda s: None)
        return status, output.getvalue()

    def test_the_command_has_no_console_and_does_not_open_a_browser(self):
        self.assertEqual(tsw.service_command(), ["C:\\Tools\\cl.exe", "gui", "--no-browser", "--no-idle-exit"])
        windowed = os.path.join(self.folder, "cl.exe"), os.path.join(self.folder, "clw.exe")
        for path in windowed:
            open(path, "w").close()
        self.assertEqual(tsw._without_console(windowed[0]), windowed[1])
        self.assertEqual(tsw._without_console(os.path.join(self.folder, "other.exe")), os.path.join(self.folder, "other.exe"))
        self.assertEqual(tsw.command_line(["C:\\Program Files\\cl.exe", "gui"]), '"C:\\Program Files\\cl.exe" gui')

    def test_install_sets_the_value_starts_the_program_and_changes_nothing_else(self):
        registry, process = FakeRegistry(), FakeProcess()
        status, said = self.run_install(registry, process)
        self.assertEqual(status, 0, said)
        self.assertEqual(registry.history, [("set", "C:\\Tools\\cl.exe gui --no-browser --no-idle-exit")])
        self.assertIn("cl tray uninstall", said)

    def test_a_program_that_does_not_stay_up_undoes_the_entry_and_the_new_setup(self):
        registry = FakeRegistry()
        status, said = self.run_install(registry, FakeProcess(ends_with=1))
        self.assertEqual(status, 1)
        self.assertIsNone(registry.value)
        self.assertEqual(registry.history[-1], ("delete",))
        self.assertIn("NOT installed", said)
        self.assertIn("undone", said)

    def test_a_failure_restores_the_value_that_was_there(self):
        registry = FakeRegistry("old command")
        status, _ = self.run_install(registry, FakeProcess(ends_with=3))
        self.assertEqual(status, 1)
        self.assertEqual(registry.value, "old command")

    def test_a_setup_that_cannot_ask_stops_before_anything_is_registered(self):
        def refuse(run, path):
            raise tray_service.InstallError("Installing sets up the GUI: run it in a terminal.")
        registry = FakeRegistry()
        status, said = self.run_install(registry, FakeProcess(), setup=refuse)
        self.assertEqual(status, 1)
        self.assertEqual(registry.history, [])
        self.assertIn("run it in a terminal", said)
        self.assertNotIn("InstallError:", said)

    def test_print_only_changes_nothing(self):
        registry = FakeRegistry()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = tsw.install(print_only=True, registry=registry)
        self.assertEqual(status, 0)
        self.assertEqual(registry.history, [])
        self.assertIn("nothing is changed", output.getvalue())

    def test_uninstall_stops_the_programs_then_deletes_the_entry(self):
        registry, stopped = FakeRegistry("x"), []
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = tsw.uninstall(registry=registry, stop=lambda: stopped.append(1))
        self.assertEqual((status, stopped, registry.value), (0, [1], None))

    def test_uninstall_without_an_entry_changes_nothing(self):
        registry, stopped = FakeRegistry(), []
        with contextlib.redirect_stdout(io.StringIO()):
            status = tsw.uninstall(registry=registry, stop=lambda: stopped.append(1))
        self.assertEqual((status, stopped, registry.history), (0, [], []))

    def test_the_public_commands_dispatch_here_on_windows_only(self):
        with unittest.mock.patch.object(hostos, "is_windows", return_value=True), \
                unittest.mock.patch.object(tsw, "install", return_value=7) as install, \
                unittest.mock.patch.object(tsw, "uninstall", return_value=8) as uninstall:
            self.assertEqual(tray_service.install(print_only=True), 7)
            self.assertEqual(tray_service.uninstall(print_only=True), 8)
        install.assert_called_once_with(print_only=True)
        uninstall.assert_called_once_with(print_only=True)

    def test_the_real_run_key_talks_to_winreg_with_our_value_name_only(self):
        calls = []

        class Key:
            def __enter__(self): return self
            def __exit__(self, *a): return False

        winreg = types.SimpleNamespace(
            HKEY_CURRENT_USER="HKCU", KEY_SET_VALUE=2, REG_SZ=1,
            OpenKey=lambda *a: (calls.append(("open",) + a), Key())[1],
            CreateKeyEx=lambda *a: (calls.append(("create",) + a), Key())[1],
            QueryValueEx=lambda key, name: (calls.append(("query", name)), ("text", 1))[1],
            SetValueEx=lambda key, name, *a: calls.append(("setvalue", name) + a),
            DeleteValue=lambda key, name: calls.append(("deletevalue", name)))
        with unittest.mock.patch.dict(sys.modules, {"winreg": winreg}):
            key = tsw.RunKey()
            self.assertEqual(key.get(), "text")
            key.set("cmd")
            key.delete()
        names = {c[1] for c in calls if c[0] in ("query", "setvalue", "deletevalue")}
        self.assertEqual(names, {tsw.VALUE_NAME})
        self.assertIn(("setvalue", tsw.VALUE_NAME, 0, 1, "cmd"), calls)


if __name__ == "__main__":
    unittest.main()
