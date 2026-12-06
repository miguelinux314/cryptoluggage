#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The tray icon's "Exit" (cryptoluggage/web.py): which processes count as a running `cl gui`, how they are stopped, and
that this one always ends. Processes, signals and /proc are stand-ins throughout: nothing real is ever signalled, so
a `cl gui` running on this machine is left alone."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import os
import signal
import sys
import tempfile
import threading
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from cryptoluggage import web


class TestWhatIsARunningGui(unittest.TestCase):
    def test_the_ways_cl_gui_runs(self):
        for words in (["/home/u/venv/bin/python", "/home/u/venv/bin/cl", "gui", "--no-browser", "--no-idle-exit"],
                      ["/usr/local/bin/cl", "gui"], ["python3", "-B", "-m", "cryptoluggage", "gui", "x.lug"],
                      ["/usr/bin/python3.13", "-I", "/opt/bin/cl", "gui"]):
            self.assertTrue(web._is_gui_command(words), words)

    def test_everything_else_is_left_alone(self):
        for words in ([], ["cl"], ["/bin/cl", "open", "/portal/luggage.lug"], ["/bin/cl", "gui", "setup"],
                      ["/bin/cl", "gui", "reset"], ["vim", "cl", "gui"], ["bash", "-c", "cl gui"],
                      ["python3", "script.py", "cl", "gui"], ["python3", "-m", "other", "gui"],
                      ["/usr/bin/python3", "/x/trayicon/tray.py", "--url", "http://localhost:10099/"]):
            self.assertFalse(web._is_gui_command(words), words)

    def test_other_instances_are_found_but_not_this_one(self):
        with tempfile.TemporaryDirectory() as proc:
            gui = ["/v/bin/python", "/v/bin/cl", "gui"]
            for name, words in ((str(os.getpid()), gui), ("111111", gui), ("222222", ["/v/bin/cl", "open", "a.lug"]),
                                ("self", gui)):
                os.mkdir(os.path.join(proc, name))
                with open(os.path.join(proc, name, "cmdline"), "wb") as handle:
                    handle.write(b"".join(w.encode() + b"\0" for w in words))
            os.mkdir(os.path.join(proc, "333333"))          # gone between the listing and the read
            self.assertEqual(web.other_gui_pids(proc), [111111])
            with unittest.mock.patch.object(web.os, "getuid", return_value=os.getuid() + 1):
                self.assertEqual(web.other_gui_pids(proc), [])          # another user's


class TestStopOtherGuis(unittest.TestCase):
    def stop(self, alive, obeys):
        sent = []

        def kill(pid, number):
            sent.append((pid, number))
            if pid in obeys or number == signal.SIGKILL:
                alive.discard(pid)

        web.stop_other_guis(find=lambda: sorted(alive), kill=kill, wait=lambda _s: None, patience=1)
        return sent

    def test_asked_first_and_killed_only_when_it_stays(self):
        self.assertEqual(self.stop({1, 2}, obeys={1}),
                         [(1, signal.SIGTERM), (2, signal.SIGTERM), (2, signal.SIGKILL)])

    def test_none_running(self):
        self.assertEqual(self.stop(set(), obeys=set()), [])

    def test_one_that_ends_by_itself_first_is_not_an_error(self):
        def kill(pid, number):
            raise ProcessLookupError()
        self.assertEqual(web.stop_other_guis(find=lambda: [7], kill=kill, wait=lambda _s: None, patience=0.4), [7])


class TestExitAll(unittest.TestCase):
    def test_others_first_then_this_server_and_a_stuck_process_is_ended(self):
        order, forced = [], threading.Event()

        class Httpd:
            def shutdown(self):
                order.append("shutdown")

        def force(status):
            order.append(("forced", status))
            forced.set()

        web.exit_all(Httpd(), stop_others=lambda: order.append("others"), force_exit=force, patience=0.05)
        self.assertTrue(forced.wait(5))
        self.assertEqual(order, ["others", "shutdown", ("forced", 1)])

    def test_this_one_stops_even_if_stopping_the_others_fails(self):
        order = []

        class Httpd:
            def shutdown(self):
                order.append("shutdown")

        def fails():
            raise OSError("no")

        with self.assertRaises(OSError):
            web.exit_all(Httpd(), stop_others=fails, force_exit=lambda _s: None, patience=60)
        self.assertEqual(order, ["shutdown"])


class TestTrayAsksToExit(unittest.TestCase):
    def link(self, says, lock=False):
        asked = threading.Event()

        class App:
            session_active = False
            stop_requested = threading.Event()

        program = f"import sys; print({says!r}, flush=True); sys.stdin.read()"
        link = web.TrayLink(App(), "http://localhost:1/", command=[sys.executable, "-c", program], on_exit=None if lock else asked.set,
                            on_lock=asked.set if lock else None)
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": ""}):
            self.assertTrue(link.start())
        self.addCleanup(link.stop)
        self.addCleanup(App.stop_requested.set)
        return asked

    def test_exit_from_the_helper_calls_on_exit(self):
        self.assertTrue(self.link("exit").wait(20))

    def test_lock_from_the_helper_calls_on_lock(self):
        self.assertTrue(self.link("lock", lock=True).wait(20))

    def test_exit_does_not_lock_and_lock_does_not_exit(self):
        self.assertFalse(self.link("exit", lock=True).wait(2))
        self.assertFalse(self.link("lock").wait(2))

    def test_anything_else_it_prints_does_not(self):
        self.assertFalse(self.link("exiting soon").wait(2))


if __name__ == "__main__":
    unittest.main()
