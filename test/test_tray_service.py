#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl tray install` / `cl tray uninstall` (cryptoluggage/tray_service.py).

systemd and the tray probe are a stand-in: no command of this module ever runs here, and HOME and the configuration
directories are scratch ones, so no unit can be written to the real user's. (The one test that runs a program runs
`systemd-analyze verify` on a scratch file, which only reads it.)
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import io
import os
import shutil
import signal
import stat
import subprocess
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import test_gui_setup as tg
from cryptoluggage import __main__ as cli
from cryptoluggage import cli_groups, gui_setup, tray_service

PASS = tg.PASS
NEW_GUI = (["password"], [PASS, PASS])
UNIT = tray_service.UNIT_NAME


class FakeSystemd:
    """What tray_service._run talks to: a user manager with one unit, and the system python of the tray probe."""

    def __init__(self, home):
        self.environment = f"HOME={home}\nPATH=/usr/bin\n"
        self.calls = []                      # the words after `systemctl --user`
        self.programs = []                   # everything else that was run
        self.enabled = self.active = False
        self.graphical = True
        self.tray = (0, "tray\n", "")
        self.session = True
        self.fail = {}                       # verb -> how many times it still fails
        self.state = ("active", "running")
        self.hooks = {}                      # verb -> called when it is asked for

    def run(self, argv, **kwargs):
        done = lambda code=0, out="", err="": subprocess.CompletedProcess(argv, code, out, err)
        if argv[:2] != ["systemctl", "--user"]:
            self.programs.append(argv)
            return done(*self.tray)
        words = argv[2:]
        verb = words[0]
        self.calls.append(words)
        if verb in self.hooks:
            self.hooks.pop(verb)()
        if verb == "show-environment":
            return done(0, self.environment) if self.session else done(1, "", "Failed to connect to bus")
        if self.fail.get(verb):
            self.fail[verb] -= 1
            return done(1, "", f"{verb} went wrong")
        if verb == "is-enabled":
            return done(0, "enabled\n") if self.enabled else done(1, "disabled\n")
        if verb == "is-active":
            up = self.graphical if words[1] == "graphical-session.target" else self.active
            return done(0 if up else 3, "active\n" if up else "inactive\n")
        if verb == "show":
            return done(0, f"ActiveState={self.state[0]}\nSubState={self.state[1]}\n")
        if verb == "enable":
            self.enabled = True
        elif verb == "disable":
            self.enabled = False
            self.active = self.active and "--now" not in words
        elif verb == "restart":
            self.active = True
        elif verb == "stop":
            self.active = False
        return done()

    def verbs(self):
        return [words[0] for words in self.calls]


class TrayBase(tg.SetupBase):
    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.dir, "home")
        os.makedirs(os.path.join(self.home, "my apps"))
        self.cl = os.path.join(self.home, "my apps", "cl")
        with open(self.cl, "w") as handle:
            handle.write("#!/bin/sh\n")
        os.chmod(self.cl, 0o755)
        env = unittest.mock.patch.dict(os.environ, {"HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        self.systemd = FakeSystemd(self.home)
        self.systemd.environment += f"XDG_CONFIG_HOME={self.config}\n"
        for target, name, value in ((tray_service, "_run", self.systemd.run),
                                    (tray_service.shutil, "which", lambda program: f"/usr/bin/{program}"),
                                    (tray_service.time, "sleep", lambda seconds: None),
                                    (sys, "argv", [self.cl, "tray", "install"])):
            patch = unittest.mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.unit = os.path.join(self.config, "systemd", "user", UNIT)

    def install(self, lines=(), secrets=(), interactive=True, **kwargs):
        with self.terminal(lines, secrets, interactive):
            return tray_service.install(**kwargs)

    def uninstall(self, **kwargs):
        with self.terminal():
            return tray_service.uninstall(**kwargs)

    def read(self, path):
        with open(path, "rb") as handle:
            return handle.read()

    def write_unit(self, text):
        os.makedirs(os.path.dirname(self.unit), exist_ok=True)
        with open(self.unit, "w") as handle:
            handle.write(text)

    OLD_UNIT = tray_service.MARKER + ": an earlier one\n[Service]\nExecStart=/old/cl gui\n"


class TestInstall(TrayBase):
    def test_a_fresh_install_sets_up_the_gui_then_writes_enables_and_starts(self):
        seen = {}
        for verb in ("daemon-reload", "enable", "restart"):
            self.systemd.hooks[verb] = lambda verb=verb: seen.update(
                {verb: (os.path.isfile(self.path), os.path.isfile(self.unit))})
        self.assertEqual(self.install(*NEW_GUI), 0, self.output.getvalue())
        self.opens_with(PASS)
        self.assertEqual(seen, {verb: (True, True) for verb in ("daemon-reload", "enable", "restart")})
        changing = [v for v in self.systemd.verbs() if v not in ("show-environment", "is-enabled", "is-active", "show")]
        self.assertEqual(changing, ["daemon-reload", "enable", "restart"])
        text = self.read(self.unit).decode()
        self.assertTrue(text.startswith(tray_service.MARKER))
        self.assertIn(f'\nExecStart="{self.cl}" "gui" "--no-browser" "--no-idle-exit"\n', text)
        self.assertIn(f'\nEnvironment="XDG_CONFIG_HOME={self.config}"\n'.replace("\n", "\n"), text)
        for line in ("Restart=always", f"RestartPreventExitStatus={gui_setup.EXIT_NO_GUI}",
                     "WantedBy=graphical-session.target", "PartOf=graphical-session.target"):
            self.assertIn(f"\n{line}\n", text)
        self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), 0o644)
        self.assertEqual(os.listdir(os.path.dirname(self.unit)), [UNIT])
        self.assertNotIn("Note:", self.output.getvalue())

    def test_installing_again_keeps_the_gui_and_updates_the_unit(self):
        self.assertEqual(self.install(*NEW_GUI), 0)
        gui = self.read(self.path)
        identity = gui_setup.public_luggage_id(self.path)
        self.write_unit(self.OLD_UNIT)
        self.systemd.calls.clear()
        with unittest.mock.patch.object(gui_setup, "create_gui_luggage", side_effect=AssertionError("made again")):
            self.assertEqual(self.install(secrets=[PASS]), 0, self.output.getvalue())
        self.assertIn("checked: it opens", self.output.getvalue())
        self.assertEqual(gui_setup.public_luggage_id(self.path), identity)
        self.assertEqual(self.read(self.path), gui)
        self.assertNotIn(b"/old/cl", self.read(self.unit))
        self.assertIn("restart", self.systemd.verbs())

    def test_the_unit_of_the_former_install_script_is_replaced(self):
        self.write_unit("# User unit: `cl gui` in the background (installed by systemd/install.sh, which fills in\n"
                        "[Service]\nExecStart=/old/cl gui --no-browser\n")
        self.assertEqual(self.install(*NEW_GUI), 0, self.output.getvalue())
        self.assertTrue(self.read(self.unit).startswith(tray_service.MARKER.encode()))

    def test_a_unit_that_somebody_else_made_is_left_alone(self):
        target = os.path.join(self.dir, "their file")
        with open(target, "w") as handle:
            handle.write("[Service]\n")
        os.makedirs(os.path.dirname(self.unit))
        for what in ("file", "masked", "link"):
            with self.subTest(what=what):
                if what == "file":
                    self.write_unit("[Service]\nExecStart=/their/own\n")
                else:
                    os.symlink("/dev/null" if what == "masked" else target, self.unit)
                before = tg.snapshot(self.config), self.read(target)
                self.assertEqual(self.install(), 1)                      # nothing is even asked
                self.assertIn("left alone", self.output.getvalue())
                self.assertEqual(self.uninstall(), 1)
                self.assertEqual((tg.snapshot(self.config), self.read(target)), before)
                self.assertFalse({"enable", "disable", "restart", "stop", "daemon-reload"} & set(self.systemd.verbs()))
                os.remove(self.unit)

    def test_root_is_refused(self):
        with unittest.mock.patch.object(tray_service.os, "geteuid", return_value=0):
            self.assertEqual(self.install(), 1)
            self.assertIn("not as root", self.output.getvalue())
            self.assertEqual(self.uninstall(), 1)
            self.assertIn("not as root", self.output.getvalue())
        self.assertEqual((self.systemd.calls, self.systemd.programs), ([], []))
        self.assert_nothing_left()

    def test_without_a_user_systemd_nothing_happens(self):
        for case in ("no systemctl", "no session"):
            with self.subTest(case=case):
                self.systemd.session = case != "no session"
                with unittest.mock.patch.object(tray_service.shutil, "which",
                                                lambda program: None if case == "no systemctl" else "/usr/bin/x"):
                    self.assertEqual(self.install(), 1)
                    self.assertIn("no systemd user session", self.output.getvalue())
                    self.assertEqual(self.uninstall(), 1)
                    self.assertIn("no systemd user session", self.output.getvalue())
                self.assert_nothing_left()

    def test_missing_graphical_session_or_tray_support_is_said_clearly(self):
        cases = (("graphical", False, "no graphical session"),
                 ("tray", (1, "", "ModuleNotFoundError: No module named 'gi'"), "NO tray icon support: it needs python3-gi"),
                 ("tray", (0, "no-tray-host\n", ""), "No system tray was found"))
        for attribute, value, words in cases:
            with self.subTest(words=words):
                old = getattr(self.systemd, attribute)
                setattr(self.systemd, attribute, value)
                self.assertEqual(self.install(*NEW_GUI), 0)
                self.assertIn(words.lower(), self.output.getvalue().lower())
                setattr(self.systemd, attribute, old)
                self.assertEqual(self.uninstall(), 0)
                os.remove(self.path)

    def test_without_a_terminal_a_gui_that_needs_setting_up_stops_it(self):
        self.assertEqual(self.install(interactive=False), 1)
        self.assertIn("run it in a terminal", self.output.getvalue())
        self.assert_nothing_left()
        self.assertFalse({"enable", "restart", "daemon-reload"} & set(self.systemd.verbs()))

    def test_units_go_where_the_users_systemd_looks_and_the_service_finds_this_shells_setup(self):
        self.systemd.environment = f"HOME={self.home}\n"                     # the manager has no XDG_CONFIG_HOME
        self.assertEqual(self.install(*NEW_GUI), 0, self.output.getvalue())
        there = os.path.join(self.home, ".config", "systemd", "user", UNIT)
        self.assertIn(f'Environment="XDG_CONFIG_HOME={self.config}"'.encode(), self.read(there))
        self.assertFalse(os.path.exists(self.unit))
        self.assertTrue(os.path.isfile(self.path))

    def test_the_interpreter_fallback_must_be_installed_for_that_python(self):
        ours = tray_service.cryptoluggage.__file__
        with unittest.mock.patch.object(sys, "argv", ["/x/pytest"]):
            self.systemd.tray = (0, ours + "\n", "")
            self.assertEqual(tray_service.service_command()[0], sys.executable)
            self.assertEqual(tray_service.service_command()[-5:], ["-m", "cryptoluggage", "gui", "--no-browser",
                                                                   "--no-idle-exit"])
            for answer in ((1, "", "No module named cryptoluggage"), (0, "/another/cryptoluggage/__init__.py\n", "")):
                self.systemd.tray = answer
                self.assertEqual(self.install(), 1)
                self.assertIn("not installed", self.output.getvalue())
        self.assert_nothing_left()


class TestAFailedInstallIsUndone(TrayBase):
    def assert_fresh_machine(self):
        self.assert_nothing_left()                  # the GUI, its local records, the unit and the directories
        self.assertFalse(self.systemd.enabled)
        self.assertFalse(self.systemd.active)

    def test_every_step_that_can_fail(self):
        for case in ("daemon-reload", "enable", "restart", "dies at once", "restarting", "cannot write"):
            with self.subTest(case=case):
                self.systemd.calls.clear()
                self.systemd.state = {"dies at once": ("failed", "failed"),
                                      "restarting": ("activating", "auto-restart")}.get(case, ("active", "running"))
                self.systemd.fail = {case: 1}
                patch = unittest.mock.patch.object(tray_service, "_write_unit",
                                                   side_effect=PermissionError(13, "Permission denied")) \
                    if case == "cannot write" else unittest.mock.patch.object(tray_service, "START_CHECKS", 2)
                with patch:
                    self.assertEqual(self.install(*NEW_GUI), 1)
                self.assertIn("NOT installed", self.output.getvalue())
                self.assertIn("was undone", self.output.getvalue())
                self.assert_fresh_machine()

    def test_a_service_that_stops_staying_up_is_a_failure(self):
        states = iter([("active", "running")] * 3 + [("activating", "auto-restart")] * 20)
        real = self.systemd.run

        def run(argv, **kwargs):
            if argv[2:3] == ["show"]:
                self.systemd.state = next(states)
            return real(argv, **kwargs)
        with unittest.mock.patch.object(tray_service, "_run", run):
            self.assertEqual(self.install(*NEW_GUI), 1)
        self.assertIn("did not stay up", self.output.getvalue())
        self.assert_fresh_machine()

    def test_a_failed_set_up_installs_nothing(self):
        for answers in ([""], [KeyboardInterrupt()], ["password", KeyboardInterrupt()], ["none", "no"]):
            with self.subTest(answers=answers):
                lines = [a for a in answers if answers[0] != "password" or a == "password"]
                secrets = [KeyboardInterrupt()] if answers[0] == "password" else []
                self.assertEqual(self.install(lines, secrets), 1)
                self.assert_fresh_machine()
                self.assertFalse({"enable", "restart", "daemon-reload"} & set(self.systemd.verbs()))

    def test_interrupted_just_as_the_gui_is_published(self):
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
        seams = {
            "in the link": (gui_setup.os, "link", after(real_link, lambda source, to: to == self.path)),
            "after publishing": (gui_setup, "publish_new", after(real_publish, lambda draft, to: to == self.path)),
            "after removing the draft": (gui_setup, "_remove_staging", after(real_remove_staging)),
            "before the caller has the result": (gui_setup, "create_gui_luggage", after(real_create))}
        for moment, seam in seams.items():
            with self.subTest(moment=moment):
                with unittest.mock.patch.object(*seam):
                    self.assertEqual(self.install(*NEW_GUI), 1)
                self.assertIn("Interrupted", self.output.getvalue())
                self.assert_fresh_machine()

    def test_interrupted_while_enabling_or_starting(self):
        def ctrl_c():
            raise KeyboardInterrupt
        for verb in ("daemon-reload", "enable", "restart", "show"):
            with self.subTest(verb=verb):
                self.systemd.hooks = {verb: ctrl_c}
                self.assertEqual(self.install(*NEW_GUI), 1)
                self.assertIn("Interrupted", self.output.getvalue())
                self.assert_fresh_machine()

    def test_a_closed_terminal_or_a_kill_cleans_up_too_and_a_second_ctrl_c_does_not_cut_it(self):
        before = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        for number in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=number):
                self.systemd.hooks = {"enable": lambda: os.kill(os.getpid(), number),
                                      "stop": lambda: os.kill(os.getpid(), signal.SIGINT),
                                      "disable": lambda: os.kill(os.getpid(), signal.SIGINT)}
                self.assertEqual(self.install(*NEW_GUI), 1)
                self.assert_fresh_machine()
                self.assertEqual({n: signal.getsignal(n) for n in before}, before)

    def test_what_was_there_before_stays(self):
        """A GUI setup, an earlier unit and its state: a failed run gives all of it back."""
        self.create(*NEW_GUI)
        gui = self.read(self.path)
        for enabled, active in ((True, True), (True, False), (False, False)):
            with self.subTest(enabled=enabled, active=active):
                self.write_unit(self.OLD_UNIT)
                self.systemd.calls.clear()
                self.systemd.enabled, self.systemd.active = enabled, active
                self.systemd.fail = {"restart": 1}
                self.assertEqual(self.install(secrets=[PASS]), 1, self.output.getvalue())
                self.assertEqual(self.read(self.unit).decode(), self.OLD_UNIT)
                self.assertEqual((self.systemd.enabled, self.systemd.active), (enabled, active))
                self.assertEqual("disable" in self.systemd.verbs(), not enabled)
                self.assertEqual(self.read(self.path), gui)

    def test_a_gui_that_does_not_open_stops_it_and_is_kept(self):
        self.create(*NEW_GUI)
        gui = self.read(self.path)
        self.assertEqual(self.install(secrets=["wrong"]), 1)
        self.assertEqual(self.read(self.path), gui)
        self.assertFalse(os.path.lexists(self.unit))
        self.assertFalse({"enable", "restart", "daemon-reload"} & set(self.systemd.verbs()))

    def test_an_undo_that_cannot_finish_says_what_is_left(self):
        self.systemd.fail = {"restart": 1, "disable": 1}
        self.assertEqual(self.install(*NEW_GUI), 1)
        self.assertIn("could be undone", self.output.getvalue())
        self.assertIn("disable", self.output.getvalue())
        self.assertFalse(os.path.lexists(self.path))


class TestPrintOnly(TrayBase):
    def test_install_shows_and_changes_nothing(self):
        before = tg.snapshot(self.dir)
        self.assertEqual(self.install(print_only=True), 0)
        said = self.output.getvalue()
        for words in ("set up the GUI", self.unit, tray_service.MARKER, "--no-idle-exit",
                      f"systemctl --user enable {UNIT}", f"systemctl --user restart {UNIT}"):
            self.assertIn(words, said)
        self.assertEqual((self.systemd.calls, self.systemd.programs), ([], []))
        self.assertEqual(tg.snapshot(self.dir), before)

    def test_uninstall_shows_and_changes_nothing(self):
        self.write_unit(self.OLD_UNIT)
        before = tg.snapshot(self.dir)
        self.assertEqual(self.uninstall(print_only=True), 0)
        self.assertIn(f"systemctl --user disable --now {UNIT}", self.output.getvalue())
        self.assertEqual((self.systemd.calls, self.systemd.programs), ([], []))
        self.assertEqual(tg.snapshot(self.dir), before)


class TestUninstall(TrayBase):
    def test_it_removes_the_unit_and_keeps_the_gui_setup(self):
        self.assertEqual(self.install(*NEW_GUI), 0)
        gui = self.read(self.path)
        other = os.path.join(os.path.dirname(self.unit), "other.service")
        with open(other, "w") as handle:
            handle.write("[Service]\n")
        self.systemd.calls.clear()
        self.assertEqual(self.uninstall(), 0, self.output.getvalue())
        self.assertIn(["disable", "--now", UNIT], self.systemd.calls)
        self.assertEqual(os.listdir(os.path.dirname(self.unit)), ["other.service"])
        self.assertEqual(self.read(self.path), gui)
        self.assertIn("setup is kept", self.output.getvalue())
        self.assertEqual((self.systemd.enabled, self.systemd.active), (False, False))

    def test_not_installed(self):
        self.assertEqual(self.uninstall(), 0)
        self.assertIn("not installed", self.output.getvalue())
        self.assertEqual(self.systemd.verbs(), ["show-environment"])

    def test_the_unit_stays_when_it_cannot_be_stopped(self):
        self.write_unit(self.OLD_UNIT)
        self.systemd.fail = {"disable": 1}
        self.assertEqual(self.uninstall(), 1)
        self.assertEqual(self.read(self.unit).decode(), self.OLD_UNIT)

    def test_the_hint_after_gui_setup(self):
        self.assertIsNone(tray_service.restart_hint())
        self.write_unit(self.OLD_UNIT)
        self.assertIn(f"systemctl --user start {UNIT}", tray_service.restart_hint())
        self.assertEqual(self.systemd.calls, [])


class TestUnitText(unittest.TestCase):
    def test_words_are_quoted_for_systemd(self):
        word = tray_service.systemd_word
        self.assertEqual(word('a b "c" \\ %h $X', command_line=True), '"a b \\"c\\" \\\\ %%h $$X"')
        self.assertEqual(word("%h $X", command_line=False), '"%%h $X"')
        for bad in ("a\nExecStartPre=/bin/false", "a\tb", "a\x7f"):
            with self.assertRaises(tray_service.InstallError):
                word(bad, command_line=True)

    def test_a_program_systemd_would_not_take_goes_through_env(self):
        for program in ("/o'brien/cl", '/a "b"/cl', "/back\\slash/cl"):
            text = tray_service.unit_text([program, "gui"], "/cfg")
            self.assertIn('\nExecStart="/usr/bin/env" ', text)
        self.assertIn('\nExecStart="/a b/cl" "gui"\n', tray_service.unit_text(["/a b/cl", "gui"], "/cfg"))
        with self.assertRaises(tray_service.InstallError):
            tray_service.unit_text(["/a=b's/cl", "gui"], "/cfg")

    @unittest.skipUnless(shutil.which("systemd-analyze"), "no systemd-analyze")
    def test_systemd_accepts_the_unit_and_finds_the_program(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="cl-unit-") as directory:
            os.makedirs(os.path.join(directory, "rt"))
            environment = {"PATH": os.defpath, "HOME": directory, "XDG_RUNTIME_DIR": os.path.join(directory, "rt")}
            for number, name in enumerate(("with space", "it's", 'say "hi"', "per%cent %h", "dol$lar ${HOME}",
                                           "back\\slash", "né")):
                with self.subTest(name=name):
                    program = os.path.join(directory, name, "cl")
                    os.makedirs(os.path.dirname(program))
                    with open(program, "w") as handle:
                        handle.write("#!/bin/sh\n")
                    os.chmod(program, 0o755)
                    unit = os.path.join(directory, f"u{number}", UNIT)
                    os.makedirs(os.path.dirname(unit))
                    with open(unit, "w") as handle:
                        handle.write(tray_service.unit_text([program, "gui"], os.path.dirname(program)))
                    done = subprocess.run(["systemd-analyze", "verify", "--user", "--man=no", unit],
                                          env=environment, capture_output=True, text=True, timeout=60)
                    problems = [line for line in done.stderr.splitlines() if UNIT in line]
                    self.assertEqual(problems, [])


class TestCommandLine(unittest.TestCase):
    def test_the_group_exists_on_both_surfaces(self):
        for surface in ("cli", "shell"):
            for word in ("install", "uninstall"):
                resolution = cli_groups.resolve(["tray", word, "--print-only"], surface)
                self.assertEqual((resolution.kind, resolution.command, resolution.args),
                                 ("command", f"tray-{word}", ["--print-only"]), surface)

    def test_cl_tray_reaches_the_module_with_its_exit_status(self):
        for word, name in (("install", "install"), ("uninstall", "uninstall")):
            for extra, print_only in (([], False), (["--print-only"], True)):
                with unittest.mock.patch.object(sys, "argv", ["cl", "tray", word, *extra]), \
                        unittest.mock.patch.object(tray_service, name, return_value=3) as call, \
                        unittest.mock.patch.object(cli, "_print_system_banner"), \
                        self.assertRaises(SystemExit) as caught:
                    cli.__main__()
                self.assertEqual(caught.exception.code, 3)
                call.assert_called_once_with(print_only=print_only)

    def test_the_prompt_has_it_too(self):
        main = object.__new__(cli.Main)
        for name, method in (("install", cli.Main.tray_install), ("uninstall", cli.Main.tray_uninstall)):
            with unittest.mock.patch.object(tray_service, name, return_value=1) as call:
                self.assertFalse(method(main, print_only="true"))
            call.assert_called_once_with(print_only=True)

    def test_help_lists_it(self):
        for argv in (["help"], ["help", "tray"], ["tray"], ["help", "-v"], []):
            out = io.StringIO()
            with unittest.mock.patch.object(sys, "argv", ["cl", *argv]), unittest.mock.patch("sys.stdout", out), \
                    unittest.mock.patch("cryptoluggage.__main__.print_formatted_text",
                                        lambda text, *a, **k: out.write("".join(f[1] for f in text))), \
                    self.assertRaises(SystemExit):
                cli.__main__()
            self.assertIn("tray", out.getvalue(), argv)


if __name__ == "__main__":
    unittest.main()
