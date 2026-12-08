# -*- coding: utf-8 -*-
"""`cl tray install` / `cl tray uninstall`: `cl gui` with its tray icon as a systemd USER service (never root).

Installing sets up the GUI (cryptoluggage/gui_setup.py) when it is not set up yet, or checks that the existing setup
opens, then writes the unit, enables it and starts it. On any failure, a Ctrl+C included, it undoes what this run did
and nothing else. Uninstalling stops, disables and removes the unit; the GUI's setup is kept.

Every command this module runs goes through _run, so the tests replace it.
"""
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

import cryptoluggage
from cryptoluggage import gui_place, gui_setup, hostos

UNIT_NAME = "cryptoluggage-gui.service"
MARKER = "# Installed by `cl tray install`"
# the unit that systemd/install.sh of earlier source trees wrote: ours too, so installing replaces it
_SCRIPT_MARKER = "installed by systemd/install.sh"
START_CHECKS, START_CHECK_SECONDS = 8, 0.5         # how long the service must stay up to count as started

UNIT_TEMPLATE = """\
{marker}: `cl gui` in the background, with its tray icon, from login on. `cl tray uninstall`
# removes it; installing again rewrites it. The browser is not opened at start: the tray icon opens a tab when clicked.
[Unit]
Description=Cryptoluggage web GUI and its tray icon
PartOf=graphical-session.target
After=graphical-session.target

[Service]
Type=simple
# not for the GUI's own setup, which has one fixed place under the account's home directory: it keeps the machine's
# records about the other luggages the GUI opens where the shell that installed this keeps them
Environment={environment}
ExecStart={command}
# it comes back whenever it exits (a crash, `kill`); it does not stop by itself when nobody uses it
Restart=always
RestartSec=2s
# but not when the GUI is not set up: there is no terminal here to set it up in, so restarting cannot help
RestartPreventExitStatus={no_gui}
# a user's own session service, nothing to read outside the home directory
NoNewPrivileges=yes
PrivateTmp=no

[Install]
WantedBy=graphical-session.target
"""

_TRAY_PROBE = """\
import gi
for name in ("Gio", "GLib", "GdkPixbuf"):
    gi.require_version(name, "2.0")
from gi.repository import Gio, GLib, GdkPixbuf
GdkPixbuf.Pixbuf.new_from_file_at_size(sys.argv[1], 16, 16)
try:
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    found = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                          GLib.Variant("(s)", ("org.kde.StatusNotifierWatcher",)), None, Gio.DBusCallFlags.NONE,
                          3000, None).unpack()[0]
except GLib.Error:
    found = False
print("tray" if found else "no-tray-host")
"""


class InstallError(Exception):
    pass


def _run(argv, **kwargs) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=60, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as ex:
        return subprocess.CompletedProcess(argv, 127, "", str(ex))


def _systemctl(*words) -> subprocess.CompletedProcess:
    return _run(["systemctl", "--user", *words])


def _systemctl_or_fail(*words) -> None:
    done = _systemctl(*words)
    if done.returncode != 0:
        raise InstallError(f"`systemctl --user {' '.join(words)}` failed: "
                           f"{(done.stderr or done.stdout).strip() or done.returncode}")


def config_home() -> str:
    """This shell's configuration home (XDG_CONFIG_HOME)."""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.abspath(base)


def unit_path(base: str = None) -> str:
    return os.path.join(base or config_home(), "systemd", "user", UNIT_NAME)


def _manager_config_home(environment: str) -> str:
    """Where the user's systemd looks for units: its own XDG_CONFIG_HOME (`systemctl --user show-environment`), which
    need not be this shell's."""
    for line in environment.splitlines():
        if line.startswith("XDG_CONFIG_HOME=") and os.path.isabs(line.split("=", 1)[1]):
            return line.split("=", 1)[1]
    return os.path.join(os.path.expanduser("~"), ".config")


def _user_systemd() -> str:
    """The environment of the user's systemd; InstallError when there is none to talk to."""
    if shutil.which("systemctl") is None:
        raise InstallError("There is no systemd user session here: `systemctl` is not found.")
    done = _systemctl("show-environment")
    if done.returncode != 0:
        raise InstallError("There is no systemd user session here (`systemctl --user` does not work: "
                           f"{(done.stderr or '').strip() or done.returncode}). Run this in your own login session, "
                           "not through su or sudo.")
    return done.stdout


def systemd_word(text: str, command_line: bool) -> str:
    """`text` as one quoted word of a unit file: C-style escapes, no %-specifiers, and in a command line (ExecStart)
    no $-variables either."""
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise InstallError(f"A unit file cannot hold the control characters in {text!r}.")
    text = text.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    if command_line:
        text = text.replace("$", "$$")
    return f'"{text}"'


def service_command() -> list:
    """The words that run the `cl` in use, checked to work in a service (no shell, no PYTHONPATH, another directory)."""
    command = gui_setup.cl_command()
    if command[1:]:                                      # `python -m cryptoluggage`: is it installed for that python?
        environment = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
        done = _run([*command[:-2], "-c", "import cryptoluggage; print(cryptoluggage.__file__)"], cwd="/",
                    env=environment)
        if done.returncode != 0 or os.path.realpath(done.stdout.strip()) != os.path.realpath(cryptoluggage.__file__):
            raise InstallError("This cryptoluggage is not installed for the service to run (it was started from a "
                               "source directory). Install it (pip or pipx) and run that installation's "
                               "`cl tray install`.")
    return [*command, "gui", "--no-browser", "--no-idle-exit"]


def unit_text(command: list, base: str) -> str:
    program, *arguments = command
    if any(c in program for c in "\\\"'"):
        # systemd refuses such a name for a program, but not for an argument: env runs it
        if "=" in program:
            raise InstallError(f"A unit file cannot run a program at {program!r}.")
        program, arguments = "/usr/bin/env", [program, *arguments]
    # The first word is the program: systemd takes it as it is, without variable expansion.
    words = [systemd_word(program, command_line=False)] + [systemd_word(w, command_line=True) for w in arguments]
    return UNIT_TEMPLATE.format(marker=MARKER, command=" ".join(words), no_gui=gui_setup.EXIT_NO_GUI,
                                environment=systemd_word(f"XDG_CONFIG_HOME={base}", command_line=False))


def _read_unit(path: str) -> "str | None":
    """The text of the unit at `path`; None when there is nothing there. InstallError for anything this program did
    not write: it is neither replaced nor removed."""
    if not os.path.lexists(path):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise InstallError(f"{path} is a link or not a regular file (a masked unit?): it was not made by "
                           "`cl tray install` and is left alone. Remove it yourself first.")
    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    if not text.startswith(MARKER) and _SCRIPT_MARKER not in text:
        raise InstallError(f"{path} was not made by `cl tray install` and is left alone. Remove it yourself first.")
    return text


def _write_unit(path: str, text: str, replace: bool) -> None:
    descriptor, draft = tempfile.mkstemp(prefix=".cl-unit-", dir=os.path.dirname(path))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(draft, 0o644)
        if replace:
            os.replace(draft, path)
        else:
            gui_setup.publish_new(draft, path)
    finally:
        if os.path.lexists(draft):
            os.remove(draft)


def _wait_until_running() -> None:
    for _ in range(START_CHECKS):
        time.sleep(START_CHECK_SECONDS)
        done = _systemctl("show", "--property=ActiveState", "--property=SubState", UNIT_NAME)
        state = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
        if done.returncode != 0 or (state.get("ActiveState"), state.get("SubState")) != ("active", "running"):
            raise InstallError(
                f"The service did not stay up (state: {state.get('ActiveState', '?')}/{state.get('SubState', '?')}). Is "
                f"another `cl gui` running? Its messages: journalctl --user -u {UNIT_NAME}")


def environment_notes() -> list:
    """What will not work as hoped although the service can be installed: no graphical session, no tray."""
    notes = []
    if _systemctl("is-active", "graphical-session.target").stdout.strip() != "active":
        notes.append("There is no graphical session (graphical-session.target is not active). The service starts at "
                     "login with that target; a desktop that never activates it will not start it by itself.")
    from cryptoluggage import web
    python = web.SYSTEM_PYTHON if os.path.exists(web.SYSTEM_PYTHON) else shutil.which("python3")
    icon = os.path.join(os.path.dirname(web.TRAY_SCRIPT), "icons", "padlock-closed.svg")
    done = _run([python, "-I", "-c", _TRAY_PROBE, icon]) if python else None
    if done is None or done.returncode != 0:
        last = ((done.stderr or "").strip().splitlines() or [""])[-1] if done else "no system python3"
        notes.append("There is NO tray icon support: it needs python3-gi and librsvg for "
                     f"{python or '/usr/bin/python3'} ({last}). The service works, without an icon, until they are "
                     "installed and it is restarted.")
    elif done.stdout.strip() != "tray":
        notes.append("No system tray was found now (no StatusNotifierItem host: KDE Plasma has one, GNOME needs the "
                     "AppIndicator extension). The icon shows up when there is one.")
    return notes


def restart_hint() -> "str | None":
    """After `cl gui setup`: an installed service that stopped for lack of a setup does not come back by itself."""
    try:
        if _read_unit(unit_path()) is None:
            return None
    except (InstallError, OSError):
        return None
    return (f"The background service is installed. If it is not running (it stops while the GUI is not set up), start "
            f"it with: systemctl --user start {UNIT_NAME}")


def _as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


_ROOT_MESSAGE = ("`cl tray` manages a service of your own user: run it as yourself, not as root and not with sudo.")


class _Interruptible:
    """While installing, SIGTERM and SIGHUP (a closed terminal) interrupt like Ctrl+C, so the clean-up runs. Only the
    first one does: a closed terminal may send more than one, and a further one must not cut that clean-up short."""

    def __enter__(self):
        self.previous = {}
        received = []

        def interrupt(signum, frame):
            if not received:
                received.append(signum)
                raise KeyboardInterrupt
        for name in ("SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            if number is not None:
                try:
                    self.previous[number] = signal.signal(number, interrupt)
                except ValueError:              # not the main thread
                    pass
        return self

    def __exit__(self, *exc):
        for number, handler in self.previous.items():
            signal.signal(number, handler)
        return False


class _Installation:
    """What one run of `cl tray install` did, so that exactly that can be undone."""

    def __init__(self, path):
        self.path = path
        self.gui = None                    # gui_setup.Created, only for a setup this run made
        self.directories = []
        self.before = None                 # the unit's earlier text
        self.enabled_before = self.active_before = False
        self.written = None                # the text this run wrote
        self.enabled = self.started = False

    def undo(self) -> list:
        """Returns what could not be undone."""
        problems = []

        def step(*words):
            done = _systemctl(*words)
            if done.returncode != 0:
                problems.append(f"`systemctl --user {' '.join(words)}` failed: {(done.stderr or '').strip()}")
        try:
            if self.written is not None:
                if self.started and not self.active_before:
                    step("stop", UNIT_NAME)
                if self.enabled and not self.enabled_before:
                    step("disable", UNIT_NAME)
                if self.before is None:
                    if os.path.lexists(self.path) and _read_unit(self.path) == self.written:
                        os.remove(self.path)
                else:
                    _write_unit(self.path, self.before, replace=True)
                step("daemon-reload")
                if self.started and self.active_before:
                    step("restart", UNIT_NAME)          # back to running the earlier unit
                elif self.started:
                    _systemctl("reset-failed", UNIT_NAME)    # nothing to say if there was nothing failed
        except (InstallError, OSError) as ex:
            problems.append(str(ex))
        gui_setup._remove_empty(self.directories)
        if self.gui is not None:
            try:
                self.gui.undo()
            except OSError as ex:
                problems.append(f"Could not remove the new GUI setup {self.gui.path}: {ex}")
        return problems


def _set_up_or_check_gui(run: _Installation, gui_path: str) -> None:
    if os.path.lexists(gui_path):
        print(gui_setup.check_gui_opens(gui_path))          # kept as it is, never made again
        return
    if not gui_setup.is_interactive():
        raise InstallError("Installing sets up the GUI, which asks how it is to be unlocked: run it in a terminal.")
    # run.gui is set before the luggage is published, so that undo() covers an interruption at any point after it
    gui_setup.create_gui_luggage(gui_path, record=lambda created: setattr(run, "gui", created))
    print(f"The GUI is set up: {gui_path}")


def install(print_only: bool = False) -> int:
    if hostos.is_windows():
        from cryptoluggage import tray_service_windows
        return tray_service_windows.install(print_only=print_only)
    try:
        if print_only:
            return _print_install()
        if _as_root():
            raise InstallError(_ROOT_MESSAGE)
        command = service_command()
        from cryptoluggage import web
        gui_path = web.default_webui_path()
        path = unit_path(_manager_config_home(_user_systemd()))
        text = unit_text(command, config_home())
        run = _Installation(path)
        run.before = _read_unit(path)
        run.enabled_before = _systemctl("is-enabled", UNIT_NAME).stdout.strip() == "enabled"
        run.active_before = _systemctl("is-active", UNIT_NAME).stdout.strip() == "active"
        for note in environment_notes():
            print(f"Note: {note}")
    except (InstallError, gui_place.NoAccountHome) as ex:
        print(f"Nothing was installed. {ex}")
        return 1

    web._migrate_old_name(gui_path)
    try:
        with _Interruptible():
            _set_up_or_check_gui(run, gui_path)             # before anything is enabled or started
            run.directories = gui_setup._make_directories(os.path.dirname(path))
            run.written = text                              # before writing: undo() only removes what holds this text
            _write_unit(path, text, replace=run.before is not None)
            _systemctl_or_fail("daemon-reload")
            run.enabled = True                              # from here on, also if interrupted half way
            _systemctl_or_fail("enable", UNIT_NAME)
            run.started = True
            _systemctl_or_fail("restart", UNIT_NAME)        # an updated unit takes effect at once
            _wait_until_running()
            if not os.path.isfile(gui_path):
                raise InstallError(f"The GUI's setup {gui_path} is not there any more.")
    except BaseException as ex:
        previous = None
        try:
            previous = signal.signal(signal.SIGINT, signal.SIG_IGN)     # a second Ctrl+C must not cut the clean-up
        except ValueError:
            pass
        try:
            problems = run.undo()
        finally:
            if previous is not None:
                signal.signal(signal.SIGINT, previous)
        reason = ("Interrupted." if isinstance(ex, (KeyboardInterrupt, EOFError))
                  else str(ex) if isinstance(ex, (InstallError, gui_setup.SetupError)) else f"{type(ex).__name__}: {ex}")
        print(f"\nThe tray service was NOT installed. {reason}")
        if problems:
            print("Not everything this run did could be undone:\n" + "\n".join(f"• {line}" for line in problems))
        else:
            print("What this run had done was undone.")
        if not isinstance(ex, (Exception, KeyboardInterrupt)):
            raise
        return 1
    print(f"Installed and started {path}\n  it runs: {shlex.join(command)}\n"
          f"  status: systemctl --user status {UNIT_NAME}\n"
          "  the GUI: http://localhost:10099/ (or click the tray icon)\n"
          "  remove it with: cl tray uninstall")
    return 0


def _print_install() -> int:
    from cryptoluggage import web
    try:
        command = service_command()
        gui_path = web.default_webui_path()
    except (InstallError, gui_place.NoAccountHome) as ex:
        print(f"`cl tray install` would refuse here. {ex}")
        return 1
    print("cl tray install would (nothing is changed now):\n"
          + (f"1. check that the GUI's setup {gui_path} opens (it is kept as it is)" if os.path.lexists(gui_path)
             else f"1. set up the GUI ({gui_path}), asking in the terminal how it is to be unlocked")
          + f"\n2. write {unit_path()}:\n\n{unit_text(command, config_home())}\n3. run:\n"
          f"  systemctl --user daemon-reload\n  systemctl --user enable {UNIT_NAME}\n"
          f"  systemctl --user restart {UNIT_NAME}\n"
          "and, if any of this fails, undo what it did.")
    return 0


def uninstall(print_only: bool = False) -> int:
    if hostos.is_windows():
        from cryptoluggage import tray_service_windows
        return tray_service_windows.uninstall(print_only=print_only)
    if print_only:
        print("cl tray uninstall would (nothing is changed now):\n"
              f"  systemctl --user disable --now {UNIT_NAME}\n  remove {unit_path()}\n"
              "  systemctl --user daemon-reload\nThe GUI's setup is kept.")
        return 0
    try:
        if _as_root():
            raise InstallError(_ROOT_MESSAGE)
        path = unit_path(_manager_config_home(_user_systemd()))
        if _read_unit(path) is None:
            print(f"The tray service is not installed ({path} does not exist). Nothing was changed.")
            return 0
        _systemctl_or_fail("disable", "--now", UNIT_NAME)
        os.remove(path)
        _systemctl_or_fail("daemon-reload")
        _systemctl("reset-failed", UNIT_NAME)
    except (InstallError, OSError) as ex:
        print(f"The tray service was not uninstalled. {ex}")
        return 1
    from cryptoluggage import web
    print(f"Stopped, disabled and removed {path}.")
    try:
        gui_path = web.default_webui_path()
    except gui_place.NoAccountHome:
        return 0
    if os.path.lexists(gui_path):
        print(f"The GUI's setup is kept ({gui_path}): `cl gui` uses it as before.")
    return 0
