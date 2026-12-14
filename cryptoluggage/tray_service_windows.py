# -*- coding: utf-8 -*-
"""`cl tray install` / `cl tray uninstall` on Windows (written without a Windows machine: tested there only by
the automated tests, never used by hand).

The Linux side (tray_service.py) makes `cl gui` a systemd user service. Windows has no equivalent that needs no
administrator, so this does the nearest thing: a value in the current user's Run key
(HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run), which starts `cl gui --no-browser --no-idle-exit`
at every login, and starts it now. The tray icon is part of `cl gui` (tray_windows.py). Nothing needs elevation and
nothing outside the user's own registry hive is touched. Compared with the Linux service there is no restart after a
crash (the tray's "Exit" and a crash both leave it stopped until the next login), and no `systemctl status`: Settings >
Apps > Startup lists and can switch off the entry.

The GUI is set up first (or its set-up checked) exactly as on Linux, and everything this run did is undone if it fails.

Every registry access goes through a RunKey and every process start through `start`, so the tests replace them.
"""
import os
import subprocess
import time
import types

from cryptoluggage import gui_place, gui_setup, hostos

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "CryptoluggageGUI"        # ours by name: a value of another name is never touched
START_CHECKS, START_CHECK_SECONDS = 6, 0.5      # how long the new process must stay up to count as started

# CreateProcess flags: no console window, not in this console's process group, not tied to it
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000


class InstallError(Exception):
    pass


class RunKey:
    """The one value of the user's Run key that is ours."""

    def get(self) -> "str | None":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH) as key:
                value, _kind = winreg.QueryValueEx(key, VALUE_NAME)
        except FileNotFoundError:
            return None
        return value if isinstance(value, str) else None

    def set(self, command_line: str) -> None:
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, command_line)

    def delete(self) -> None:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, VALUE_NAME)
        except FileNotFoundError:
            pass


def _without_console(program: str) -> str:
    """The windowed twin of a console program, when there is one (pythonw.exe beside python.exe, clw.exe beside cl.exe):
    started at login, the console one would show a black window for as long as it runs."""
    folder, name = os.path.split(program)
    twin = {"python.exe": "pythonw.exe", "cl.exe": "clw.exe"}.get(name.lower())
    if twin and os.path.isfile(os.path.join(folder, twin)):
        return os.path.join(folder, twin)
    return program


def service_command() -> list:
    """The words that run the `cl` in use as a login program: no console window, no terminal needed."""
    command = gui_setup.cl_command()
    return [_without_console(command[0]), *command[1:], "gui", "--no-browser", "--no-idle-exit"]


def command_line(words: list) -> str:
    return subprocess.list2cmdline(words)


def start(words: list) -> subprocess.Popen:
    """Start `cl gui` now, detached from this terminal (it goes on when the terminal is closed)."""
    return subprocess.Popen(words, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                            close_fds=True)


def _wait_until_running(process, sleep=time.sleep) -> None:
    for _ in range(START_CHECKS):
        sleep(START_CHECK_SECONDS)
        if process.poll() is not None:
            raise InstallError(f"`cl gui` did not stay up (it ended with status {process.returncode}). Is another `cl "
                               "gui` running? Close it first (its tray icon has Exit), then install again.")


def install(print_only: bool = False, registry=None, start=start, sleep=time.sleep) -> int:
    registry = registry or RunKey()
    try:
        words = service_command()
        gui_path = _default_gui_path()
        text = command_line(words)
        if print_only:
            print("cl tray install would (nothing is changed now):\n"
                  + (f"1. check that the GUI's setup {gui_path} opens (it is kept as it is)" if os.path.lexists(gui_path)
                     else f"1. set up the GUI ({gui_path}), asking in the terminal how it is to be unlocked")
                  + f"\n2. set the value {VALUE_NAME} of HKEY_CURRENT_USER\\{RUN_KEY_PATH} to:\n  {text}\n"
                  "3. start that command now, without a console window\n"
                  "and, if any of this fails, undo what it did.")
            return 0
        before = registry.get()
    except (InstallError, gui_place.NoAccountHome) as ex:
        print(f"Nothing was installed. {ex}")
        return 1

    from cryptoluggage import tray_service, web
    web._migrate_old_name(gui_path)
    run = types.SimpleNamespace(gui=None)          # what tray_service._set_up_or_check_gui fills in
    written, process = False, None
    try:
        tray_service._set_up_or_check_gui(run, gui_path)             # before anything is registered or started
        written = True
        registry.set(text)
        process = start(words)
        _wait_until_running(process, sleep)
        if not os.path.isfile(gui_path):
            raise InstallError(f"The GUI's setup {gui_path} is not there any more.")
    except BaseException as ex:
        problems = []
        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError as error:
                problems.append(f"Could not stop the new `cl gui` (process {process.pid}): {error}")
        if written:
            try:
                registry.delete() if before is None else registry.set(before)
            except OSError as error:
                problems.append(f"Could not restore the login entry {VALUE_NAME}: {error}")
        if run.gui is not None:
            try:
                run.gui.undo()
            except OSError as error:
                problems.append(f"Could not remove the new GUI setup {run.gui.path}: {error}")
        reason = ("Interrupted." if isinstance(ex, (KeyboardInterrupt, EOFError))
                  else str(ex) if isinstance(ex, (InstallError, tray_service.InstallError, gui_setup.SetupError)) else f"{type(ex).__name__}: {ex}")
        print(f"\nThe tray service was NOT installed. {reason}")
        if problems:
            print("Not everything this run did could be undone:\n" + "\n".join(f"- {line}" for line in problems))
        else:
            print("What this run had done was undone.")
        if not isinstance(ex, (Exception, KeyboardInterrupt)):
            raise
        return 1
    print(f"Installed and started: {text}\n"
          "  it starts at every login (Settings > Apps > Startup lists it and can switch it off)\n"
          "  the GUI: http://localhost:10099/ (or click the tray icon)\n"
          "  remove it with: cl tray uninstall")
    return 0


def _default_gui_path() -> str:
    from cryptoluggage import web
    return web.default_webui_path()


def uninstall(print_only: bool = False, registry=None, stop=None) -> int:
    registry = registry or RunKey()
    if print_only:
        print("cl tray uninstall would (nothing is changed now):\n"
              f"  stop every running `cl gui` of this user\n  delete the value {VALUE_NAME} of "
              f"HKEY_CURRENT_USER\\{RUN_KEY_PATH}\nThe GUI's setup is kept.")
        return 0
    try:
        before = registry.get()
        if before is None:
            print(f"The tray service is not installed ({VALUE_NAME} is not in the Run key). Nothing was changed.")
            return 0
        if stop is None:
            from cryptoluggage import web
            stop = web.stop_other_guis
        stop()
        registry.delete()
    except OSError as ex:
        print(f"The tray service was not uninstalled. {ex}")
        return 1
    print(f"Stopped and removed the login entry {VALUE_NAME}.")
    try:
        gui_path = _default_gui_path()
    except gui_place.NoAccountHome:
        return 0
    if os.path.lexists(gui_path):
        print(f"The GUI's setup is kept ({gui_path}): `cl gui` uses it as before.")
    return 0
