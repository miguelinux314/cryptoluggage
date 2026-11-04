#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl gui [luggage]` (hidden): start the Electron desktop app in gui/ (see gui/README.md).

The app starts `python -m cryptoluggage serve` itself, using this very interpreter."""
import os
import shutil
import subprocess
import sys


def gui_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "gui")


def main(argv) -> int:
    args = [a for a in argv if a not in ("-h", "--help")]
    if len(args) != len(argv):
        print("Usage: cl gui [luggage.lug]\n"
              "Starts the desktop app (Electron, in gui/). First time: cd gui && npm install.")
        return 0
    if len(args) > 1:
        print("Usage: cl gui [luggage.lug]")
        return 2
    directory = gui_dir()
    if not os.path.isfile(os.path.join(directory, "package.json")):
        print(f"The GUI is not here: {directory} has no package.json.")
        return 1
    electron = os.path.join(directory, "node_modules", ".bin", "electron")
    if not os.path.exists(electron):
        print(f"Electron is not installed. Run: cd {directory} && npm install")
        return 1
    command = [electron, directory]
    if args:
        command += ["--", os.path.abspath(os.path.expanduser(args[0]))]
    env = dict(os.environ, CRYPTOLUGGAGE_PYTHON=sys.executable)
    if not shutil.which("node") and not os.path.exists(electron):
        print("Node.js is needed.")
        return 1
    return subprocess.call(command, env=env)
