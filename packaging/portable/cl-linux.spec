# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: one-file `cl` binary for Linux.

Build (from the repo root, with pyinstaller installed in the active environment -
`pip install pyinstaller`, or `pip install cryptoluggage[portable]`):

    pyinstaller packaging/portable/cl-linux.spec --distpath packaging/portable/dist/linux \
        --workpath packaging/portable/build/linux --noconfirm

Output: packaging/portable/dist/linux/cl - a single executable, no system install needed on
the target machine. Built and smoke-tested on Linux 2026-10-17; see
packaging/portable/README.md and ROADMAP.md's "Portable / zero-install distribution" section
for exactly what was run and what wasn't.

Status for this OS: BUILT AND SMOKE-TESTED (see README.md / ROADMAP.md for the exact commands).
"""

import os
import sys

sys.path.insert(0, SPECPATH)
from _excludes import EXCLUDED_MODULES  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(SPECPATH))

block_cipher = None

a = Analysis(
    [os.path.join(SPECPATH, "cl_entry.py")],
    pathex=[REPO_ROOT],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="cl",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
