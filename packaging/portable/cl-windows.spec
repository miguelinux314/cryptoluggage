# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: one-file `cl.exe` binary for Windows.

STATUS: WRITTEN, UNTESTED. There is no Windows machine or CI runner available to this change -
this spec has never been run through PyInstaller on Windows, and `cl.exe` has never been
executed. Treat it as a reasonable starting point, not a verified build. Before relying on it:
build it on a real Windows machine (or a Windows CI runner) and run the same smoke tests as
`cl-linux.spec` (see packaging/portable/README.md) through the actual `cl.exe` - `cl create`,
`cl secret set`/`cl secret cat` round-trip, `cl info` with no passphrase - and fix whatever
PyInstaller/Windows-specific issue comes up (hidden imports, DLL bundling, console code page/
encoding for the box-drawing banner characters, etc. - none of this has been looked at yet).

Build (from the repo root, in a Windows PowerShell/cmd with pyinstaller installed - `pip install
pyinstaller`, or `pip install cryptoluggage[portable]`):

    pyinstaller packaging\\portable\\cl-windows.spec --distpath packaging\\portable\\dist\\windows ^
        --workpath packaging\\portable\\build\\windows --noconfirm

Output (if it builds cleanly, UNVERIFIED): packaging/portable/dist/windows/cl.exe - intended to
be a single executable, no system Python install needed on the target machine.

Same exclusions as cl-linux.spec (see _excludes.py for why): `fido2` (its native HID/USB
backend is a per-OS packaging risk explicitly deferred - see ROADMAP.md's "Portable /
zero-install distribution" section and skills/luggage/SKILL.md), `PIL`/`fpdf` (the optional
`pdf` extra's recovery-PDF feature, not needed by `cl secret qr`'s ASCII QR path). Both are
already handled by graceful in-code degradation (`Fido2NotAvailableError`,
`recovery_pdf.pdf_available()`), not by anything in this spec.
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
    icon=None,
)
