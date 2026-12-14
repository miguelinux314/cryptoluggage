#!/bin/sh
# Builds the macOS program with PyInstaller (which has to run on macOS): dist/cryptoluggage-<version>-macos-<arch>.tar.gz,
# holding one folder `cl/` with the executable `cl` in it, for the architecture of the machine that builds it.
#
#   sh container/macos/build.sh
#
# Needs python3 3.10 or later. Not signed with an Apple Developer ID and not notarized: macOS blocks a downloaded copy
# until its quarantine mark is removed (`xattr -dr com.apple.quarantine cl`).
set -eu
cd "$(dirname "$0")/../.."
python -m pip install --quiet --upgrade pip
python -m pip install --quiet . pyinstaller
VERSION=$(python -c "import importlib.metadata as m; print(m.version('cryptoluggage'))")

python -m PyInstaller --noconfirm --clean --name cl --onedir --console \
    --collect-submodules cryptoluggage --collect-data cryptoluggage \
    --collect-submodules fido2 --collect-data fido2 --collect-submodules prompt_toolkit \
    --exclude-module tkinter --exclude-module gi \
    --add-data "$PWD/cryptoluggage/tpmd/server.py:cryptoluggage/tpmd" \
    --add-data "$PWD/cryptoluggage/tpmd/protocol.py:cryptoluggage/tpmd" \
    --add-data "$PWD/cryptoluggage/tpmd/tpm_ops.py:cryptoluggage/tpmd" \
    --distpath dist/macos --workpath build/pyinstaller --specpath build/pyinstaller \
    "$PWD/container/appimage/cl_entry.py"

OUT="dist/cryptoluggage-$VERSION-macos-$(uname -m).tar.gz"
tar -czf "$OUT" -C dist/macos cl
echo "Built $OUT"
