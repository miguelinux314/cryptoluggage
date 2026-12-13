#!/bin/sh
# stdin: a `git archive` tar of the tree to build. Writes cryptoluggage-<version>-x86_64.AppImage to /out.
# Env: SOURCE_DATE_EPOCH (commit time).
set -eu
mkdir /tmp/src /tmp/work
tar -x -C /tmp/src
cd /tmp/src
pip install --quiet /tmp/src
VERSION=$(python -c "import importlib.metadata as m; print(m.version('cryptoluggage'))")

cd /tmp/work
# (the TPM broker's three source files travel as plain files too: `cl tpm info` and `cl tpm install` read them)
# One directory with an executable `cl` and everything it needs (the package's data: web interface, icons).
pyinstaller --noconfirm --clean --name cl --onedir --console \
    --collect-submodules cryptoluggage --collect-data cryptoluggage \
    --collect-submodules fido2 --collect-data fido2 --collect-submodules prompt_toolkit \
    --exclude-module tkinter --exclude-module gi \
    --add-data /tmp/src/cryptoluggage/tpmd/server.py:cryptoluggage/tpmd \
    --add-data /tmp/src/cryptoluggage/tpmd/protocol.py:cryptoluggage/tpmd \
    --add-data /tmp/src/cryptoluggage/tpmd/tpm_ops.py:cryptoluggage/tpmd \
    /usr/local/share/cl_entry.py >/tmp/pyinstaller.log 2>&1 || { tail -40 /tmp/pyinstaller.log; exit 1; }

# fido2 reads this file as soon as its client is loaded: without it no FIDO2 key can open anything
find dist/cl -name public_suffix_list.dat | grep -q . || { echo "the bundle lacks fido2's public_suffix_list.dat" >&2; exit 1; }

APPDIR=/tmp/work/cryptoluggage.AppDir
mkdir -p "$APPDIR/usr/lib" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
cp -a dist/cl "$APPDIR/usr/lib/cl"
cat > "$APPDIR/AppRun" <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/lib/cl/cl" "$@"
RUN
chmod 755 "$APPDIR/AppRun"
rsvg-convert -w 256 -h 256 /tmp/src/cryptoluggage/trayicon/icons/padlock-closed.svg -o "$APPDIR/cryptoluggage.png"
cp "$APPDIR/cryptoluggage.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/cryptoluggage.png"
APPID=io.github.miguelinux314.cryptoluggage
cat > "$APPDIR/$APPID.desktop" <<'DESK'
[Desktop Entry]
Type=Application
Name=cryptoluggage
Comment=Encrypted secrets and files in .lug files
Exec=cl gui
Icon=cryptoluggage
Categories=Utility;Security;
Terminal=true
DESK
mkdir -p "$APPDIR/usr/share/applications" && cp "$APPDIR/$APPID.desktop" "$APPDIR/usr/share/applications/"
# AppStream metadata (the file name and id match the desktop file); the release entry is this build's
mkdir -p "$APPDIR/usr/share/metainfo"
sed -e "s/@VERSION@/$VERSION/" -e "s/@DATE@/$(date -u -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%F)/" \
    /usr/local/share/$APPID.metainfo.xml > "$APPDIR/usr/share/metainfo/$APPID.appdata.xml"
appstreamcli validate --no-net "$APPDIR/usr/share/metainfo/$APPID.appdata.xml" || { echo "invalid AppStream metadata" >&2; exit 1; }

OUT="cryptoluggage-$VERSION-x86_64.AppImage"
ARCH=x86_64 appimagetool --appimage-extract-and-run "$APPDIR" "/tmp/work/$OUT" >/tmp/appimagetool.log 2>&1 \
    || { cat /tmp/appimagetool.log; exit 1; }

echo "--- smoke test: run the AppImage ---"
"/tmp/work/$OUT" --appimage-extract-and-run info --quiet >/dev/null
"/tmp/work/$OUT" --appimage-extract-and-run --help >/dev/null
ls /tmp/work/"$OUT" >/dev/null
python - <<'PY'
import glob, os
f = glob.glob("/tmp/work/*.AppImage")[0]
print(f"{os.path.basename(f)}: {os.path.getsize(f) / 1e6:.1f} MB")
PY
cp "/tmp/work/$OUT" /out/
