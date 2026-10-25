# Portable `cl` binary (PyInstaller, one-file)

A self-contained `cl` executable for carrying on a USB stick and running on someone else's
Linux or Windows machine with nothing pre-installed - no system Python, no `pip install`. See
`ROADMAP.md`'s "Portable / zero-install distribution" section for the design context and the
dated log of what was actually built/tested here.

## Build

Install the build tool (not a runtime dependency of cryptoluggage - either works):

```
pip install pyinstaller
# or, from the repo root:
pip install -e ".[portable]"
```

### Linux

```
pyinstaller packaging/portable/cl-linux.spec \
    --distpath packaging/portable/dist/linux \
    --workpath packaging/portable/build/linux \
    --noconfirm
```

Output: `packaging/portable/dist/linux/cl`. **Built and smoke-tested on Linux, 2026-10-17** -
see "What was tested" below.

### Windows

```
pyinstaller packaging\portable\cl-windows.spec ^
    --distpath packaging\portable\dist\windows ^
    --workpath packaging\portable\build\windows ^
    --noconfirm
```

Output (if it builds cleanly): `packaging/portable/dist/windows/cl.exe`. **Status: WRITTEN,
NEVER BUILT OR RUN.** There is no Windows machine or CI runner available to this change. The
spec follows the exact same shape and exclusions as the Linux one, but nothing about it -
whether it builds, whether the bundled `cryptography` wheel behaves, whether the console
correctly renders the banner's box-drawing/Unicode characters under the default Windows code
page, whether any hidden import is missing - has been verified. Before trusting it: build it on
a real Windows machine or a Windows CI runner and run the same smoke tests listed below through
the actual `cl.exe`.

### macOS

**Not started.** No spec file, no attempt, nothing verified. Deferred along with the rest of
the three-OS portable-distribution idea in `ROADMAP.md` - PyInstaller supports macOS in
principle (code signing/notarization and Gatekeeper on an unsigned one-file binary are the
likely friction points for "carry it to someone else's Mac and just run it"), but that is a
separate pass, not covered by anything in this directory yet.

## What's excluded, and why

- **`fido2`** - excluded from the bundle entirely (PyInstaller `excludes=`, see
  `_excludes.py`). Its native HID/USB backend (hidapi/libusb) is a genuine per-OS packaging
  risk that the owner explicitly decided not to solve in this first pass. This is safe because
  the codebase already degrades cleanly when `fido2` is missing or absent:
  `cryptoluggage/fido2_keyslot.py` never imports it at module scope, only inside
  `_require_fido2()`, which raises a typed `Fido2NotAvailableError` instead of a raw
  `ImportError`; `cryptoluggage/__main__.py`'s `_try_fido2_open()` catches that and falls
  straight through to the ordinary passphrase prompt unless `--fido2` was passed explicitly
  (in which case it reports the missing package clearly and exits non-zero). See
  `skills/luggage/SKILL.md` and `test/test_fido2_keyslot.py` for the mechanics and the
  regression tests that pin this behavior down. TPM support needs no equivalent handling here:
  it is not a pip dependency at all (a subprocess call to a separately-installed `tpm2-tools`
  plus the separately-installed `cryptoluggage-tpmd` daemon), and already falls back to the
  passphrase prompt the same way when unreachable.
- **`PIL`/`Pillow` and `fpdf`/`fpdf2`** - also excluded. Checked against the actual installed
  dev environment (2026-10-17): `qrcode` does not itself require Pillow for anything
  cryptoluggage calls (`cl secret qr`'s ASCII rendering via `qr.print_ascii()`, `cl key
  add-recovery`'s PDF QR via `qr.get_matrix()` drawn as vector rects - neither touches a PIL
  image backend). But `qrcode` ships several *optional* PIL-based image-backend submodules as
  part of the package (`qrcode.image.pil`, `qrcode.image.styledpil`, etc.), and PyInstaller's
  package-level analysis walks into those too - confirmed by a real build:
  `packaging/portable/build/linux/cl-linux/warn-cl-linux.txt` shows PIL getting pulled in
  solely because of those unused submodules, until excluded. Pillow's only other appearance in
  the dev environment is transitively, as a hard `Requires` of the *optional* `pdf` extra's
  `fpdf2` - not part of cryptoluggage's own `[project] dependencies`. `recovery_pdf.py` (the
  `cl key add-recovery` PDF feature) is already imported lazily and already degrades via its
  own `pdf_available()` check when `fpdf` is missing - the same lazy-import/typed-degradation
  shape as `fido2`.
  - **Net effect on functionality**: `cl secret qr` (ASCII QR codes) works fully in the
    portable binary. `cl key add-recovery`'s printable PDF recovery sheet does **not** - same
    as an ordinary `pip install cryptoluggage` without the `[pdf]` extra. This is a deliberate
    scope choice (the portable binary bundles cryptoluggage's hard `dependencies`, not its
    optional extras), not a silent regression.

## What was tested (Linux build, 2026-10-17)

All of the following were run through the built binary itself
(`packaging/portable/dist/linux/cl`), never `python -m cryptoluggage`, against a throwaway
`.lug` file in a scratch directory outside the repo (deleted afterwards):

1. `cl create <path> --exit-after-create` with a throwaway passphrase - created a working
   `format_version 2` Luggage; the "System info" box printed during creation shows `Hardware
   key support : not installed (...)`, i.e. `fido2`'s absence is detected and reported cleanly,
   not a traceback.
2. `cl info <path>` with **no** passphrase - printed the public Luggage header (format version,
   KDF, keyslot count, rollback check) and exited 0.
3. `cl secret set <path> <key>` then `cl secret cat <path> <key>` - round-tripped a secret
   through full encrypt/decrypt: the password shown as "Generated password: ..." during `set`
   matched exactly what `cat` printed back afterwards. (Note: cryptoluggage's interactive
   prompts are piped-stdin-aware only in the sense of treating a non-tty as EOF-with-defaults
   by design - see `_ask_line`'s docstring in `cryptoluggage/__main__.py` - so a piped answer to
   "Type or site"/"Username" is not actually consumed; this is pre-existing behavior confirmed
   identical under plain `python -m cryptoluggage`, not something this packaging work changed,
   and it didn't stop the round-trip from working correctly.)
4. Confirmed `fido2` is genuinely not bundled: `warn-cl-linux.txt` lists `excluded module named
   fido2`, and none of the above commands produced an unhandled exception or traceback at any
   point.
5. `ldd` on the built binary shows only ordinary system libs (`libc`, `libdl`, `libz`,
   `libpthread`) - no bundled interpreter show up as a dynamic dependency, consistent with
   PyInstaller's one-file archive extracting itself to a temp dir at runtime.

All temp files and the throwaway `.lug` were deleted after testing.
