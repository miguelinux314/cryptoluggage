"""Shared PyInstaller `excludes=` list for both the Linux and Windows `cl` specs.

Not part of the cryptoluggage package - pure build plumbing, imported by `cl-linux.spec` and
`cl-windows.spec` (both set `SPECPATH` on `sys.path` before importing it) so the two specs can
never drift apart on what they exclude.

- `fido2` (and everything under it): deliberate exclusion, decided and verified 2026-10-17 (see
  `packaging/portable/README.md` and `ROADMAP.md`'s "Portable / zero-install distribution"
  section). `fido2`'s native HID/USB backend (hidapi/libusb) is a per-OS packaging risk the
  owner explicitly decided not to solve in this first pass. The codebase already degrades
  cleanly when the `fido2` package is missing: `cryptoluggage/fido2_keyslot.py` never imports
  it at module scope, only inside `_require_fido2()`, which turns a missing/wrong-version
  package into a typed `Fido2NotAvailableError`; `cryptoluggage/__main__.py`'s
  `_try_fido2_open()` catches that and falls straight through to the ordinary passphrase
  prompt unless `--fido2` was passed explicitly. Excluding the top-level `fido2` package here
  is enough - PyInstaller's own dependency analysis then never looks at anything `fido2`
  imports internally (its HID backends included), since it never sees the package at all.
- `PIL`/`Pillow` and `fpdf`/`fpdf2`: checked against the actual installed dev environment
  (2026-10-17) - `qrcode` itself does NOT require Pillow to run; cryptoluggage's two call sites
  (`cl secret qr`'s ASCII rendering via `qr.print_ascii()`, and `cl key add-recovery`'s PDF via
  `qr.get_matrix()` drawn as vector rects in `recovery_pdf.py`) never touch a PIL-based image
  backend. BUT `qrcode` ships several optional PIL-based image-backend submodules as part of
  the package itself (`qrcode.image.pil`, `qrcode.image.styledpil`,
  `qrcode.image.styles.moduledrawers.pil`, `qrcode.image.styles.colormasks`), and PyInstaller's
  package-level analysis walks into those too, top-level `import PIL` and all, even though
  cryptoluggage never calls them - confirmed in `packaging/portable/build/linux/cl-linux/
  warn-cl-linux.txt` after a real build: without this exclude, PIL gets pulled in solely
  because of those unused qrcode submodules. Pillow's only OTHER appearance in the dev
  environment is transitively, as a hard `Requires` of the OPTIONAL `pdf` extra's `fpdf2` - not
  in cryptoluggage's own `[project] dependencies`. `recovery_pdf.py` (the `cl key add-recovery`
  PDF feature) is imported lazily from `__main__.py` and already degrades via its own
  `pdf_available()` check when `fpdf` is missing - same lazy-import/typed-degradation shape as
  fido2. Excluding both here keeps the portable binary's scope matching the hard `dependencies`
  list (not the `pdf` extra): `cl secret qr` (ASCII QR) works fully in the portable binary;
  `cl key add-recovery`'s PDF output does not, exactly as it wouldn't on an ordinary
  `pip install cryptoluggage` without `[pdf]`.
"""

EXCLUDED_MODULES = [
    # FIDO2 - see module docstring above.
    "fido2",
    # Pillow / PIL and the `pdf` extra's fpdf2 - see module docstring above.
    "PIL",
    "fpdf",
    "fpdf2",
    # Transitively pulled into the shared dev venv by unrelated tooling (matplotlib's own
    # Pillow dependency chain, image handling libs, etc.) - never imported by cryptoluggage
    # itself, excluded defensively so PyInstaller's analysis never has a reason to chase them.
    "matplotlib",
    "pdf2image",
    "numpy",
]
