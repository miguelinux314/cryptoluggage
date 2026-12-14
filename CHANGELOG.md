# Changelog for the cryptoluggage project

## v4.0.1 - unreleased

### Added

- A prebuilt program for macOS (Apple Silicon, unsigned), attached to releases like the AppImage and the Windows
  program; the manual's Install page says how to get and run all three.
- Windows support (experimental: automated tests run on Windows, nobody has used it there by hand): one platform module (`cryptoluggage/hostos.py`) for what differs; the terminal size and the hidden passphrase prompt
  on a Windows console; `cl gui` and its set-up under `%LOCALAPPDATA%\cryptoluggage`, with no owner checks where Windows has none;
  other `cl gui` processes found and stopped without `/proc`; a tray icon from `pystray` (`pip install cryptoluggage[tray]`) and
  `cl tray install` / `uninstall` as a login entry in the user's Run key; a hardware key through Windows' own WebAuthn dialogs
  (the same keyslot, salts and credential as on Linux; the credential is never created that way; needs `--fido2` on `cl open`);
  stored paths are `/a/b` on every system. Not on Windows: TPM keyslots (refused with a message), compaction, `0600`.
  GitHub Actions workflow and PyInstaller script for `cl.exe` (`.github/workflows/windows.yml`, `container/windows/`).
- `cl create --low-memory` and `Luggage.create_new(..., low_memory=True)`: a luggage whose passphrase is derived with Argon2id
  at 64 MiB and 3 passes (RFC 9106's second recommendation) instead of 2 GiB and 1, for devices that cannot spare the memory.
  It makes each passphrase guess about 11 times cheaper for whoever holds the file, so creating one prints a warning (and
  the library issues a `LowMemoryKdfWarning`), the strength bar counts the lower cost, `cl info` shows `argon2id
  (low-memory)`, and changing the passphrase keeps the setting. Not the default; documented under "Devices with little RAM"
  in the passphrase page.

### Fixed

- The AppImage lacked a data file of the `fido2` library, so a Luggage with a security-key slot did not open and `cl`
  said that the Luggage file did not exist. A missing file other than the Luggage is now named as such.
- On Windows, a passphrase piped or redirected into `cl` is read from there, as on Linux, instead of from the console.
- The information box says that security-key support is not available when the `fido2` library is incomplete.
- A failed open (a wrong passphrase, a damaged file) closes its database connection at once instead of leaving the file
  open until it happened to be cleaned up.
- Where the output's encoding has no box-drawing characters (a Windows pipe or console in a legacy code page, a
  non-UTF-8 locale), borders are drawn with `+ - |` instead of turning into `?` or ending the command with an error.
- On Windows, the backslashes of a path typed at the `cl open` prompt are no longer dropped.
- `secret export` and `secret import` always use UTF-8, instead of the system's code page on Windows.

### Changed

- **Deletes and overwrites now rebuild the file (compact it)**, because `secure_delete` alone was not enough: SQLite can
  leave a piece of a removed row (still encrypted) in the unused part of a page. A keyslot revocation and a passphrase
  change do it at once, and so does any delete in a Luggage under 50 MiB. A bigger one, where the copy takes seconds,
  waits until 25 deletes or overwrites of secrets and files have piled up, or 10 % of the file is free.
  `secret rm --purge`, `file rm --purge`, `Luggage.purge()` and `cl compact` do it right away. Not on Windows, where
  compaction is not available.
- Manual: the logo is text again, in a bundled monospace font so that it lines up on phones too (the README keeps a picture,
  as GitHub draws it in its own fonts); what you type in the examples has its own colour; the anatomy diagram has the
  decrypt blocks in one column, the master key above the index block, the unlocking options in a green dashed box, the chunks in their own block, and the secret and the document in a dashed RAM box; Signing, Keyslots, Maintenance and
  Utilities have a CLI/GUI switch with screenshots (verify, removing a keyslot, compacting, generating a password).
- `make release` on the branch `dev` makes a checkpoint (`tools/release.py`): the version `.devN` goes up by one and is committed, the commit is tagged `v<X.Y.Z>-dev-<N>`, and
  the sdist, the wheel, the AppImage and the built manual are stored under `releases/<version>/` with notes (the unreleased changelog and the commits since the previous
  checkpoint). Local only: nothing is pushed or published.
- GitHub workflows: `tests-linux.yml`, `tests-windows.yml` and `tests-macos.yml` run on every push to `master` and `dev` (one workflow each, so each system has its own badge in the README): the whole suite on Linux (Python 3.10 and 3.13), and on Windows and macOS the tests written for them plus the library's core tests; the last two are experiments that may fail until they have run once. A failing test's full traceback is in the log and its JUnit report is kept. `build.yml` and `windows.yml` build the sdist, wheel, AppImage, manual and the Windows program on every push to `master` and `dev` (kept as run artifacts,
  nothing published); `release.yml` turns a pushed `v*` tag into a GitHub release: `vX.Y.Z` is the one marked "Latest", checkpoints (`-dev-N`) and candidates (`-rcN`) are
  "Pre-release" and never "Latest"; `docs.yml` publishes the manual only for `vX.Y.Z` tags.
- Windows (written without a Windows machine, not run on one): the core, the web interface, a login-started tray icon and FIDO2 through the Windows WebAuthn
  interface; no TPM and no enforced file permissions there; a draft CI workflow and PyInstaller script. See "Operating systems" in the manual.
- Manual: the Secrets and Files pages are one operation per section (add, import, group, search, show; add, look around, show, extract, move or delete),
  each with its own CLI and GUI example, on sample luggages with a dozen invented secrets and a small tree of files (`doc/manual/content/assets/examples`).
  The `/` in a secret name as the way to group them is documented. In the manual, runs of GUI pictures are carousels with their arrows beside the caption,
  the used control is framed by a HUD-style box instead of an arrow, the CLI | GUI switch is in the title bar, and each view leaves out the other's parts.
- `cl gui`: the **Copy user** and **Copy pass** buttons are one **Copy...** button that offers the lines of the secret (`user:`, `pass:`, ...), like **QR code...**.
- `tools/release.sh` is now `tools/release.py` (the same steps and printed commands).

## v4.0.0 - 2026-12-07

Security-hardening release; major version because of the breaking changes.

### Added
**Format and cryptography**
- Structural privacy: random node ids reshuffled on every write, plus decoys.
- Post-quantum identity: `luggage_id` is an ML-DSA-87 public key; `cl sign` and `cl sign verify` (no passphrase needed).
- Envelope keyslots: one master key wrapped per keyslot, so changing a passphrase rewraps one slot.
- Rollback detection, `cl check` and automatic compaction.

**GUI (`cl gui`)**
- Main view with Secrets, Files, Signatures and Keyslots tabs; several luggages open at once.
- Secrets as CSV and QR codes; PDF preview; a space-efficiency bar with a Compact button (shown at 10% or more reclaimable).
- Tray icon (Open, Lock GUI, Exit) and `cl tray install` to keep it running from login.
- `cl gui setup` and `cl gui reset` (terminal only); one GUI luggage, `webui.lug`.

**Keyslots and hardware**
- TPM keyslot (`machine`, `os`, `session`) through the `cryptoluggage-tpmd` broker, installed with `cl tpm install`;
  warning about bootable drives before sealing; `cl tpm install` fetches `tpm2-tools`; clearer unlock failures.
- FIDO2 keyslot (hmac-secret, touch only by default); several keys can be connected at once.
- Passkey keyslots (WebAuthn PRF), in the GUI and with `cl key add --passkey`.
- One flag per key kind in `key add` and `create`: `--password`, `--fido2-nopin`, `--fido2-pin`, `--tpm-machine`, `--tpm-os`, `--tpm-session`.
- `key list` with DEVICE and DIFFICULTY columns; each keyslot records the host that created it.

**Command line**
- Guided `secret set` with named identities, fields and attachments; richer CSV export and import.
- `luggage backup` writes an independent copy; `secret mv`, `info --keyslots`, `info --identity`; `cl info` shows much more.
- Tab completion and wildcards at the prompt; redesigned help screens.

**Packaging and manual**
- A manual (mkdocs-material) whose examples run for real at build time.
- `make dist` builds the PyPI release; `make appimage` builds a standalone AppImage with the command line and the web
  interface (no tray icon; a TPM broker must be installed with the package).

### Changed (breaking)
- New luggages use `format_version` 2 with Argon2id; format 1 and PBKDF2 can no longer be created (existing ones still open).
- Commands are grouped (`secret`, `file`, `luggage`, `key`, `sign`) and kebab-case: `keys` is `key list`, `key-add` is `key add`,
  `key-revoke` is `key remove`, `passwd` is `key pass`, `tpm-install` is `tpm install`; `sign` and `verify` are top-level.
- Secrets are plain text again; `cl create` exits after creating; key changes need no re-authentication in an open luggage.
- Deleting removes the data at once, big luggages are much faster, no `.bak` copies, compaction is atomic.
- Needs Python 3.10 or later, `cryptography>=48` and `fido2>=2.0`.

### Removed
- Symmetric signing; keyslot labels and `key rename`; `passgen` and `util`; `luggage upgrade` (use `cl open --legacy`);
  `sign export-identity`; the recovery-code keyslot.

### Fixed
- Security review: GUI reset and session handling, passkey and PIN bypasses, tampered legacy files, rollback protection.
- No plaintext is written through links or FIFOs; no unrelated file is replaced when creating, backing up or compacting.
- The TPM broker failed on systemd older than 256; a failed open now releases the file lock.
- `cl create` refuses an existing path before asking for a passphrase.

## v3.1.4 - 2025/12/31

### Added
- `passgen` command to generate strong passwords; full documentation in the README.

### Changed
- `ls` and `tree` filter on the full path, not just the filename.
- `qr` reports invalid usage (too many parameters).

## v3.1.3 - 2025/12/31

### Changed
- Migrated from filelock to portalocker, so no sidecar `.lock` file is needed.
- Extra integrity checks when opening a luggage.

### Fixed
- The luggage is closed and its lock released when a bad password is given.
- New secrets could not be added.

## v3.1.2 - 2025/12/14

### Added
- `passwd` changes a luggage's passphrase.
- `es`/`esecrets` exports all secrets to an unencrypted CSV file; `is` imports that format.

### Changed
- `qr` accepts a filter; `ls` adds wildcards automatically and ignores case; `help` syntax is normalised.
- `icp` refuses to overwrite existing secret files (offers manual deletion) and supports non-broken symlinks.
- Clearer feedback (messages instead of exceptions) in several commands.

### Fixed
- `mv` no longer overwrites existing secret files or moves a directory into itself.
- Forbidden or nonexistent paths now give a clear error instead of a traceback.
