# Changelog for the cryptoluggage project

## v4.0.1 - Under development

### Added
- **`cl gui` main view**: open luggages show two columns (Secrets, Files, Signatures, Keyslots tabs, search, tree/list/icon views).
- **`cl gui` several luggages at once**: switch or lock each one from a list; Lock GUI locks all. The HTTP API now needs a luggage id.
- **`cl gui` secrets and files**: CSV export/import of secrets, QR code of a secret line, root folder selectable, system file dialogs.
- **`cl gui` luggage information**: space-efficiency bar with a Compact button (shown at 10% or more reclaimable); PDFs preview in-page.
- **`cl gui` tray icon** (green locked, orange open) with Open, Lock GUI and Exit; `--no-tray` / `CRYPTOLUGGAGE_NO_TRAY` disable it.
- **`cl gui setup`** and **`cl gui reset`**: the GUI luggage is set up or reset from a terminal only (reset asks for the word `RESET`).
- **`cl tray install` / `uninstall`**: run `cl gui` with its tray as a systemd user service (`--print-only`; untested on real systemd).
- **Passkey keyslots** (WebAuthn PRF): enrol and unlock in `cl gui`; `cl key add --passkey` enrols one on a roaming FIDO2 key.
- **`cl create --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os`**: Luggage whose only keyslot is hardware (`HARDWARE` to confirm).
- **Keyslot flags**: `cl key add --password | --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os | --tpm-session`; `key rm` works.
- **Keyslot host**: each keyslot records the hostname that created it (shown in `key list`); short ids accepted by `key remove`.
- **`cl info --keyslots`** (and `cryptoluggage.keyslot_kinds(path)`) lists keyslot kinds as JSON; `cl info --fido2` lists connected keys.
- **`cl info <luggage> --identity`** prints the identity public key; `cl verify --luggage-path` needs no passphrase.
- **Prompt**: Tab completion, several arguments and wildcards for `cat`, `icat`, `scat`, `qr`, `ecp` and `icp`.
- **`cl secret mv`** (`smv`) renames a secret without overwriting another.
- **TPM**: boot-media warning (`BOOTUSB` to confirm) before sealing a PCR-bound slot; `cl tpm install` installs `tpm2-tools` if missing.
- **TPM**: `cl tpm info` flags an outdated installed broker; failed TPM unlocks give a one-line reason.
- **Manual** (mkdocs-material, examples run at build time) with a new front page; `make dist` builds the PyPI release in a container.

### Changed
- **Deleting** files and folders now removes their data from the file at once; big luggages (imports, backup, check) are much faster.
- **Key changes** need no re-authentication in an open luggage (`cl key pass`, `key remove`, the GUI's change passphrase).
- **`sign` and `verify`** are top-level commands (`cl sign <luggage> <file>`, `cl verify <file> <sig> ...`), replacing `cl sign verify`.
- **`cl gui`**: single luggage `~/.config/cryptoluggage/webui.lug` (was `manager.lug`, renamed); an old setup elsewhere is not used.
- **`cl gui`** opens `http://localhost:10099/`, also listens on `[::1]`; creating a luggage returns you to the front page.
- **Secrets are plain text again** (name and `key: value` lines); `secret set` is a text editor with `Ctrl+G` password generation.
- **FIDO2**: several keys connected at once can open by touch (first touch wins); new credentials use the name `cryptoluggage`.
- **`cl create`** exits after creating; `--exit-after-create` is gone. An empty passphrase in `cl gui` needs an explicit checkbox.
- **`cl open --legacy`** is the only way to upgrade format 1 or pre-3.1.0 files (typed `UPGRADE`); it refuses unsafe files first.
- **No `.bak` copy** is written by `key pass` or upgrades; use `cl luggage backup`. Compaction never makes a file bigger.
- **Help screens**: new groups, cards listing every argument, compact `cl help -v`, usage errors as boxes, `gui` in its own block.
- The format version shows as just "2"; the file no longer stores a plaintext write counter.

### Removed
- **`cl passgen`** and the `util` group: `secret set` generates a password when left blank; `info` moved to the `luggage` group.
- **`cl luggage upgrade`** (use `cl open --legacy`); **`cl sign export-identity`** (use `cl info --identity`); **recovery-code keyslot**.
- **`key add --fido2`, `--type` and `--mode`**: use the per-kind flags above.
- **`cl gui`**: the web first-run screen, `gui-location.json`, `--config-home`, the Lock luggage button (use the per-luggage padlock).

### Fixed
- **Security**: `cl gui` reset needs the session token; passkey, PIN and unlock-throttle bypasses closed; reload no longer closes a luggage.
- **Security**: a wrong security-key PIN costs exactly one retry; `cl gui` also refuses to send a PIN when 2 or fewer retries remain.
- **Security**: a tampered pre-3.1.0 file can no longer alter library settings while being read with `cl open --legacy`.
- **Security**: luggages with a mismatched `luggage_id` are refused (rollback protection); upgrade refuses non-text format 1 secrets.
- **Security**: plaintext is never written through links, FIFOs or devices; `sign`, `verify` and file reads no longer hang on a FIFO.
- **Security**: creating, backing up, compacting or exporting never replaces or deletes an unrelated file, link or `.bak`.
- **Writes** that fail or are interrupted are rolled back whole; compaction is atomic and cleans up leftovers from killed runs.
- **Folders**: moving a folder below itself, importing into the root, `backup` adding an empty-named folder, and a half-failed import fixed.
- **TPM installer**: safer `PATH`, reinstall replaces a running broker; `PrivateTmp=yes` works on systemd 255 (re-run `cl tpm install`).
- **`cl gui`**: sessions no longer expire under a running request; client connections are bounded; the tray follows lock and unlock at once.
- **`cl tpm install`** no longer prints the System info box, and `--print-only` outputs the script alone (hash matches).
- **FIDO2** keyslots verified on a real YubiKey, touch-only; PIN-protected keys and several keys are not yet tested on hardware.

## v4.0.0 - 2026-10-31

Security-hardening release. Major version bump because of the breaking changes below.

### Breaking
- **New default format**: new Luggages use `format_version` 2 (structural privacy, post-quantum identity) with `argon2id`; no flags needed.
- **Creating** `format_version` 1 or `kdf="pbkdf2"` Luggages is no longer possible, and `--format-version` is gone. Existing ones still open.
- **Old format 2 gone**: the unreleased symmetric-manifest design can no longer be opened; `luggage upgrade` now converts format 1 to 2.
- **Command groups**: `secret`, `file`, `luggage`, `key`, `sign`, `util`; every command and flag is kebab-case (underscore names removed).
- **Renamed commands** (no aliases): `keys` -> `key list`, `key-add` -> `key add`, `key-revoke` -> `key remove`, `passwd`/`repass` -> `key pass`.
- `tpm-install`/`tpm-status`/`tpm-uninstall` -> `tpm install`/`tpm info`/`tpm uninstall`.
- **Library**: `Luggage(path)` on a missing path raises `FileNotFoundError`; `create_new()` on an existing path raises `FileExistsError`.
- `cl open --legacy` now refuses and points to the sandboxed `docker/legacy-migrate/migrate-legacy.sh` tool.
- `cl info -v` is gone: PyPI version lookups are automatic (cached per day); use `-q`/`--quiet` to skip them.
- **Requirements**: `cryptography>=48`, `fido2>=2.0` and Python >=3.10.

### Added
- **Structural privacy (format 2)**: random node ids reshuffled on every write, decoy writes, and structured secrets
  (identities with typed fields and named attachments).
- **Post-quantum identity**: `luggage_id` is an ML-DSA-87 public key; `cl sign <file>`, `cl sign verify` (public key only, no passphrase)
  and `cl sign export-identity`.
- **Envelope keyslots**: a random master key wrapped once per keyslot, so a passphrase change rewraps one slot; the last slot cannot be removed.
- **TPM keyslot**: `key add tpm machine|os|session` (`--no-auth` for PCR-only on machine/os); `cl open` tries it first (`--no-tpm` to skip).
- **TPM broker `cryptoluggage-tpmd`**: socket-activated daemon with only hello/seal/unseal; `tpm install|uninstall|info`
  (Debian/systemd; typed confirmation).
- **TPM hygiene**: expired session slots are removed on open, and slots broken by a kernel/boot change are flagged.
- **FIDO2 keyslot**: YubiKey-style `hmac-secret` key as an extra unlock, touch-only by default; `cl open` tries it before the passphrase.
  Not yet verified on real hardware.
- **Recovery code**: printable 160-bit code written to an A4 PDF (optionally encrypted), via `key add`; needs `cryptoluggage[pdf]`.
- **`key list`**: table with DEVICE and DIFFICULTY (estimated crack time) columns and `--identify` for the connected FIDO2 key.
- **Argon2id** is the default KDF; `cl create` shows a strength bar with a crack-time estimate; `cl create --exit-after-create`.
- **Guided `secret set`**: named identities, menus with Tab completion, generated passwords, extra fields and attachments, per-change saving.
- **Secrets and files**: `secret cat` shows attachments, `secret export --secret NAME [--identities a,b]`, `secret import --replace`,
  `file cat`/`file icat`.
- **Richer CSV** `esecrets`/`isecrets` export of every identity, field and attachment; plain two-column files still import.
- **Import safety**: file and directory imports state size and RAM first; Ctrl+C rolls back cleanly and keeps the session open.
- **Rollback detection**: local signed record warns if the file looks older than previously seen (`PossibleRollbackDetected`);
  `cl info --check`, `luggage check` and the `Rollback check` row report it.
- **Automatic compaction**: deleted entries give their space back; `cl compact`; `cl info` shows reclaimable space.
- **`cl info`**: Name, SHA-256, `Generation (advisory)`, master-key size, secret count (after unlock), keyslot counts, TPM/FIDO2 support.
- **`luggage backup`** writes an independent Luggage (new passphrase and keys; TPM and hardware slots are not copied); `Luggage.clone_to()`.
- **Redesigned help**: logo, boxed `Syntax: cl help <command>` screens with copy-paste commands, status lines ending in `*click*`.
- **`cl check`** validates every entry; `Luggage.set_secret_attachment`/`get_secret_attachment`/`remove_secret_attachment` in the API.
- Local state now lives in `$XDG_CONFIG_HOME/cryptoluggage`.

### Changed
- `luggage upgrade` and passphrase change default to the strongest KDF, whatever the Luggage used before.
- Removing or changing the passphrase from a TPM or FIDO2 session needs the current passphrase typed first.
- `cl sign` writes only the JSON record to stdout, so it can be redirected to a file.
- Hardening: `change_passphrase` is atomic, CSV files are written 0600 and not overwritten, and passphrases are zeroed after use.
- More hardening: `--legacy` uses a restricted unpickler, secret reprs hide contents, and KDF settings are validated.

### Removed
- **Symmetric signing**: `sign()`/`verify_signature()`, signature chaining, `cl sign info` and `sign verify-identity` (use `sign verify`).
- **Keyslot labels** and `key rename` (replaced by the DEVICE column); the `allow_pbkdf2` option of `create_new()`.
- The retired command spellings listed under Breaking (no aliases).

### Fixed
- `cryptoluggage-tpmd` failed every operation on systemd older than 256 (for example Ubuntu 24.04); it now reports real errors.
- Guard against removing a keyslot down to only a session-scoped TPM slot never fired; it does now.
- Old files with no `format_version`/`kdf` field are always read as format 1/PBKDF2 instead of the new defaults.
- A failed open (for example a wrong passphrase) now releases the file lock instead of causing `LuggageInUseError` on retry.
- `cl create` on an existing path refuses before asking for a passphrase.
- Decoy cycling could split a chain of nodes (integrity error on `check`); compaction now also runs after ordinary writes.
- Directory import no longer hangs on symlink loops, and CSV import survives malformed rows.
- `pip install -e .` was broken by `docker/` being taken for a package.

## v3.1.4 - 2025/12/31

- Added comprehensive documentation into the README.md file.
- Added the `passgen` command to generate strong passwords.
- The `ls` and `tree` commands now filter based on the full path, not just the filename.
- The `qr` command is now aware of invalid usage (too many parameters).

## v3.1.3 - 2025/12/31

- migrated from filelock to portalocker to avoid needing a sidecar .lock file
- added extra integrity checks when opening a luggage
- ensured luggage closure (and locking release) when a bad password is provided
- fixed bug that prevented new secrets from being added (oops!)

## v3.1.2 - 2025/12/14

### New features
- Added command `passwd` to chagne a Luggage's passphrase.
- Added command `es`/`esecrets` to export all secrets into a unencrypted CSV file 
  (`is` command can import this format).

### Enhancements
- The `qr` command now accepts a filter parameter.
- The `icp` command now refuses to overwrite existing secret files; offers manual deletion instead.
- The `icp` command now supports non-broken symlinks.
- Improved filtering of secret files with `ls`: automatic wildcard addition and case insensitivity.
- Normalized the command syntax shown by `help`.
- Enhanced user feedback (including using messages instead of exceptions) in several commands.

### Bug fixes
- Fixed `mv` to prevent overwriting existing secret files, or moving dirs into their own subdirs.
- Trying to access a forbidden file now shows a clear error message instead of a traceback.
- Trying to insert nonexistent paths now shows a clear error message instead of a traceback.
