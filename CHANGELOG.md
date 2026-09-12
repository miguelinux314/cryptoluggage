# Changelog for the cryptoluggage3 project

## v4.0.1 - Under development

- Added a stateless, chainable signing primitive: `Luggage.sign()`/`verify_signature()`,
  `cl sign`/`cl verify-signature`.
- Replaced random AES-GCM nonces (for the signing primitive and the core v2 cipher alike)
  with deterministic, never-repeating counters, removing the ~2^32-encryptions-per-key
  volume ceiling random nonces carry. Purely internal - no format or API changes, no effect
  on existing files.
- format version 2 Luggages now automatically extend a small local "open chain" on every
  `open`, tolerant of it being missing on a new machine (typed confirmation to start a
  fresh one) and with an optional `--require-signature-chain` / `require_signature_chain=True`
  strict mode. `Luggage(...)` gained `accept_new_chain`/`require_signature_chain` kwargs and
  can raise `SignatureChainNotEstablished`.
- Added `cl info <path>` / `Luggage.inspect(path)`: prints publicly-visible information
  (format version, KDF, luggage_id, row counts) about a Luggage without asking for a
  passphrase. Shows a single box, styled with `prompt_toolkit` (the same TUI library used
  elsewhere in the CLI), with a "System info" section (hostname, Python/cryptoluggage/
  cryptography versions) and, if a path was given, a "Luggage info" section, the two
  separated by a blank line inside the box; `<path>` is optional (system info only);
  `--json` prints only the Luggage's own info as JSON. The format version is shown alongside
  the release it's supported since (e.g. "2 (cryptoluggage >= v4.0.1)"). The box uses rounded
  corners, a centered title per section, right-aligned labels, no divider line between a
  title and its rows, and the project's established orange accent throughout.
- Added `Luggage.check_signature_chain()`: a read-only primitive that reports whether this
  machine's local signature chain confirms it has already seen a Luggage's current state,
  without extending the chain the way a regular `open` does. `Luggage(...)` gained
  `extend_signature_chain=False` to open without the automatic chain check/extend at all, so
  a caller can inspect the chain afterwards with no side effects. Exposed as `cl info --check
  <path>` (the one `cl info` option that asks for a passphrase, since verifying a chain link
  needs the signing key); shown as a "Signature chain" row: "confirmed latest", "NOT
  confirmed", or "run with --check to verify" if `--check` wasn't passed.
- `cl info`'s System info section now lists Python's version too, reordered as Hostname,
  Python version, cryptoluggage version, cryptography version. Added `--check-updates`: query
  PyPI for the latest released cryptoluggage/cryptography versions and color those two rows
  OK (green, up to date)/WARN (amber, older than the latest release - PEP 440-aware, so a
  development version ahead of the latest release is never flagged) - the only case where
  `cl info` touches the network at all, off by default, degrading to "latest: unknown -
  offline?" rather than erroring if unreachable. The Format version and KDF rows are now
  always colored OK/WARN too (no flag needed - purely local): green if already the best this
  cryptoluggage version supports (format_version 2, `argon2id`), amber otherwise - a nudge
  towards `cl upgrade-format`/re-running `passwd` with `kdf="argon2id"`, not a claim that the
  current choice is unsafe. New dependency: `packaging` (PEP 440 version comparison).
- `Luggage.inspect(path)` / `cl info`: the file's path is now reported as `"name"` (its base
  file name, not the full path - public information about the Luggage itself, not about
  where it happens to live on this particular machine) instead of `"path"`, shown as a
  "Name" row. Added `"sha256"` (hex digest of the whole file, shown as a "SHA-256" row) - a
  fingerprint for comparing copies without opening either one. Both the box and `--json` now
  report only the file count ("Files" row / `"file_row_count"`), not the total row count
  (which included internal bookkeeping rows like the parameters/manifest entries) - `--json`
  still excludes the raw `"row_ids"` list itself (an internal implementation detail).
- Fixed `pip install -e .` being broken by setuptools mistaking `docker/` for a second
  top-level package.

## v4.0.0 - Under development

Security-hardening pass covering the whole ROADMAP.md "Hardening" section (17 items). Major
version bump: a few of these are breaking behavior changes, called out below.

### Breaking changes

- `Luggage(path)` on a nonexistent path now raises `FileNotFoundError` instead of silently
  creating a new Luggage there. Use `Luggage.create_new()` explicitly.
- `cl open --legacy` no longer performs the migration directly: it now always refuses and
  points at the sandboxed `docker/legacy-migrate/migrate-legacy.sh` tool instead. The Python
  API's `legacy=True` still works but is deprecated.
- `Luggage.create_new()` on an existing path now raises `FileExistsError` instead of printing
  a message and calling `sys.exit()`.

### New: format version 2 (opt-in)

- AES-256-GCM with every token's associated data bound to its row id, role and format
  version, plus an authenticated manifest - detects a row being deleted, injected, or
  swapped by someone with write access to the file but not the passphrase.
  `Luggage.create_new(..., format_version=2)`.
- Secrets and the encrypted filesystem tree are stored as JSON instead of pickle.
- New `cl upgrade-format` command / `Luggage.upgrade_format()`: in-place, same-passphrase,
  atomic migration of an existing format version 1 Luggage to format version 2.
- New rollback anchor: a small local (per-machine, passphrase-derived) record that warns if a
  format version 2 Luggage's contents look older than what this machine has seen before -
  mitigates the whole file being replaced with a stale, complete backup. Local trust anchor,
  not a cryptographic guarantee - see the README.

### New: Argon2id (opt-in)

- `Luggage.create_new(..., kdf="argon2id")` / `change_passphrase(..., kdf="argon2id")`: a
  memory-hard alternative to the default PBKDF2, tuned for long-term local secret storage.

### New commands

- `cl check`: decrypts and validates every entry in a Luggage without modifying anything.
- `cl backup <dest_path>`: writes a consistent snapshot of a Luggage using SQLite's own
  online backup API (safe even while the Luggage is open), not a raw file copy.

### Hardening (no behavior change for existing usage)

- `change_passphrase` is now atomic (single transaction) and `passwd` backs up first.
- CSV export/import fixed (proper quoting) and hardened (0600 permissions, refuses to
  overwrite by default).
- KDF parameters are now validated with clear errors instead of asserts.
- `--legacy` unpickling now goes through a restricted unpickler even when used at all.
- Passphrases can be captured as `bytes`/`bytearray` (in addition to `str`) and explicitly
  zeroed after use, instead of only ever existing as an unscrubbable Python `str`.
- `SecretsDict`/`Secret` reprs no longer show plaintext contents.
- Guarded against a symlink-loop hang in directory import; `esecrets`/`isecrets` handle
  malformed CSV rows gracefully instead of crashing.
- Moved from `os.urandom` to `secrets.token_bytes` for salt generation too (IVs/nonces
  already used it).

See `README.md`'s "Security model" section for the full rationale behind each of these.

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
