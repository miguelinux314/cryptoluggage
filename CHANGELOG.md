# Changelog for the cryptoluggage3 project

## v4.0.1 - Under development

- New Luggages - both `cl create` and the Python API's `Luggage.create_new()` - now always
  default to the latest format_version and strongest kdf this cryptoluggage version supports
  (currently format_version 2, `argon2id`) - `LuggageParams.current_format_version`/
  `default_kdf` are a deliberately moving target across releases, bumped whenever a new
  format_version or KDF ships. cryptoluggage's backward-compatibility guarantee is, and
  remains, that a file created today keeps opening forever - never that the *default* for a
  newly-created file stays pinned to whatever was newest when it first shipped. Pass
  `format_version=1` explicitly if you specifically need the older format.
  - **Creating new pbkdf2-derived key material (`kdf="pbkdf2"`) is now deprecated and refused
    by default**, for `Luggage.create_new()` AND `Luggage.upgrade_format()` alike:
    `kdf="pbkdf2"` raises `InvalidLuggageParamsError` unless `allow_pbkdf2=True` is also
    passed, which then emits a `DeprecationWarning` - meant only for a genuinely
    memory-constrained device where tuning down Argon2id's memory cost isn't practical
    either. `cl create`/`cl upgrade-format` have no flag for pbkdf2 at all. Simply *opening*
    an existing pbkdf2 Luggage keeps working exactly as before, unaffected.
  - **`change_passphrase` and `upgrade_format` both now default to this cryptoluggage
    version's current strongest kdf/settings, regardless of what the Luggage used before** -
    not "preserve whatever it had" any more. A routine `passwd` or `upgrade-format` is now
    also an opportunity to bring an old/weaker kdf (PBKDF2, or Argon2id with old/small
    settings) up to today's best. Pass `change_passphrase(..., params=...)` or
    `upgrade_format(..., kdf=..., allow_pbkdf2=...)` explicitly to keep the current
    kdf/settings instead.
  - **`cl passwd` now also upgrades the Luggage's format_version to the latest supported, by
    default, when it isn't there already** - asks for an explicit typed confirmation sentence
    first (separate from the new passphrase itself), aborting the whole command with nothing
    changed if declined. CLI-only: the Python API's `change_passphrase()` keeps its existing
    constraint that `format_version` cannot change through it; there is still no single API
    call that does both (call `upgrade_format()` then `change_passphrase()` yourself, same as
    `passwd` does internally, for the same effect from Python).
  - Added top-level `cl repass <luggage_path>` and `cl upgrade <luggage_path>` commands - one-
    shot equivalents of `cl open` followed by `passwd`/`upgrade-format` and `quit`, for
    scripting without entering the interactive shell. Exit code `0` on success (including
    `upgrade`'s "already at the latest format_version" no-op case), non-zero if declined or
    failed.
  - Added an `info` command to the interactive shell (same boxes as `cl info <path>`, plus the
    rollback detector's check result with no extra passphrase prompt - the session is
    already authenticated). `cl open`/`cl create` now also print it automatically once, right
    as the interactive session starts.
  - `cl info`'s rollback-detector presence and `--check` verification are shown as a single
    "Rollback check" row: colorless "present"/"not present" without `--check` (no judgment, no
    passphrase asked), and after `--check` (or always, in the interactive shell's `info`) green
    "no rollback detected (generation N)" / amber "POSSIBLE ROLLBACK (current generation N,
    previously saw generation M)" / plain "no local record" - same OK/WARN convention already
    used for Format version/KDF.
  - The Luggage info box now leads with Name, Format version, and Rollback check - identity
    and trust at a glance - before Size/SHA-256/Files/KDF/Luggage ID.
  - `cl open` now recommends upgrading (`passwd`/`upgrade-format`) when the Luggage isn't yet
    on the strongest format_version/kdf this cryptoluggage version supports - a brief,
    amber-colored single line including a concrete, just-measured benchmark of how long
    deriving a key with the current strongest Argon2id settings takes on this machine right
    now (a small spinner covers the wait), rather than an abstract "this may be slow". New
    `LuggageParams.benchmark_argon2id_seconds()` classmethod.
  - Fixed a real bug surfaced while making this change: an *absent* `format_version`/`kdf`
    field (every file predating those fields) was being resolved through the same "caller
    didn't specify, use today's default" logic as a brand-new file, instead of the fixed,
    structural "absent always means format_version 1 / kdf pbkdf2" fact it actually is - so
    old files would have silently been reinterpreted as the new default and failed to open.
    `LuggageParams.loads()` and the `legacy=True` pickle-reconstruction path now resolve an
    absent field to `1`/`"pbkdf2"` explicitly, independent of `current_format_version`/
    `default_kdf`. `Luggage.upgrade_format()`'s own `kdf` parameter similarly now defaults
    explicitly to `"pbkdf2"` (unchanged from its documented behavior) rather than silently
    tracking the new default.
  - `cl info`'s "Rollback check" row now appears for every format_version, not just 2 - shown
    as `N/A (format v1)` rather than silently omitted when there's genuinely no rollback
    detector to report on.
- Added a stateless, chainable signing primitive: `Luggage.sign()`/`verify_signature()`,
  `cl sign`/`cl verify-signature`.
- Replaced random AES-GCM nonces (for the signing primitive and the core v2 cipher alike)
  with deterministic, never-repeating counters, removing the ~2^32-encryptions-per-key
  volume ceiling random nonces carry. Purely internal - no format or API changes, no effect
  on existing files.
- format version 2 Luggages now keep a single signed local "rollback detector" record (in this
  machine's local, per-Luggage state directory, keyed by `luggage_id`), refreshed on every
  `open`/`change_passphrase`/`upgrade_format`: a signed snapshot of the same public fields
  `cl info` shows (name, format_version, kdf, luggage_id, file_size_bytes, with keys in
  alphabetical order) plus the manifest's internal *generation* counter, signed with the
  general-purpose `sign()` primitive. A **missing or unverifiable local record is always
  silently tolerated** - a fresh one is simply (re-)written, with no confirmation prompt (a
  deleted record is something a human would already notice). The only thing that raises
  `PossibleRollbackDetected` is a verified record reporting a generation higher than the
  Luggage's current one - i.e. the file looks like it was rolled back to an older backup.
  `Luggage(...)` gained `accept_rollback`/`update_rollback_detector` kwargs, replacing the
  earlier `accept_new_chain`/`require_signature_chain`/`extend_signature_chain` kwargs and the
  now-removed `SignatureChainNotEstablished` exception - an append-only, hash-chained record of
  every open was tried first, but only ever re-verified its last two entries in practice and
  added complexity without adding real tamper-evidence over a single record; the
  rollback-detecting generation check was always the part actually pulling weight.
- Added `cl info <path>` / `Luggage.inspect(path)`: prints publicly-visible information
  (format version, KDF, luggage_id, row counts) about a Luggage without asking for a
  passphrase. Shows two boxes, styled with `prompt_toolkit` (the same TUI library used
  elsewhere in the CLI), one right after the other - a "System info" box (hostname,
  Python/cryptoluggage/cryptography versions) and, if a path was given, a "Luggage info" box -
  sharing one column width so they still line up with each other; `<path>` is optional
  (system info only); `--json` prints only the Luggage's own info as JSON. The format version
  is shown alongside the release it's supported since (e.g. "2 (cryptoluggage >= v4.0.1)").
  Each box uses rounded corners, a centered title, right-aligned labels, no divider line
  between the title and its rows, and the project's established orange accent throughout.
- `Luggage.inspect(path)` / `cl info` now always reports (format_version >= 2 only) whether
  THIS machine has any local rollback-detector record for the Luggage at all -
  `"rollback_record_present"` / the "Rollback check" row showing "present"/"not present",
  colorless (no judgment on presence alone). Needs no passphrase, just a local
  file-existence check.
- Added `Luggage.check_rollback_detector()`: a read-only primitive that reports whether this
  machine's local rollback-detector record shows the Luggage's current generation as behind
  what was previously recorded, without updating the record the way a regular `open` does -
  returns `{"rollback_detected", "current_generation", "recorded_generation"}`.
  `Luggage(...)` gained `update_rollback_detector=False` to open without touching the local
  record at all, so a caller can inspect it afterwards with no side effects. Exposed as
  `cl info --check <path>` (the one `cl info` option that asks for a passphrase, since
  verifying the record needs the signing key) - genuinely read-only: no local state is written
  by `--check`.
- `cl info`'s System info section now lists Python's version too, reordered as Hostname,
  Python version, cryptoluggage version, cryptography version. Added `-v`: query
  PyPI for the latest released cryptoluggage/cryptography versions and color those two rows
  OK (green, up to date), WARN (amber, older than the latest release), or magenta (installed
  is numerically *ahead* of the latest published release - a dev/pre-release build, its own
  distinct state, not lumped into either OK or WARN) - PEP 440-aware comparison throughout,
  not a plain string one. The only case where `cl info` touches the network at all, off by
  default, degrading to "latest: unknown - offline?" rather than erroring if unreachable. The
  Format version and KDF rows are now always colored OK/WARN too (no flag needed - purely
  local): green if already the best this cryptoluggage version supports (format_version 2,
  `argon2id`), amber otherwise - a nudge towards `cl upgrade-format`/re-running `passwd` with
  `kdf="argon2id"`, not a claim that the current choice is unsafe. New dependency: `packaging`
  (PEP 440 version comparison).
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
- New rollback detector: a small local (per-machine, passphrase-derived) record that warns if a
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
