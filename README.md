# cryptoluggage

Cryptoluggage allows you to store your secrets (for example, passwords)
and private files encrypted inside a single, portable file.

Cryptoluggage itself has been tested on Linux and, to a lesser extent, on Windows and MacOS. Linux/POSIX is
the primary supported platform; Windows support is "last resort" - see the file-permission note below for a
concrete gap this implies.

## What's new in v4.0.0

A security-hardening pass: an opt-in format version 2 (AES-256-GCM, authenticated manifest, JSON instead of
pickle, `cl upgrade-format`), opt-in Argon2id, a local rollback-anchor warning, new `check`/`backup` commands,
and a few breaking changes (`open` on a missing path now raises instead of creating one; `--legacy` requires
the sandboxed Docker tool; `create_new` on an existing path raises instead of exiting). Full details in
[`CHANGELOG.md`](CHANGELOG.md); rationale for these design choices is in "Security model" below.

## Installation

`pip install cryptoluggage`

## Creating and opening Luggages:

Luggages are created an opened from the CLI using the `create` and `open` commands of the `cl` tool.
The `cl` tool is an alias for `python -m cryptoluggage`, so both commands are equivalent.

### Create and open a new Luggage at `<luggage_path>` from the CLI

`cl create <luggage_path>`

Example:

```
cl create test.lug
Passphrase: 
Confirm passphrase: 
◐ Luggage ◑
```

### Open an existing Luggage at `<luggage_path>` from the CLI

`cl open <luggage_path>`

Example:

```
cl open test.lug
Passphrase: 
◐ Luggage ◑ 
```

Note: `cl open` on a path that does not exist will raise an error rather than creating a new
Luggage there (use `cl create` to create one). This also protects against accidentally creating
an empty Luggage from a typo'd path.

For a format version 2 Luggage, `cl open` may occasionally show a rollback or signature-chain
warning instead of opening directly - see "Rollback anchor" and "Automatic open chain" under
"Security model" below for what these mean and how to proceed.

### Inspect a Luggage without opening it

`cl info <luggage_path>` prints publicly-visible information about a Luggage - **without asking
for a passphrase**, since everything it shows comes from the file's own bytes (its name, size,
and a SHA-256 fingerprint of the whole file - useful for comparing copies without opening
either one) plus its plaintext parameters entry (salt, KDF choice, format version) and the raw
structure of its storage, never anything encrypted: format version, KDF (and its Argon2id
settings, if used), how many files are stored (not their names, sizes, or contents), and the
Luggage's `luggage_id` (format version 2 only). Safe to run on any
file, including ones you're not sure are even a Luggage, or an untrusted/corrupted one - it
never unpickles anything, even to recognize a pre-3.1.0 legacy file (that's inferred only from
the parameters not parsing as JSON).

By default this prints one small, styled box (drawn with `prompt_toolkit`, the same TUI
library used for the rest of the CLI's interactive prompts): a **System info** section
(hostname, then the currently-running Python/`cryptoluggage`/`cryptography` versions - about
the environment, not the file) and, if a path was given, a **Luggage info** section with
everything described above, separated from System info by a blank line inside the same box.
`<luggage_path>` is optional - omit it to see just the System info section plus a reminder of
this command's syntax. Pass `--json` to print only the Luggage info as machine-readable JSON
instead (never the system section - that's not something about the file, so it's deliberately
excluded from `--json`'s output).

Example:

```
cl info test.lug
╭──────────────────────────────────────────────────────────────────────────────────────────╮
│                  System info                                                             │
│              Hostname : mymachine                                                        │
│        Python version : 3.12.0                                                           │
│ cryptoluggage version : 4.0.1.dev0                                                       │
│  cryptography version : 50.0.0                                                           │
│                                                                                          │
│                 Luggage info                                                             │
│                  Name : test.lug                                                         │
│                  Size : 12288 bytes (12.0 KiB)                                           │
│               SHA-256 : 42bc3cc10c1f07d8dc09dbf73e45367b28c8583a23093037f3d6ec322602353c │
│                 Files : 0                                                                │
│        Format version : 2 (cryptoluggage >= v4.0.1)                                      │
│                   KDF : pbkdf2                                                           │
│            Luggage ID : eca6b7a1fa6a49839128c4f8ad7535eb                                 │
│       Signature chain : run with --check to verify                                       │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
```

The box uses rounded corners, a centered title per section, and right-aligned labels, all in
the project's established orange accent - except the **Format version** and **KDF** rows,
which are colored green ("OK") when they're already the best this cryptoluggage version
supports (currently format_version 2, `argon2id`) or amber ("WARN", a nudge towards `cl
upgrade-format` / re-running `passwd` with `kdf="argon2id"`, not a claim that pbkdf2 or
format_version 1 are unsafe) otherwise.

Omit the path (`cl info`) to see only the System info section plus a usage reminder. Pass `--json` (only
meaningful with a path) to get the Luggage info as plain JSON instead, with no System info mixed in - it
never includes the raw `row_ids` list `Luggage.inspect()` itself also returns (as a Python API result), an
internal implementation detail neither view needs to report on; just the file count (`"file_row_count"`).
Pass
`--check` (format version 2 only) to also verify the local signature chain - see "Automatic open chain" under
"Security model" below; this is the one case where `cl info` asks for the passphrase. Pass `--check-updates`
to also query PyPI for the latest released `cryptoluggage`/`cryptography` versions and color those two rows
OK/WARN the same way (WARN only if the installed version is genuinely older - PEP 440-aware, so a development
version ahead of the latest release is never flagged); this is the only case where `cl info` touches the
network at all, off by default, and degrades to "latest: unknown - offline?" rather than erroring if
unreachable.

## Using secrets within an open Luggage

Luggages can contain any number of secret texts, each identified by a unique name.
These secrets are stored encrypted within the Luggage file, and may contain 
passwords, recovery tokens, or any other sensitive information you wish to keep safe.

Once a Luggage is opened with `cl open` (or `cl create`), you can use the following commands
within the Luggage prompt to manage your secrets:

### Create a new secret in an open Luggage

Use `sset <secret_name>` to edit a secret with name `<secret_name>` (spaces allowed), or create it if it does not exist.
Once in edit mode, type the contents of the secret. When done, press the Escape key followed by Enter to save the
secret,
or Ctrl+C to cancel the operation.

Example:

```
◐ Luggage ◑ sset my dark secret
Editing secret 'my dark secret'. ESC,Enter to save. Ctrl+C to cancel.
 
I don't want anyone else to know about this...

◐ Luggage ◑ sset github recovery tokens
Editing secret 'github recovery tokens'. ESC,Enter to save. Ctrl+C to cancel.
 
1234-4567-7890
5555-4444-6666
```

### List all secrets within the opened Luggage

Use `sls` to list all secrets stored in the opened Luggage.
You may use `sls <filter>` to filter the list of secrets whose name contains `<filter>` (case insensitive).

Note that the provided list includes their indices within brackets (e.g., `[0]`, `[1]`, etc.),
which can be used by other commands (e.g., `sset`, `scat`, etc.) to refer to secrets by index instead of by name.

Example:

```
◐ Luggage ◑ sls
[0] github recovery tokens
[1] my dark secret

◐ Luggage ◑ sls dark
[1] my dark secret

◐ Luggage ◑ sls nonexistent
No secrets found matching filter 'nonexistent'.
```

### Show the contents of a secret within the opened Luggage

Use `scat <secret_name>` to show the contents of that secret. You must provide the full name of the secret,
or alternative its index as shown by `sls`.

Example:

```
◐ Luggage ◑ scat github recovery tokens
1234-4567-7890
5555-4444-6666

◐ Luggage ◑ scat github
Secret 'github' not found.

◐ Luggage ◑ sls
[0] github recovery tokens
[1] my dark secret

◐ Luggage ◑ scat 0
Showing secret 'github recovery tokens':
1234-4567-7890
5555-4444-6666

◐ Luggage ◑ scat 1
Showing secret 'my dark secret':
I don't want anyone else to know about this...
```

### Show the contents of a secret, and also display a qr code for passwords

Sometimes, you may want to store a complicated password as a secret and then use it in your phone.
To facilitate this, you can use the `qr <secret_name>` command to both show the contents of the secret 
and display a QR code representing the password within. This way, you can easily scan the QR code with 
your phone camera to retrieve the password without needing to type it manually.

By default, the `qr` command shows the QR code for whatever appears after each `pass: ` line in the secret,
although that can also be configured. 

Note that for secrets containing spaces in their names, you will need to quote the name or use its index:

Example:

First create the secret and get its index:

```
◐ Luggage ◑ sset example.org credentials
Editing secret 'example.org credentials'. ESC,Enter to save. Ctrl+C to cancel.
 
user: myuser
pass: Ncgihyqa8BCwVchCP)eZGy)Byhd#ONH!

◐ Luggage ◑ sls example.org
[0] example.org credentials
```

Then use the `qr` command to display the QR code (using a screenshot here to show the expected formatting):

![QR screenshot](doc/qr_screenshot.png)

### Generate a strong password

You can use the `passgen <length=32> <type='full'>` command to generate a strong random password 
of the specified length and type. The generated password is simply displayed on the screen (you can then
copy it and paste it wherever you need it, e.g., into a new secret using `sset`).

Example:

```
◐ Luggage ◑ passgen
pass: m8WjV&^!9*3Wi9@ERUWnJmVSGlu={6p9

◐ Luggage ◑ passgen 64
pass: $ByC]8D)S5g&W0^N{o7q=@+h]=sd*2_dJ4DqIyf#KFPB(ahY(CtgxxfL)XUN@3TU

◐ Luggage ◑ passgen 8 alpha
pass: kw8iYbCV
```

### More commands to manipulate secrets

You can use the `help` command to get a list of all available commands within an opened Luggage.
These include:

- `srm <secret_name>`: Remove the specified secret.
- `esecrets <output_csv_path>`: Export all secrets to an unencrypted CSV file at `<output_csv_path>`.
- `isecrets <input_csv_path>`: Import secrets from an unencrypted CSV file at `<input_csv_path>`. Any row with
  fewer than 2 columns is skipped with a warning naming the row number, rather than aborting the whole import.

## Using encrypted files within an open Luggage

Luggages can also contain an encrypted file system structure, allowing you to store private files and directories
within the Luggage. Each file is stored encrypted, and so is the structure of directories and file names.
Once a Luggage is opened with `cl open` (or `cl create`), you can use the following commands
within the Luggage prompt to manage your encrypted files:

### Import existing files from disk into the opened Luggage

Use `icp <source_path> <luggage_dest_path>` to import a file or directory from your local disk 
into the opened Luggage. Here, `<source_path>` is the path on your local disk, and `<luggage_dest_path>` is the
destination path within the Luggage where the file or directory will be stored.

The original file or directory at `<source_path>` remains unchanged on your local disk after the import,
while a new encrypted copy is created within the Luggage at `<luggage_dest_path>`.

The syntax and semantics of `icp` are similar to the Unix `cp` command, considering that `<luggage_dest_path>`
refers to a path within the Luggage's encrypted file system (the root being `/`).

Example, to import a file `~/tmp/my_secret_file.txt` from your local disk into a new file `/supersecret.txt` 
within the opened Luggage, you can do:

```
◐ Luggage ◑ icp ~/tmp/my_secret_file.txt /supersecret.txt
```

You can import any file type (even complete directories) using `icp`, and you can specify the destination path
within the Luggage as needed:

```
◐ Luggage ◑ icp ~/tmp/another_secret.png /img/necronomicon.png

◐ Luggage ◑ icp ~/tmp/confidential_dir /topsecret/confidential
```

### List files and directories within the opened Luggage

Use `ls` or `tree` to list the files and directories stored within the opened Luggage.

You can also use `ls <filter>` or `tree <filter>` to filter the list of files and directories 
whose name contains `<filter>` (case insensitive). 

Example:

```
◐ Luggage ◑ ls
[test.lug]
/topsecret/
/topsecret/confidential/
/topsecret/confidential/confidential_dir/
/topsecret/confidential/confidential_dir/c.zip
/topsecret/confidential/confidential_dir/b.doc
/topsecret/confidential/confidential_dir/a.txt
/supersecret.txt
/img/
/img/necronomicon.png

◐ Luggage ◑ ls conf
[test.lug]
/topsecret/confidential/
/topsecret/confidential/confidential_dir/
/topsecret/confidential/confidential_dir/c.zip
/topsecret/confidential/confidential_dir/b.doc
/topsecret/confidential/confidential_dir/a.txt

◐ Luggage ◑ tree png
[test.lug]
 +-[img/]
    +---necronomicon.png 
```

### Extract files from the opened Luggage to disk

Use `ecp <luggage_source_path> <dest_path>` to extract a file or directory from the opened Luggage.
The Luggage remains unmodified, and a decrypted copy of the specified file or directory is created at `<dest_path>` 
on your local disk. Extracted files are written with `0600` permissions. `ecp` refuses to overwrite an existing
file at `<dest_path>` unless you pass `true` as a third argument (`ecp <luggage_source_path> <dest_path> true`).

Example:

```
◐ Luggage ◑ ecp /supersecret.txt ~/Desktop/dontlookatme.txt
Exporting supersecret.txt into /home/user/Desktop/dontlookatme.txt...

◐ Luggage ◑ ecp / ~/tmp/all_luggage_files
Exporting / into /home/user/tmp/all_luggage_files...
```

### More commands to manipulate files within the opened Luggage

You can use the `help` command to get a list of all available commands within an opened Luggage.
These include:

- `rm <luggage_path>`: Remove the specified file or directory from the Luggage.
- `mv <old_luggage_path> <new_luggage_path>`: Rename or move a file or directory within the Luggage.

## Managing and backing up Luggages

### Change the passphrase of an open Luggage

You can change the passphrase protecting an open Luggage using the `passwd` command from the Luggage prompt.
This command will prompt you to enter a new passphrase, and then it will re-encrypt all data within the Luggage
(you will need the previous passphrase to open the Luggage, but not to change it). The whole re-key is atomic
(a single database transaction), so an interruption partway through leaves the Luggage exactly as it was before
`passwd` was run, never in a half-changed state. `passwd` also copies the Luggage to `<luggage_path>.bak` before
starting, as an extra precaution.

Example:

```
◐ Luggage ◑ passwd
New passphrase: 
Repeat new passphrase: 
Backed up the current luggage to test.lug.bak before re-keying.
Passphrase changed successfully.
```

### Check and back up an open Luggage

- `check`: decrypts and validates every entry in the Luggage, without modifying anything. On a format version 2
  Luggage this also verifies the authenticated manifest, so a row having been deleted, injected, or swapped by
  someone with write access to the file (but not the passphrase) is detected here too. Format version 1 has no
  manifest, so this is a best-effort check on those files - every row that exists is decrypted and validated,
  but a row having been deleted outright can't be detected (there's nothing left on disk to compare against).
- `backup <dest_path> [force]`: writes a consistent copy of the Luggage to `<dest_path>`, with `0600`
  permissions. Refuses to overwrite an existing file at `<dest_path>` unless `force` (`true`) is passed. Uses
  SQLite's own online backup mechanism rather than a plain file copy, so the snapshot is guaranteed consistent
  even though the Luggage is open (a raw byte-level copy of a live database file is not guaranteed to avoid
  landing mid-write on a torn page).

Example:

```
◐ Luggage ◑ check
Check OK: format_version 2, 4 entries decrypted successfully; manifest verified.
◐ Luggage ◑ backup ~/backups/test.lug
Backed up to /home/user/backups/test.lug.
```

### Sign arbitrary data with an open Luggage

`sign <message> [prev_signature_path]` authenticates `message` (any text) using a key derived from the
Luggage's master secret, and prints the result as a small JSON record. This is a stateless primitive: the
Luggage never remembers anything about it - you decide whether and where to save the record. Pass a previously
saved record's path as `prev_signature_path` to chain onto it (the new record embeds a hash of the entire
previous one), making a sequence of signatures tamper-evident and order-preserving - drop, reorder, or alter
any earlier record and every record chained after it fails to verify. Omit it to start a new chain.

`verify-signature <message> <record_path> [prev_signature_path]` checks a record against `message`. Pass the
same `prev_signature_path` that was used when the record was created to also confirm its position in the
chain, not just its own standalone authenticity.

`sign` only prints the record (this is the `cl` interactive prompt, not a real shell - there's no `>`
redirection); copy/save the printed JSON to a file yourself if you want to keep it or chain onto it later.

This is a symmetric authentication primitive (a keyed MAC, not a cryptographic signature in the
non-repudiation sense): verifying a record requires this Luggage's own passphrase, the same as producing one -
there's no way for someone without the passphrase to verify a record independently. Works for both format
version 1 and format version 2 Luggages.

The `sign`/`verify-signature` commands above are fully stateless - this is a separate, automatic thing: for
format version 2 Luggages, every `open` also extends a small local chain of its own (see "Automatic open
chain" under "Security model" below), which does keep local state.

Example:

```
◐ Luggage ◑ sign "backup taken"
{
  "version": "cryptoluggage-signature-v1",
  "luggage_id": "...",
  "timestamp": "2026-01-01T12:00:00+00:00",
  "prev_record_hash": "...",
  "message_hash": "...",
  "tag": "..."
}
```

(save that JSON to `/tmp/record1.json` yourself, then:)

```
◐ Luggage ◑ verify-signature "backup taken" /tmp/record1.json
Valid signature.
```

### Export all secrets to an unencrypted CSV file

You can export all secrets stored within an open Luggage to an unencrypted CSV file using the 
`esecrets <output_csv_path>` command from the Luggage prompt. This command 
will create a headerless, properly-quoted CSV file (via Python's `csv` module) at `<output_csv_path>`
containing all secrets, with two columns (secret name and content), written with `0600` permissions.
`esecrets` refuses to overwrite an existing file at `<output_csv_path>` unless you pass `true` as a second
argument (`esecrets <output_csv_path> true`).

You can later import this CSV file into the same or another Luggage using the `isecrets <input_csv_path>` command.

Example:

```
◐ Luggage ◑ esecrets ~/tmp/secrets.csv

◐ Luggage ◑ quit
Bye

$ cat ~/tmp/secrets.csv
"example.org credentials","user: myuser
pass: Ncgihyqa8BCwVchCP)eZGy)Byhd#ONH!"
"github recovery tokens","1234-4567-7890
5555-4444-6666"
"my dark secret","I don't want anyone else to know about this..."
```

### Export all files from the Luggage to disk

You can use the `ecp / <path>` command from the Luggage prompt to export all files and directories 
stored within the opened Luggage to a specified destination path `<path>` on your local disk.

You can then import them back into the same or another Luggage using the `icp <path> <luggage_dest_path>` command.

Example:

```
◐ Luggage ◑ ecp / ~/tmp/full_file_backup
Exporting / into /home/user/tmp/full_file_backup...
```

## Security model

Cryptoluggage uses the well-tested [cryptography](https://cryptography.io/) library to protect your
data, in one of two on-disk formats (see "Luggage structure" below for how the format is chosen):

- **Format version 1** (the default, and the only format prior to this document's revision): AES-128-CBC
  with a separate HMAC-SHA256 integrity key, both derived from your passphrase via
  [Fernet](https://cryptography.io/en/latest/fernet/) (Fernet splits its 32-byte input key into a
  16-byte signing key and a 16-byte encryption key - hence AES-**128**, not AES-256, despite Fernet's key
  derivation itself producing 32 bytes). The HMAC covers only the token's own bytes: it detects any
  tampering with that specific piece of data before decryption is attempted, but does not by itself detect
  a valid, correctly-encrypted piece of data being moved, swapped, or rolled back to an older version - see
  format version 2 below for that.

- **Format version 2** (opt-in, newer): AES-256-GCM, with each piece of encrypted data additionally
  authenticated against its own identity within the Luggage (which entry it is, and what kind of entry) so
  that swapping two entries, or moving one to a different slot, is detected as tampering even though each
  piece of data is individually valid. An additional authenticated record tracks which entries currently
  exist, so deleting or injecting an entry is detected too. It also stores your secrets and encrypted file
  system tree as JSON instead of pickle - see the `-2`/`-3` notes below for why that matters even though
  decryption is already authenticated. Creating a format version 2 Luggage currently requires the Python API
  (`Luggage.create_new(path, passphrase, format_version=2)`); there is not yet a `cl` command for it.

  An existing format version 1 Luggage can be upgraded to format version 2 in place, keeping the same
  passphrase, with `cl upgrade-format` (or `Luggage.upgrade_format(passphrase, kdf=...)` from the Python API).
  This takes a `.bak` backup first, then re-encrypts every entry under the new format inside a single
  transaction - a crash or interrupt partway through leaves the original format version 1 file completely
  untouched, never a half-upgraded one. This is the *only* thing that changes an existing Luggage's on-disk
  format; it never happens as a side effect of `open`, `passwd`, or any read. There is currently no downgrade
  path from format version 2 back to 1. A Luggage created with cryptoluggage < 3.1.0 (see the `-1` notes
  below) reaches format version 2 via two separate steps - `docker/legacy-migrate/migrate-legacy.sh` first
  (sandboxed, version 0 → 1), then `cl upgrade-format` (version 1 → 2) - kept as two steps deliberately, so
  the sandboxed migration stays small and focused on the one thing it needs to do safely.

Both formats share:

- The encryption key is derived from your passphrase using a key derivation function (KDF), independently of
which format version you use:
  - **PBKDF2** (the default): PBKDF2-HMAC-SHA256 with a high iteration count (1 million by default) and a
    random salt (24 bytes by default). Cheap in memory, which also makes it relatively easy to parallelize on
    GPU/ASIC hardware.
  - **Argon2id** (opt-in): a memory-hard KDF, meaning brute-forcing it in parallel also requires proportionally
    more memory per guess, which is expensive to scale on specialized cracking hardware. Not yet available from
    the `cl` CLI; create one from the Python API with
    `Luggage.create_new(path, passphrase, kdf="argon2id")`. Defaults to 2 GiB memory / 1 iteration / 4 lanes
    (RFC 9106's "memory not constrained" recommendation) - deliberately generous, since cryptoluggage is a
    single local interactive tool with no server-side concurrency budget to protect, and secrets are meant to
    be stored long-term. **These defaults are not currently tuned for constrained platforms** (Raspberry Pi,
    embedded devices, phones) - if you need cryptoluggage on such a device, pass explicit
    `argon2_memory_cost_kib`/`argon2_time_cost`/`argon2_parallelism` values sized to that device's available
    memory, or use `kdf="pbkdf2"` (the default).
  - `change_passphrase` preserves your Luggage's current `kdf` (and its Argon2id settings, if any) unless you
    explicitly pass different parameters.

- Random IVs/nonces are used for each encryption operation to ensure that identical plaintexts
produce different ciphertexts.

**Note**: format version 1's use of Fernet (rather than an AEAD primitive directly) follows the
`cryptography` library's own recommendation to prevent accidental misuse. In general, cryptoluggage avoids
re-implementing cryptographic schemes, and instead relies on well-tested libraries.

### Memory hygiene

Two related, best-effort mitigations - neither is a hard guarantee:

- **Secrets aren't shown in reprs.** Printing/logging a `SecretsDict` or `model.Secret` (e.g. an uncaught
  exception, a debugger, an accidental `print`) shows `<SecretsDict: N secrets>` / `contents=<redacted>`
  rather than the actual plaintext.
- **Passphrases are captured without ever forming a `str`, where possible.** A Python `str` is immutable -
  once `getpass.getpass()` returns one, `del` only drops your reference to it; the characters themselves stay
  in memory until (and even after) garbage collection, with no way to zero them. The `cl` CLI instead reads
  passphrases via `getpass_bytes()`, which builds them up as a mutable `bytearray` directly from the terminal
  and is explicitly zeroed right after the passphrase is no longer needed. `Luggage`'s passphrase-accepting
  methods (`__init__`, `create_new`, `change_passphrase`, `upgrade_format`) accept `bytes`/`bytearray` for
  exactly this reason, in addition to (still fully supported) plain `str`.

  This is POSIX-only and requires a real terminal; it falls back to the old `str`-based `getpass.getpass()`
  (without the scrubbing guarantee) on Windows or when stdin isn't a tty (e.g. piped input, as used by the
  Docker-sandboxed legacy migration tool). Even when it applies, it cannot reach copies made outside our
  control - inside the `cryptography` library's own KDF implementation, for instance - nor memory the OS had
  already paged to disk before the scrub ran.

### Rollback anchor (format version 2 only)

Format version 2's authenticated manifest (see the `-4` entry above) proves internal consistency - it detects
individual rows being deleted, injected, or swapped - but it cannot by itself detect the *entire* `.lug` file
being replaced with an older, complete, validly-encrypted backup: that backup was genuinely valid when it was
made, it's just stale, and nothing inside the file records that a newer version of it ever existed.

To mitigate this, opening (or re-keying) a format version 2 Luggage also checks and updates a small local
record - the rollback anchor - outside the `.lug` file itself:

- Stored under your OS's local (not roaming/synced) per-user state directory, via
  [`platformdirs`](https://pypi.org/project/platformdirs/) - e.g. `$XDG_STATE_HOME` on Linux, `~/Library/Application
  Support` on MacOS, `%LOCALAPPDATA%` on Windows. *Local*, not roaming, matters: a roamed/synced anchor could
  itself be rolled back by the same kind of attacker (one with write access to synced storage, but not your
  passphrase) this is meant to catch.
- Keyed by `luggage_id` (see the `-1` entry above), not by file path, since a path alone isn't a stable
  identity across renames, syncing, or moving the file between machines.
- The stored value is `HMAC-SHA256(anchor_key, luggage_id || generation)`, where `anchor_key` is derived via
  HKDF from the same raw master key already computed from your passphrase, domain-separated from encryption.
  This means the anchor can only be produced or validated with your current passphrase, and it rotates
  automatically the moment you change it (`passwd`/`upgrade-format`) - an anchor written under an old
  passphrase simply stops validating and is transparently replaced, it never blocks a legitimate `passwd`.
- On open, if the Luggage's current generation is *behind* the highest generation this anchor has recorded
  before, `cl open` shows the current vs. previously-seen generation and asks you to type an exact confirmation
  sentence to proceed anyway - the same pattern used elsewhere for other explicit, deliberate overrides. From
  the Python API, this is `PossibleRollbackDetected`; pass `accept_rollback=True` to `Luggage(...)` to proceed
  (this becomes the new locally-trusted baseline).
- The anchor is updated at open time (and right after a re-key), not on every individual write - so a
  rollback to a generation between two writes of the same still-open session is only caught on the *next*
  open, not immediately.
- This is explicitly a **local trust anchor, not a cryptographic guarantee**: it depends on this local state
  directory not being inside whatever synced/shared storage an attacker can also reach (true by default with
  `platformdirs` on every supported platform), and it can only warn about a rollback if this machine has
  actually opened a newer generation before. Moving a Luggage to a new machine for the first time, or restoring
  it after clearing local application state, is indistinguishable from "first time seen" - there is nothing to
  compare against yet.
- Format version 1 only, or a format version 2 Luggage without a `luggage_id` (predates this feature): no
  rollback anchor is checked or written. Nothing about opening or using such a Luggage changes.

### Automatic open chain (format version 2 only)

Separately from the rollback anchor above, every `open` of a format version 2 Luggage also extends a small,
local, append-only chain: each open signs (using the signing primitive above) a message tied to the manifest
generation seen at that moment, chained onto the last entry recorded locally for this Luggage.

- **Tolerant of the chain having been erased, or never existing on this machine** (e.g. a new machine, or
  cleared local application state): `cl open` shows a warning and asks you to type an exact confirmation
  sentence ("I ACCEPT A NEW CHAIN") before starting a fresh one. From the Python API, this is
  `SignatureChainNotEstablished`; pass `accept_new_chain=True` to `Luggage(...)` to proceed.
- **No warning for a genuinely brand-new Luggage** (nothing has ever been added to it, on any machine) - only
  for a Luggage that has real history but no local record of it on this machine.
- **`cl open --require-signature-chain` / `Luggage(..., require_signature_chain=True)`**: refuse to open
  unless this machine already has a verified local chain for this Luggage - no "start a new chain"
  confirmation is offered at all. For callers that want a hard guarantee rather than the default
  tolerant-of-a-new-machine behavior.
- Only the last link is checked on each open, not the full history - the same scope limitation the rollback
  anchor above already accepts for itself.
- Self-heals after `passwd`/`upgrade-format`: a re-key naturally makes the chain's last entry (signed under the
  old key) fail to verify under the new one - both commands extend the chain under the new key immediately,
  so the next `open` doesn't hit an avoidable warning for an entirely expected reason.
- Local state only: reading/decrypting a Luggage never depends on this - it's only ever consulted when opening,
  to decide whether to extend the chain.
- **`cl info --check <path>` / `Luggage.check_signature_chain()`**: a read-only way to ask "does this machine's
  local chain confirm it has already seen this Luggage's current state?" without extending the chain the way a
  regular `open` does. Since verifying a chain link requires the same signing key `sign()` uses, `--check` is the
  one `cl info` option that asks for the passphrase - `cl info` otherwise never does. The result is shown as a
  "Signature chain" row: "confirmed latest", "NOT confirmed" (new machine, cleared local state, or the passphrase
  changed since - the chain can't tell these apart, same as `open`'s own tolerant treatment of them), or "run with
  --check to verify" when `--check` wasn't passed. From the Python API, open with
  `Luggage(..., extend_signature_chain=False)` (skips the automatic check/extend entirely - no
  `SignatureChainNotEstablished`, no local write) and then call `check_signature_chain()` explicitly, any number
  of times, with no side effects.

### File permissions are a POSIX concept

The `.lug` file itself, exported CSVs (`esecrets`), and extracted files (`ecp`) are all created with `0600`
permissions (owner read/write only, no access for other users on the same machine). This is a real, meaningful
protection on Linux/MacOS. **On Windows it is effectively a no-op**: Python's `os.chmod`/`os.open` mode bits
don't implement Unix permission semantics there - at best they can toggle the read-only attribute, which does
not restrict which other accounts on the machine can read the file. A real equivalent on Windows would need
explicit ACLs (e.g. via `pywin32`/`icacls`), which cryptoluggage does not currently set. This is an accepted,
documented limitation rather than a fixed gap, consistent with Windows being a "last resort" platform for this
project for now.

### Luggage structure

Each Luggage is a sqlite3 database with a single table `token_store` containing 2 columns, `id` and `token`.
The `id` field is an integer that identifies the contents of the `token` field, and `token` is a blob that
contains the secret data.

IDs `-3`, `-2` and `-1` are always present:

* `-1`: The Luggage's cryptographic parameters. These include a random salt, which KDF is used and its
  settings (PBKDF2 iteration count, or Argon2id memory/time/parallelism), and the Luggage's format version
  (1 or 2, see "Security model" above). By default, PBKDF2 with 1 million iterations and a 24-byte random
  salt are used; all of these values are validated on load and rejected if out of a sane range.

  **Notes**:
    * This entry is the only one not encrypted; these parameters are not secret and they are needed to perform
      decryption.
    * From version 3.1.0 onwards, this field is stored in JSON format. In previous versions,
      it was stored using pickle, which could be dangerous if the database file was tampered with. Loading a
      Luggage created with an older version requires a one-time migration, which loads the pickle through a
      restricted unpickler that only allows the specific classes cryptoluggage's own parameters need. This
      remains unsafe if the file's integrity cannot otherwise be guaranteed, since it is still unpickling
      attacker-influenced bytes - so this migration is **not** available directly from `cl open --legacy` on
      your host. Instead, run it sandboxed:
      ```
      docker/legacy-migrate/migrate-legacy.sh <path-to-luggage.lug>
      ```
      This asks for the same confirmation sentence and your passphrase, then performs the migration inside a
      network-disabled Docker container that can only reach the one mounted file - a worst-case exploit of
      the unpickler cannot reach anything else on your machine. It rewrites the entry in the safe JSON format
      on success, so this should only ever be needed once per Luggage.
    * Versions prior to 3.1.0 used a salt length of 16 bytes, which was deemed safe enough by OWASP. The salt length
      is not automatically updated when opening an older Luggage.
    * A Luggage with no `format_version` in this entry (every Luggage predating this field) is treated as
      format version 1.
    * Format version 2 Luggages also have a `luggage_id`: a random, stable identity for this Luggage,
      independent of its file path (used by the rollback anchor - see "Security model" below). Generated once
      and preserved across `change_passphrase`; absent for format version 1 Luggages and for any format
      version 2 Luggage created before this field existed (until its next `change_passphrase` or
      `upgrade-format`, which assigns one).

* Format version 2 Luggages only: `-4`. An authenticated record of which entries currently exist in the
  Luggage (and a counter, the *generation*, that increases on every change), used to detect an entry having
  been deleted or an extra one injected by someone with write access to the file but not the passphrase. This
  alone does not protect against the entire Luggage file being replaced with an older, complete backup (that
  backup was genuinely valid when it was made, just stale) - see "Rollback anchor" under "Security model"
  below for the (local, best-effort) mitigation for that specific case.

* `-2`: The Luggage's secret texts. Each secret has a unique name associated with it, and arbitrary UTF-8 contents.
  The `token` field contains an encrypted representation of all secrets, structured as a dictionary indexed by name.
  Encryption of this secret dictionary is performed using the master cryptographic key. Each time the secrets are
  updated, a new random IV is generated for encryption.

  **Notes**:
    * Attackers with access to this field can infer the total amount of secret information, but not the number of
      secrets, their names or contents.
    * Format version 1 stores the dictionary of secrets using pickle. However,
        * decryption (and thus pickle.loads) is only performed after successful HMAC verification, so the integrity of
          the data is guaranteed. Thus, an attacker that tampers with this field cannot trigger arbitrary code execution
          without knowing the passphrase or encryption key.
        * From version 3.1.0 onwards, even if the passphrase is compromised, arbitrary code execution is made more
          difficult by using a custom restricted unpickler.
    * Format version 2 stores this dictionary as JSON instead of pickle, removing the deserialization
      surface entirely rather than just restricting it. This matters even though decryption is already
      authenticated (AES-256-GCM): an attacker who recovers your passphrase out-of-band (e.g. offline-cracking
      a weak one from a stolen copy of the file, without you ever noticing) and plants a tampered copy back
      for you to reopen would otherwise still get pickle-based code execution in your process, not just
      access to your secrets. JSON closes that residual gap.

* `-3`: The Luggage's secret file system structure. A tree of Dirs and leaf Files is stored here,
  representing the files and directories in the Luggage. Each File and Directory has a name, and Files have arbitrary
  binary contents. This entry contains only the structure of the file system (i.e., names and hierarchy), while the
  actual contents of each File are stored in separate DB entries (those with positive IDs).
  Encryption of this structure is performed using the master cryptographic key. Each time the structure is altered,
  a new random IV is generated for encryption. Like the secrets dict above, format version 1 stores this tree as
  pickle (integrity-checked before decoding, further restricted via the same unpickler); format version 2 stores
  it as JSON instead, for the same reason.
