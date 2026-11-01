# cryptoluggage

Cryptoluggage allows you to store your secrets (for example, passwords)
and private files encrypted inside a single, portable file.

Cryptoluggage itself has been tested on Linux and, to a lesser extent, on Windows and MacOS. Linux/POSIX is
the primary supported platform; Windows support is "last resort" - see the file-permission note below for a
concrete gap this implies.

## What's new in v4.0.0

A security-hardening pass, now built around **format version 2** (AES-256-GCM, authenticated central
index, JSON instead of pickle, `cl luggage upgrade`, random node ids reshuffled on every write, decoy
writes, a structured secret model, an ML-DSA-87 identity - this redesign was numbered format version 4
from when it first shipped until 2026-10-13, when it was renumbered to 2 for continuity once the number
was freed up, see the note just below), Argon2id (now the default for new Luggages, alongside this format
version 2), a local rollback-detector warning, envelope encryption with keyslots as part of format
version 2 (a random master key wrapped under one or more independent ways in - `key list`/`key add
password`/`key remove`), a FIDO2 hardware security key as an additional keyslot (`key add fido` -
touch-only by default, see "Hardware key (FIDO2)" below), commands organised in groups (`secret`, `file`,
`luggage`, `key`, `tpm`, `sign`, `util` - see "Command reference" below), new `luggage check`/`luggage
backup`/`luggage info`/`key pass`/`luggage upgrade` commands, boxed/sectioned help on every command and
surface, and a few breaking changes (`open` on a missing path now raises instead of creating one;
`--legacy` requires the sandboxed Docker tool; `create_new` on an existing path raises instead of exiting;
the Python floor is raised to 3.10, and `fido2>=2.0,<3` is now a plain, non-optional dependency).
**An earlier, different, intermediate format version 2 (the ORIGINAL format version 2 - a now-removed
symmetric-manifest/envelope-keyslot design, unrelated to today's format version 2 described above despite
the shared number) existed during development of this hardening pass but never shipped in a release - it
has since been removed outright: it can no longer be created or opened at all; its number was later reused
by the renumbering mentioned above.** Format version 2 (today's, formerly numbered 4) is the only format
besides the original format version 1, which stays fully supported forever (opening, re-keying, and
upgrading in place to format version 2). Full details in [`CHANGELOG.md`](CHANGELOG.md); rationale for
these design choices is in "Security model" below.

## Installation

`pip install cryptoluggage`

This now always installs `fido2` too (a plain dependency since v4.0.0, needed for the hardware-key keyslot -
see "Hardware key (FIDO2)" below); it is pure Python with no C extension, so this is a light addition
regardless of whether you ever use a hardware key. `cl info` shows a "Hardware key support" line confirming
it installed correctly.

## Creating and opening Luggages:

Luggages are created an opened from the CLI using the `create` and `open` commands of the `cl` tool.
The `cl` tool is an alias for `python -m cryptoluggage`, so both commands are equivalent.

Every `cl` help screen (a bare `cl`, `cl -h`/`cl --help`, `cl help`, `cl <command> -h`/`--help`, and an
unrecognized command) opens with the logo, then the same rounded-corner, orange-accent box style used
throughout the CLI (`cl info`) instead of argparse's plain default text; the box never prints wider than the
terminal - a label or value that wouldn't otherwise fit is wrapped onto continuation lines instead. Each box is
titled with the syntax that gets you back to that exact screen, e.g. `Syntax: cl help <command>` - with the
`<command>`/`<subcommand>` placeholder, and the real command/subcommand word itself in a per-group or
per-command listing below, both set apart in bold so the one word that answers "what do I type" stands out
from the surrounding `cl <group> `/`[options]` text. **A bare `cl`** (nothing else typed) shows only a small
box titled `Syntax: cl <command>` - `create`, `open`, `info`, `help` - the four commands needed to get going;
**`cl help`/`-h`/`--help`** show the fuller picture: the command *groups* (`-v` expands every group's own
subcommands plus the top-level shortcuts, each inline - see "Command reference" below). `cl <command> -h`
shows that one command's own card, titled the same way (`Syntax: cl help <command>`) and split into three
blank-line-separated groups - Summary, Usage, then each flag's own description (for `open`/`create`/`info`,
which take real flags). `cl open` itself also opens with the logo, then exactly what it always showed (the
System info box, the passphrase prompt, and so on). The interactive shell's `help` and `help <command>` show
this same kind of view (without the logo, and without the `cl ` prefix on box titles/rows, since you type the
bare command name inside an already-open session).

### Create and open a new Luggage at `<luggage_path>` from the CLI

`cl create <luggage_path>`

Example:

```
cl create test.lug
Passphrase: 
Confirm passphrase: 
◐ Luggage ◑
```

`cl create`, and the Python API's `Luggage.create_new()`, both always use the latest format
version and strongest KDF this cryptoluggage version supports (currently format_version 2,
`argon2id`) - there is nothing an already-existing file needs to stay compatible with, so a
brand-new one may as well start at the best this version can do. cryptoluggage's backward-
compatibility guarantee is that a file created today always stays readable in the future (every
format_version/KDF ever shipped is supported forever for reading and writing - see "Security
model" below), never that the *default* for a newly-created file stays frozen at whatever was
newest when it first shipped - so this default moves forward across releases, same as it just
did going from format_version 1/`pbkdf2` to 2/`argon2id`. **Creating a brand-new Luggage at
format_version 1, or with `kdf="pbkdf2"`, is no longer supported at all** - both always raise,
with no override - see "Security model" below. An *existing* format_version 1 or pbkdf2 Luggage
is completely unaffected: it still opens, re-keys, and upgrades in place exactly as before.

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

For a format version 2 Luggage, `cl open` may occasionally show a rollback warning instead of
opening directly - see "Rollback detector" under "Security model" below for what this means and
how to proceed.

### Change a passphrase or upgrade a format without the interactive shell

`cl key pass <luggage_path>` and `cl luggage upgrade <luggage_path>` are one-shot equivalents of `cl open`
followed by `key pass` or `luggage upgrade` and `quit` - useful for scripting, or when you just want
to do the one thing without landing in the interactive prompt. Both ask for the current
passphrase first (same as `cl open`), then behave exactly like their interactive-shell
counterparts - see "Change the passphrase of an open Luggage" below for `key pass` (including the
format-upgrade confirmation flow) and the `luggage upgrade` description in "Security model" for
`luggage upgrade`. Exit code is `0` on success (including `luggage upgrade`'s "already at the latest
format_version, nothing to do" case) and non-zero if anything was declined or failed (wrong
passphrase, mismatched new passphrase, declined confirmation).

```
cl key pass test.lug
Passphrase: 
New passphrase: 
Repeat new passphrase: 
Backed up the current luggage to test.lug.bak before re-keying.
Passphrase changed successfully.
```


### Inspect a Luggage without opening it

`cl info <luggage_path>` prints publicly-visible information about a Luggage - **without asking
for a passphrase**, since everything it shows comes from the file's own bytes (its name, size,
and a SHA-256 fingerprint of the whole file - useful for comparing copies without opening
either one) plus its plaintext parameters entry (salt, KDF choice, format version) and the raw
structure of its storage, never anything encrypted: format version, KDF (and its Argon2id
settings, if used), how many files are stored (not their names, sizes, or contents), how much space
compaction would reclaim, and the Luggage's `luggage_id` (format version 2 only). Safe to run on any
file, including ones you're not sure are even a Luggage, or an untrusted/corrupted one - it
never unpickles anything, even to recognize a pre-3.1.0 legacy file (that's inferred only from
the parameters not parsing as JSON).

By default this prints one small, styled box (drawn with `prompt_toolkit`, the same TUI
library used for the rest of the CLI's interactive prompts): a **System info** section
(hostname, then the currently-running Python/`cryptoluggage`/`cryptography` versions - about
the environment, not the file) and, if a path was given, a separate **Luggage info** box with
everything described above, printed right after it - two boxes, one per section, sharing one
column width so they still line up with each other. `<luggage_path>` is optional - omit it to
see just the System info box plus a reminder of this command's syntax. Pass `--json` to print
only the Luggage info as machine-readable JSON instead (never the system section - that's not
something about the file, so it's deliberately excluded from `--json`'s output).

Example:

```
cl info test.lug
╭──────────────────────────────────────────────────────────────────────────────────────────╮
│                  System info                                                             │
│              Hostname : mymachine                                                        │
│        Python version : 3.12.0                                                           │
│ cryptoluggage version : 4.0.0.dev0                                                       │
│  cryptography version : 50.0.0                                                           │
╰──────────────────────────────────────────────────────────────────────────────────────────╯

╭──────────────────────────────────────────────────────────────────────────────────────────╮
│                 Luggage info                                                             │
│                  Name : test.lug                                                         │
│                 Files : 0                                                                │
│            Luggage ID : 92dcffae19de4a54904dd90653721227                                 │
│               SHA-256 : e7c5e9738dac26280863b0546ef51c0cba84d4d76301707f362717c8d74bd4fa │
│        Format version : 2 (cryptoluggage >= v4.0.0)                                      │
│        Rollback check : present (unverified: run with --check)                           │
│  Generation (advisory) : 0                                                              │
│                  Size : 12288 bytes (12.0 KiB)                                           │
│     Reclaimable space : 0 bytes (0 B, 0.0%)                                              │
│                   KDF : pbkdf2                                                           │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
```

The box leads with Name, Files, Luggage ID, SHA-256, Format version, and Rollback check - identity and
trust at a glance - before the more routine Size/Reclaimable space/Secrets/KDF details. **Generation
(advisory)** (format version 2 only) shows right after Rollback check: a plaintext, forgeable mirror of the
central index's generation counter, needing no passphrase - uncolored, since nothing security-relevant ever
trusts it (see "Rollback detector" below for what it is actually for and why it is never the value the real
rollback check compares). **Reclaimable
space** is how much smaller the file would get if compacted (see "Reclaim unused space" below); it needs
no passphrase either, coming from SQLite's free-page bookkeeping rather than anything encrypted. **Secrets** (the secret count) only
appears once the session is authenticated - `cl info --check`, or the interactive shell's `info` command -
since, unlike Files (visible from row roles alone, no passphrase needed), it requires decrypting the
Luggage; a bare, unauthenticated `cl info <path>` never shows it.

Each box uses rounded corners, a centered title, and right-aligned labels, all in the project's
established orange accent - except **Format version** (colored green, "OK", when it's already the best
this cryptoluggage version supports - currently format_version 2 - or amber, "WARN", otherwise, a nudge
towards `cl luggage upgrade`, not a claim that format_version 1 is unsafe) and **Rollback check** (blue,
green, amber, or red depending on state - see below). **KDF** is colorless - `cl create`/`key pass`/
`luggage upgrade` all default to the best KDF (currently `argon2id`) alongside the best format_version, so
a separate KDF color would just repeat the same nudge a second time.

**Luggage ID** and **Rollback check** both always appear, for every format_version, rather than being
silently omitted for format_version 1 (which predates both): **Luggage ID** shows `N/A (format v1)` since
format_version 1 never had one to begin with, and **Rollback check** shows
`N/A (format v1) (>= v4.0.0)` - format_version 1 has no manifest/generation counter to compare against in
the first place, and `(>= v4.0.0)` notes the release that introduced the mechanism for format_version 2
Luggages.

For format_version 2, **Rollback check** shows one of three terse, color-coded words once a verified
comparison against this machine's local record is available (interactive `info`, the box `cl open`/
`cl create` auto-display once a session starts, or `cl info --check`):

```
│        Rollback check : valid                                                            │
```

- **`valid`** (green): a local record exists, is signed correctly, and reports a generation at or before
  the Luggage's current one - nothing suspicious found.
- **`not present`** (amber, a warning - but never a confirmation prompt): no verifiable local record for
  this Luggage exists on this machine at all - a new machine, a cleared local state directory, or a
  legitimate passphrase change since it was last written are all ordinary, human-explainable situations,
  not a verdict on the Luggage itself. Opening proceeds normally regardless; a fresh record is written.
- **`invalid`** (red): the local record verifies correctly but reports a HIGHER generation than the
  Luggage's current one - an actual possible rollback (see "Rollback detector" below). Unlike the two
  states above, *opening* a Luggage in this state stops and asks for an explicit typed confirmation before
  proceeding (`PossibleRollbackDetected` / `accept_rollback`) - `cl info --check`'s read-only report is not
  affected either way, since it never opens for real.

Without a verified comparison at all (bare `cl info`, no `--check`, no passphrase asked), only presence is
knowable, not validity: `present (unverified: run with --check)` - only "present"/"unverified" colored blue
(informational, a nudge that real verification is one flag away, not a judgment either way), the rest of
the text left uncolored - or amber `not present`, the same word `--check` would also use for "no record",
since it means the same thing either way. Presence needs no passphrase, just a local file-existence check;
pass `--check` (format_version 2 only, and the one `cl info` option that does ask for a passphrase) to
upgrade "present" into an actual verified `valid`/`invalid` result.

Omit the path (`cl info`) to see only the System info box plus a usage reminder. Pass `--json` (only
meaningful with a path) to get the Luggage info as plain JSON instead, with no System info mixed in - it
never includes the raw `row_ids` list `Luggage.inspect()` itself also returns (as a Python API result), an
internal implementation detail neither view needs to report on; just the file count (`"file_row_count"`).
`cl info` also queries PyPI for the latest released `cryptoluggage`/`cryptography` versions by default,
coloring those two rows accordingly (PEP 440-aware, not a plain string comparison): green ("OK") if exactly
the latest release, amber ("WARN") if genuinely older, or magenta if numerically *ahead* of the latest
published release - a dev/pre-release build, its own distinct state rather than being lumped in with either
OK or WARN. This is the only case where `cl info` touches the network at all, and degrades to "latest:
unknown - offline?" rather than erroring if unreachable. Pass `-q`/`--quiet` to skip it entirely. Each
package's result is cached for the rest of the calendar day (a small JSON file under the platform's per-user
cache directory - e.g. `~/.cache/cryptoluggage` on Linux, `CRYPTOLUGGAGE_CACHE_DIR` overrides it), so this is
normally a fast, local lookup rather than a fresh network call every time; a failed lookup is never cached,
so the very next call retries rather than staying "unknown" until tomorrow. The interactive shell's own
`info` command (and its auto-display when `cl open`/`cl create` starts a session) checks the same way by
default - pass `info true` to suppress it for that one call.

## Command reference

Commands are organised in seven **groups**. Each is available both on the command line
(`cl <group> <subcommand> <luggage_path> [arguments]` - the luggage path comes first after the subcommand,
optional arguments are `--flags`) and at the interactive prompt (`<group> <subcommand> [arguments]`, no path -
the Luggage is already open, and optional arguments are plain words: `secret export out.csv force`; a
`--flag` spelling such as `--force` works there too).

| Group | Purpose | Subcommands |
|---|---|---|
| `secret` | secret management | `ls [filter]`, `cat <name\|index>`, `set <name>`, `rm <name\|index>`, `qr <name> [prefix]`, `export <csv> [force]`, `import <csv>`, `info` |
| `file` | encrypted file management | `ls [filter]`, `tree [filter]`, `import <disk> <virtual>`, `extract <virtual> <disk> [force]`, `mv <src> <dst>`, `rm <virtual>`, `info` |
| `luggage` | vault file management | `create <path>` and `open <path>` (command line only: they start the prompt), `info [path]`, `upgrade [kdf]`, `compact [force]`, `check`, `backup <dest> [force]` |
| `key` | keyslot management | `list`, `add [type] [mode]` (password/tpm/fido/recovery; tpm's mode is machine/os/session), `remove [slot_id]`, `pass` |
| `tpm` | TPM broker service management | `install [--print-only]`, `uninstall [--print-only]`, `info` |
| `sign` | data signing and verification | `<file>`, `verify <file> <signature>`, `info` |
| `util` | system utilities | `passgen [length] [type]`, `help`, `quit` (prompt only), `info` |

- **Top-level shortcuts.** The secret and file commands also stay available as top-level words, exactly as
  before, with their aliases: `scat` (`sprint`), `sls` (`slist`), `sset`, `srm` (`rmsecret`), `qr`, `esecrets`
  (`es`), `isecrets` (`is`), `ls` (`fls`), `tree`, `icp`, `ecp`, `mv` (`fmv`), `rm` (`frm`) - on the prompt, and
  on the command line as one-shot commands (`cl scat <luggage_path> <name>` is `cl secret cat <luggage_path>
  <name>`). So are `open`, `create`, `info`, `upgrade-format`, `compact`, `check`, `backup`, `passgen`, `help`,
  `quit` and `sign`.
- **`info` in every group.** `secret info` (number of secrets and their total size), `file info` (files,
  folders and their stored, encrypted size), `luggage info` (the Luggage info box, i.e. `cl info`: needs no
  passphrase on the command line), `key list` (the keyslot list plus a summary by type; `key list identify` /
  `--identify` also touches a connected FIDO2 key) and `util info`
  (the System info box). None of them ever prints a secret value.
- **Help.** A bare `cl` shows the logo and a small box - titled with the syntax itself, `Syntax: cl <command>`
  - naming the four commands needed to get going (`create`, `open`, `info`, `help`). `cl -h`/`cl help`/`help`
  show the fuller picture: the logo, then a box (titled `Syntax: cl help <command>`) listing
  the command groups. Add `-v` (`cl -h -v`, `cl help -v`, `help -v`) to expand every group with all its
  subcommands and the top-level shortcuts. `help <group>` (or just `<group>`, or `<group> -h`) shows one
  group - its own box is titled `Syntax: cl help <group> <subcommand>`, and on the command line each row
  inside is copy-paste-ready with `<luggage_path>` already in it (the prompt never shows it there - it's
  implicit inside an already-open session); the subcommand word itself is bold, set apart from the `cl
  <group> ` prefix and any trailing arguments/options. `help <group> <subcommand>` (`help key add`) and
  `help <command>` (`help scat`) show one command's card, titled the same way (`Syntax: cl help <command>`)
  and split into three blank-line-separated groups: Summary, Usage, then each flag's own description.
- **Kebab-case only.** Every command, alias and flag is kebab-case (`upgrade-format`, `--print-only`,
  `--slot-id`); the old underscore duplicates (`upgrade_format`, `key_add`, `trust_machine`, ...) are gone.
- **Removed names** (no aliases): `keys`, `key-add` (the pre-group one), `key-revoke`, `trust-hw-key`,
  `trust-machine` (and `trust`), `repass`, `upgrade` (the old command-line name), `tpm-install`/`tpm-status`/
  `tpm-uninstall` (the pre-group ones), `verify-signature`, `passwd`, and - this cycle - `key-rename` (labels
  are gone, see "Keyslots" below) and the type-specific `key add-passphrase`/`add-hw-key`/`add-tpm`/
  `add-recovery` and `key remove-passphrase`/`remove-hw-key`/`remove-tpm`, folded into one `key add <type>
  [<mode>]` and one `key remove [slot_id]`; `key tpm install`/`uninstall`/`info` moved to their own top-level
  `tpm` group. Replacements: `key list`, `key add <type> [<mode>]`, `key remove [slot_id]`, `key pass` (for
  `passwd` and `repass`), `luggage upgrade` (`upgrade-format` at the prompt), `tpm install|info|uninstall` and
  `sign verify`. **Removed again, 2026-10-10 ("clean setup" - just sign/verify/export-identity, all backed by
  the ML-DSA-87 identity, see "Sign arbitrary data with an open Luggage" below)**: `sign info` (gone outright)
  and `sign verify-identity` (folded into `sign verify`, which is now the ONLY verify command and needs no
  passphrase at all).

## Using secrets within an open Luggage

Luggages can contain any number of secret texts, each identified by a unique name.
These secrets are stored encrypted within the Luggage file, and may contain 
passwords, recovery tokens, or any other sensitive information you wish to keep safe.

Once a Luggage is opened with `cl open` (or `cl create`), you can use the following commands
within the Luggage prompt to manage your secrets:

### Create a new secret in an open Luggage

Use `sset <secret_name>` (or `secret set <secret_name>`) to edit a secret with name `<secret_name>` (spaces allowed), or create it if it does not exist.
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

Use `sls` (or `secret ls`) to list all secrets stored in the opened Luggage.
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

Use `scat <secret_name>` (or `secret cat <secret_name>`) to show the contents of that secret. You must provide the full name of the secret,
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

You can use the `passgen <length=32> <type='full'>` command (also `util passgen`) to generate a strong random password 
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

You can use the `help` command to get a list of all available commands within an opened Luggage,
organised in groups (secret, file, luggage, key, sign, util) - the same `cl info`-styled
box, one line per group; `help -v` expands every group, `help secret` shows one. Pass a specific command
name (e.g. `help srm`, `help secret rm`) to see that command's own card instead - a small Summary/Usage box, plus
its full detail text below if there is one. These include:

- `srm <secret_name>` (`secret rm`): Remove the specified secret.
- `esecrets <output_csv_path>` (`secret export`): Export all secrets to an unencrypted CSV file at `<output_csv_path>`.
- `isecrets <input_csv_path>` (`secret import`): Import secrets from an unencrypted CSV file at `<input_csv_path>`. Any row with
  fewer than 2 columns is skipped with a warning naming the row number, rather than aborting the whole import.

## Using encrypted files within an open Luggage

Luggages can also contain an encrypted file system structure, allowing you to store private files and directories
within the Luggage. Each file is stored encrypted, and so is the structure of directories and file names.
Once a Luggage is opened with `cl open` (or `cl create`), you can use the following commands
within the Luggage prompt to manage your encrypted files:

### Import existing files from disk into the opened Luggage

Use `icp <source_path> <luggage_dest_path>` (or `file import`) to import a file or directory from your local disk 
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

Use `ls` or `tree` (or `file ls`/`file tree`) to list the files and directories stored within the opened Luggage.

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

Use `ecp <luggage_source_path> <dest_path>` (or `file extract`) to extract a file or directory from the opened Luggage.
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

You can use the `help` command to get the list of command groups within an opened Luggage (`file` has
`ls`, `tree`, `import`, `extract`, `mv`, `rm` and `info`).
These include:

- `rm <luggage_path>` (`file rm`): Remove the specified file or directory from the Luggage.
- `mv <old_luggage_path> <new_luggage_path>` (`file mv`): Rename or move a file or directory within the Luggage.

## Managing and backing up Luggages

### Change the passphrase of an open Luggage

(See also `cl key pass <luggage_path>` above, for changing a passphrase without entering the
interactive shell first.)

You can change the passphrase protecting an open Luggage using the `key pass` command from the Luggage prompt.
This command will prompt you to enter a new passphrase, and then it will re-encrypt all data within the Luggage
(you will need the previous passphrase to open the Luggage, but not to change it). The whole re-key is atomic
(a single database transaction), so an interruption partway through leaves the Luggage exactly as it was before
`key pass` was run, never in a half-changed state. `key pass` also copies the Luggage to `<luggage_path>.bak` before
starting, as an extra precaution. `key pass` also resets the Luggage's kdf/Argon2id settings to this cryptoluggage
version's current strongest, regardless of what it used before (see "Security model" below) - so it may take a
moment longer than previous versions if the Luggage was on PBKDF2 or older Argon2id settings.

**If the Luggage is not yet at the latest `format_version` this cryptoluggage version supports, `key pass` also
upgrades it there as part of the same action** - a structural, one-way change (random node ids reshuffled on
every write, decoy writes, an ML-DSA-87 identity, a structured secret model - see "Security model" below), so
it asks for an explicit typed confirmation
sentence *before* the passphrase prompts, separate from the new passphrase itself. Declining (typing anything
else) aborts the whole command - the passphrase is not changed either. This combined behavior is CLI-only: the
Python API's `change_passphrase()`/`upgrade_format()` stay two separate calls, each with their own
pre-existing rules unchanged (a caller who wants the same effect programmatically calls `upgrade_format()`
then `change_passphrase()`, same as `key pass` does internally).

Example (Luggage already at the latest format_version):

```
◐ Luggage ◑ key pass
New passphrase: 
Repeat new passphrase: 
Backed up the current luggage to test.lug.bak before re-keying.
Passphrase changed successfully.
```

Example (Luggage still at format_version 1):

```
◐ Luggage ◑ key pass
This Luggage is at format_version 1; changing its passphrase will also upgrade it to format_version
2 (cryptoluggage >= v4.0.0) - a structural, one-way change (see 'Security model' in the README:
random node ids reshuffled on every write, decoy writes, an ML-DSA-87 identity, a structured secret
model - there is no downgrade path back). A full backup is taken first regardless. Type exactly the
following to proceed:
UPGRADE
> UPGRADE
New passphrase: 
Repeat new passphrase: 
Backed up the current luggage to test.lug.bak before re-keying.
Passphrase changed and format upgraded to format_version 2 successfully.
```

### Keyslots: more than one way into a Luggage

Every **format version 2** Luggage uses **envelope encryption**: its contents are encrypted under a random
key of its own, and that key is stored wrapped inside one or more *keyslots*. A keyslot is one independent
way in - a passphrase today; a hardware security key or the TPM in a later version. Any single keyslot
unlocks the whole Luggage on its own, and they are all equal: there is no "primary" passphrase that the
others depend on.

This is not a separate setting you turn on: it is simply part of what format version 2 *is*, alongside
AES-256-GCM and the authenticated central index. Every Luggage created by cryptoluggage 4.0.0 or later has it
(format version 2 is the default for new Luggages); a format version 1 Luggage has no keyslots at all, and
`luggage upgrade` is what gives it some.

The practical consequences are worth knowing even if you only ever use one passphrase:

- Adding or removing a way in is **instant**, whatever the size of the Luggage - nothing is re-encrypted,
  only the (small) wrapped copy of the key changes.
- Changing your passphrase no longer re-encrypts everything either: it rewraps your keyslot, and every
  *other* keyslot keeps working exactly as it did.
- Nothing about which keys are enrolled is stored readably in the file - not even what *kind* of key each
  slot holds. Unlocking simply tries what you supplied against every keyslot until one works, so an attacker
  with a copy of the file cannot tell whose keys - or what kinds of key - can open it.

`key list` lists them, one line each (a 6-character id - `key remove` takes it or any unique prefix of 4+ characters - type, **device**, **host** - the node that created it, since 4.0.1, "-" for older slots - details, creation time). `key add` is the one way to
enroll any of them: given a `type` (`password`, `tpm`, `fido` or `recovery`) it skips straight to that type's own
flow (for `tpm`, a `mode` too - `machine`, `os` or `session`, see "TPM keyslot"); left out, it asks step by step -
`key add` alone is the full guided wizard, `key add tpm machine` enrolls a machine-bound TPM key with no prompts
beyond its own typed confirmation. `key remove [slot_id]` (short form: `key rm`) removes one, by id - `key list` shows the ids; without
one, every keyslot is listed and the id asked for. Each is also available as a one-shot `cl key list
<luggage_path>`, `cl key add <luggage_path> [--type TYPE] [--mode MODE]`, `cl key remove <luggage_path> [--slot-id X]`, ...
outside the interactive shell.

Keys carry no human label any more (removed - it added nothing a machine-derived fact didn't already cover better):
`key list`'s DEVICE column instead shows what actually backs each key, always present - `we:tb:ra:in` for a
passphrase, `tpm:<hostname>` for the TPM, `fido:<product>:<fingerprint>` for a hardware key, `dr:yp:ap:er` for a
recovery code (the MAC-address-style grouping spells "wetbrain"/"drypaper" - a passphrase lives in your head, a
recovery code on paper). All stored only inside the slot's encrypted private_info, so `key list` needs the password
to show it.

```
◐ Luggage ◑ key list
╭────────────────────────────────────────────────────────────────────────────────────────╮
│ Keyslots - independent ways to unlock this Luggage's secrets and files                 │
│ ID       TYPE         DEVICE         HOST       DIFFICULTY   DETAILS   CREATED (UTC)    │
│ 1f0a3c   passphrase   we:tb:ra:in    laptop   years        -         2026-11-01 10:17 │
╰────────────────────────────────────────────────────────────────────────────────────────╯
Summary: 1 (1 passphrase).

◐ Luggage ◑ key add password      (or: key add pass)
Passphrase for the new keyslot: 
Repeat it: 
Enrolled keyslot 7b52...9e. It can now open this Luggage on its own.
```

**The last remaining keyslot cannot be removed.** A Luggage whose key is wrapped under no keyslot at all is
permanently unopenable - the key is random, so there is no passphrase to fall back to. Enroll the
replacement first, then revoke the old one. For the same reason, keep at least one keyslot you cannot lose:
a passphrase you remember, rather than only a device you might misplace. Note also that revoking a keyslot
removes a way *in*; it does not re-encrypt the Luggage, so it is not a remedy for a key someone has already
extracted.

A format version 1 Luggage (anything created before 4.0.0 - a brand-new one can no longer be created at
format_version 1 at all, see "Create and open" above) derives its key straight from its passphrase and
therefore has no keyslots at all. `luggage upgrade` (or `cl luggage upgrade <luggage_path>`) gives it some,
as part of the one operation that moves it to format version 2: it takes a backup, generates the random
master key, re-encrypts every entry under it and writes the initial passphrase keyslot, all in a single
transaction - an interruption partway through leaves the original untouched. Your passphrase doesn't
change. This is never automatic: an existing Luggage keeps working exactly as it is, forever, unless you
ask for this explicitly.

### Recovery code (printable PDF)

`key add recovery [--output PATH]` adds a spare way in for the day the hardware key is lost or the TPM is
reset: a random **recovery code** of 160 bits, written to a one-page A4 PDF. It is a perfectly ordinary passphrase
keyslot - the file format gains nothing new - whose passphrase the machine chose. The code is **never shown on the
terminal and never stored** anywhere but the PDF, so print it, then delete the file, and keep the paper somewhere
physically safe, away from this computer: whoever holds the sheet can open the luggage with no other password. The
sheet says so in a box at the top, and the command makes you type `OPEN` first.

The sheet has the code in eight groups of four characters (0-9 and A-Z without I, L, O, U, so nothing is ambiguous when
copied by hand), a four-character check group that catches typos (it adds no strength), a QR of the same code, the
luggage file name, the key id, the date, and how to use and remove it. To use it, type the code at the
passphrase prompt of `cl open`: case, spaces and dashes are ignored, O reads as 0 and I or L as 1, the check group may
be left out, and a check group that does not match is reported as a typo. Remove it like any passphrase key
(`key remove <id>`, the id is on the sheet). It uses a fast KDF (160 random bits gain nothing from a slow
one), so it does not slow the passphrase prompt down.

The command asks whether to protect the PDF with a password, and if so asks for it twice (never on the command line).
That uses the PDF standard security handler with **AES-256** (PDF 2.0, revision 6, the current ISO 32000-2 mechanism);
the owner password is random and discarded, so nobody can lift the print-only permissions. It is a second lock on the
paper's digital copy, not a replacement for keeping the printout safe: a weak password still falls to an offline guess,
and viewers differ in how they treat PDF passwords. If the PDF cannot be written the keyslot is removed again, so a key
whose code was never delivered does not linger. An existing file is never overwritten.

PDF output needs the optional `fpdf2` package: `pip install 'cryptoluggage[pdf]'`. Without it the command refuses before
enrolling anything.

### Hardware key (FIDO2)

> **Status: not yet tested on a real security key** (hardware key pending). It has only been exercised against a
> software CTAP2 authenticator in the test suite; treat it as experimental and keep another way in.

A FIDO2 security key (a YubiKey or similar) can be enrolled as an additional keyslot, alongside your
passphrase - not instead of it. `pip install`ing cryptoluggage now always pulls in `fido2` (`fido2>=2.0,<3`,
a plain dependency since v4.0.0, not an optional extra) - `cl info`'s "Hardware key support" line confirms
it is actually available.

```
◐ Luggage ◑ key add fido
Found: YubiKey 5 NFC (AAGUID ...)
this key has no PIN or biometric capability at all - it will always be touch-only, and cannot later start
demanding a PIN.
Your passphrase (and any other keyslot) keeps working - nothing is re-encrypted. This key's own secret
derives the unlock key internally; nothing about it is stored in the clear, not even that a hardware key is
enrolled at all. Opening will need only this key plugged in and a touch - no PIN, no password - so anyone
who can physically touch this key while it is plugged in can open this Luggage; a locked screen is what
stands between them and it. It survives copying this file elsewhere. A lost or reset key takes every
Luggage it was ever enrolled into down at once, with no warning and no recovery from the key's side (a plain
'ykman fido reset' done for an unrelated website login is enough) - enroll a second, backup key while both
are in hand. Type exactly the following to proceed:
TRUST
> TRUST
Enrolled keyslot 9c4e...1a (2 touch(es)). It can now open this Luggage on its own.
```

**What it actually is.** Not an authentication mechanism - the key is used purely as a non-extractable PRF,
via the FIDO2 `hmac-secret` extension. The exact same touch that would unlock a LUKS-encrypted disk on Linux
via `systemd-cryptenroll --fido2-device` derives cryptoluggage's own key-encryption key, per Luggage,
without the key ever leaving the device. Every Luggage a key is enrolled into shares one resident
(discoverable) credential on that key - `cl open`/`key add fido` never store which credential or which
device in the clear; they simply try the connected key and see if it opens something.

**Touch-only, and what that accepts.** By default, opening needs the key plugged in and a touch - no PIN, no
password. This is a deliberate trade against PIN-entry friction on every unlock, and it narrows the security
boundary to "the key is present and someone touched it" - for a key left permanently plugged in, that is
close to no secret at all, only possession. If you want a stronger boundary, set a PIN on the key yourself
(`ykman fido access change-pin`, or similar) - cryptoluggage does not lower a key's own PIN/UV requirement,
it simply doesn't add one of its own.

**The `alwaysUv` drift warning.** Some keys (a YubiKey Bio, or any key with "Always Require UV" turned on)
never honour touch-only in the first place - `key add fido` detects this from the same no-touch capability
check it already makes, and tells you up front which of three cases applies: no PIN/biometric capability at
all (this key will always be touch-only); a PIN/biometric it doesn't have configured *yet* (a genuine risk -
if one gets configured later, by cryptoluggage or by anything else, this keyslot can silently stop
unlocking, for every Luggage that key is enrolled into, at once); or a PIN/biometric already active (every
unlock through this key will ask for it, regardless of cryptoluggage's own policy). If a key's PIN policy
changes after enrollment in a way that invalidates the recorded state, opening through it fails cleanly with
a message pointing back at `key add fido` - re-run it to re-enroll.

**The reset/lockout warning, stated plainly.** A FIDO2 keyslot fails in one way a passphrase (or the TPM)
never does: resetting the key (`ykman fido reset`, or 8 wrong PIN attempts *from any application*, not just
cryptoluggage) erases every credential on it - and therefore this keyslot, in every Luggage that key was
ever enrolled into, simultaneously, with no warning and no recovery. `key remove` only removes this
Luggage's own wrapped copy of the key; it never touches the credential on the device itself, since other
Luggages may still depend on it - `ykman fido credentials delete` is the manual, cross-Luggage-destructive
way to actually remove it from the key.

**Backup-key advice.** Because of the above, treat a FIDO2-only Luggage as strictly riskier than a
passphrase-protected one: keep at least one passphrase keyslot you cannot lose, or enroll a second physical
key while both are in hand, before relying on hardware-only access.

`cl open` tries an enrolled FIDO2 key automatically, before asking for a passphrase at all (if the key does
not open the Luggage, or you press Ctrl-C during the touch wait, it falls back to the ordinary passphrase
prompt; `CRYPTOLUGGAGE_FIDO2_TIMEOUT=<seconds>` changes the 30s touch deadline) - `--no-fido2` (or
`CRYPTOLUGGAGE_NO_FIDO2=1`) skips this entirely,
`--fido2` forces the attempt even if a PIN-retry budget would otherwise skip it, and `--fido2-device N`
picks a specific key when more than one is connected (cryptoluggage otherwise refuses to guess, rather than
risk offering the wrong PIN to the wrong key). `key list identify` (`cl key list <luggage_path> --identify`) touches a connected key once and marks
which slot it opens.

### TPM keyslot

On Linux, a Luggage can also be enrolled to unlock automatically using this machine's TPM - no
passphrase typed at open time, as long as the TPM (or its broker) is reachable.

**Why a broker daemon, instead of just joining the `tss` group.** The obvious approach - add
your user to `tss`, the group that owns `/dev/tpmrm0` - was considered and rejected: `tss`
access is chip-wide and undifferentiated. It includes `tpm2_clear` (wipes every sealed object
on the chip, for every user and every application - usually unrestricted, since owner-hierarchy
auth is rarely set) and the ability to trip dictionary-attack lockout against objects that have
nothing to do with cryptoluggage. Handing that to an interactive user account just to unlock a
password manager is too broad a grant. Instead, cryptoluggage installs its own small, dedicated
system service, `cryptoluggage-tpmd`, which alone holds `tss` membership and exposes only three
operations (`hello`/`seal`/`unseal`) scoped exactly to cryptoluggage's own sealed-object format -
structurally incapable of ever issuing `TPM2_Clear`, an NV/persistence/import/export/sign/quote
command, or anything hierarchy-level. Your own user joins a separate, narrowly-scoped
`cryptoluggage-tpm` group instead, which only grants access to the daemon's Unix socket. Nothing
is ever persisted on the chip across requests - every seal/unseal is a self-contained,
stateless round trip.

**Install / status / uninstall** (Debian/systemd only for now; anything else gets a script
printed for manual review instead of being auto-run):

```
$ cl tpm install               # prints the install script, asks for a typed confirmation, then
                               # runs it via sudo - creates cryptoluggage-tpmd, its socket unit,
                               # and adds YOUR user to cryptoluggage-tpm (never tss)
$ cl tpm install --print-only   # print the script and do nothing else - the supported route
                                     # for manual review/adaptation, or on a non-Debian system
$ cl tpm info                   # read-only, no root - which access route (daemon/direct/none) is
                                # currently available; useful right after a failed TPM unlock
$ cl tpm uninstall              # removes the service; touches no users, groups, or enrolled
                                # keyslots - they simply stop working until reinstalled
```

`tpm install`/`tpm uninstall` need no luggage (and no passphrase): they are their own top-level group
(machine-level - no luggage path at all), and also work at the interactive prompt (`tpm install`), with the
very same typed confirmation before anything is run via sudo - the script is printed first, and nothing on
this machine changes without it. `tpm info` prints the same report at the prompt as on the command line.

**Enrolling and using it**, once the service is installed (or if you already have direct
`/dev/tpmrm0` access for some other reason - see `--no-tpm`/`CRYPTOLUGGAGE_NO_TPM` below):

```
◐ Luggage ◑ key add tpm session
This seals your Luggage's master key inside this one physical TPM chip. [...]
Type exactly the following to proceed:
REBOOT
> REBOOT
Enrolled TPM keyslot 9f2c...1a (bind=none, session=True). It can now open this Luggage on its own.
```

`key add tpm <mode>` needs **exactly one** of three modes (`key add tpm machine` at the prompt,
`cl key add <luggage_path> --type tpm --mode machine` on the command line); left out, it is asked for at the
prompt (the CLI has no interactive fallback, so give `--type`/`--mode` there); any other value is refused and
enrolls nothing:

- `machine` - the seal is bound to this machine's firmware-level PCR state (PCR 0-3): the slot lapses on a
  firmware update or a change of firmware/Secure-Boot settings, but survives kernel, bootloader and OS updates.
  Confirmation text: `MACHINE`.
- `os` - bound to the boot chain (PCR 4,7): lapses on a shim/GRUB/systemd-boot or Secure Boot certificate
  update. Confirmation text: `OS`.
- `session` - not bound to any PCR, but ephemeral: the required local secret is stored in the runtime directory
  (tmpfs) instead of your home directory, so the slot stops working at the next reboot by design. Confirmation
  text: `REBOOT`. (The library-only persistent, PCR-unbound level asks for `PERMANENT`.)

(The old persistent, PCR-unbound level - bind none, not session - can no longer be created from the
command line or prompt; the library's `Tpm2Factor(bind="none")` still can, and slots already enrolled that way
keep working.) `help key add` explains exactly what each level does and does not survive.

**`--no-auth` (2026-10-13), `machine`/`os` only: "no extra key" opt-in.** `key add tpm machine --no-auth` /
`key add tpm os --no-auth` drops the local auth-secret file entirely - booting into the right PCR state is the
*only* gate, nothing to lose, sync, or leak. This is a genuine security-model tradeoff, not a strict upgrade:
normally a TPM keyslot needs *both* the right PCR state *and* a secret that lives only on this one machine; with
`--no-auth`, anyone or anything that can reach the TPM while the machine is in that exact boot state opens the
Luggage, no secondary secret required at all. It's the right choice if your threat model is "trust this
machine's boot state, full stop" (the same model `systemd-cryptenroll`'s TPM2 disk auto-unlock uses) rather than
"the TPM is a second factor alongside something only I know." Refused for `session` - PCR state is normally
identical across an ordinary reboot, so a PCR-only slot would never actually expire at reboot the way `session`
is supposed to.

Once enrolled, `cl open <luggage_path>` tries the TPM automatically, before ever prompting for a
passphrase; `--no-tpm` (or `CRYPTOLUGGAGE_NO_TPM=1`) skips that and goes straight to the prompt.

**The lockout warning, stated plainly.** While a TPM keyslot exists, anyone who can run commands
as your user on this machine can open the Luggage without typing anything - a locked screen is
what stands between them and it. The keyslot also depends on a local, per-user secret stored
outside the Luggage file (`$XDG_CONFIG_HOME/cryptoluggage/`, typically `~/.config/cryptoluggage/`
- never stored inside the Luggage file itself) - **unless enrolled with `--no-auth` above, which
has no such file at all.** Losing that file, or moving the Luggage to another machine, disables
*this* keyslot only - your passphrase (and any other keyslot) is unaffected. As always, keep at
least one keyslot you cannot lose: a passphrase you remember.

**Automatic hygiene, on every open (2026-10-13), nothing to configure:**
- A `session` keyslot that was enrolled on THIS machine but has expired (a reboot happened since) is
  automatically revoked - it could never unseal again anyway (its secret lived only in tmpfs), so there's no
  reason to leave it cluttering `key list`. A `session` keyslot enrolled on a *different* machine (a synced
  `.lug` file) is never touched - it may still be perfectly valid there.
- An `os`-bound keyslot that can no longer be unsealed (almost always a kernel/bootloader/Secure Boot change
  since enrollment) shows a compact nudge right before the prompt:
  ```
  <>
  ⚠ Key 9f2c...1a is not compatible with the current OS (re-enroll: key remove, then key add tpm os).
  <>
  ```
  Purely informational - the Luggage already opened successfully some other way; this just flags that one slot
  needs re-enrolling.

### Information about the open Luggage

As soon as `cl open` or `cl create` successfully starts an interactive session, it prints the same System
info/Luggage info boxes `cl info <path>` would - immediate context (format version, KDF, size, rollback
check...) about the Luggage without having to ask. Run `info` again at any point in the session to see it
once more; unlike `cl info --check`, it never needs an extra passphrase prompt for the Rollback check's
actual comparison, since the session is already authenticated. That Rollback check result is frozen at what
this session found when it opened - the local record is (re)written to match immediately afterwards, so a
live re-check later in the same session would always just report `valid` and silently hide a genuine
`not present`/`invalid` finding from when the session actually started.

If the Luggage just opened is not yet on the strongest format_version/kdf this cryptoluggage version
supports, `cl open` also prints a brief, sober-colored (amber) recommendation to upgrade (`key pass` or
`luggage upgrade`) - including a concrete number, not just an abstract warning. While it measures that
number - benchmarking how long deriving a key with the current strongest Argon2id settings actually takes
*on this machine, right now*, so you know roughly how long the upgrade itself will take before committing
to it - a small spinner (`⠋⠙⠹...`) covers the (real, sometimes multi-second) wait, then clears. Nothing
created with `cl create` ever triggers this (it's already on the strongest settings from the start).

```
◐ Luggage ◑ 
⚠ Not fully upgraded (format_version 1, kdf 'pbkdf2'). Argon2id here: 0.9s. Upgrade: key pass or luggage upgrade
```

### Check and back up an open Luggage

- `check` (`luggage check`): decrypts and validates every entry in the Luggage, without modifying anything, and reports the
  **rollback check** (format version 2 only: valid / not present / INVALID, as it stood when the session opened; INVALID makes
  the check fail). The Luggage keeps no signature chain of its own, so there is no chain to verify. On a format version 2
  Luggage this also verifies the authenticated central index, so a row having been deleted, injected, or swapped by
  someone with write access to the file (but not the passphrase) is detected here too. Format version 1 has no
  such index, so this is a best-effort check on those files - every row that exists is decrypted and validated,
  but a row having been deleted outright can't be detected (there's nothing left on disk to compare against).
- `backup <dest_path> [force]` (`luggage backup`; `cl luggage backup <luggage_path> <dest_path> [--force]`): writes
  a copy of the Luggage's secrets and files to `<dest_path>` (`0600`) as a **new, independent Luggage**: it asks
  for a new password for the copy (twice), and the copy gets its own luggage id and master key. Because the id
  differs, this Luggage's **TPM and hardware-key keyslots do not exist on the copy** and cannot open it - a
  warning says so before the password is asked; enroll them again on the copy (`key add tpm`, `key add fido`).
  Refuses to overwrite an existing file unless `force` (`true`) is passed, and builds the copy in a temporary file
  moved into place only when complete. (The library's `Luggage.backup()` still takes the exact, consistent SQLite
  snapshot with the same keys; it is what `key pass`/`luggage upgrade` use for their `.bak`.)

Example:

```
◐ Luggage ◑ check
Check OK: format_version 2, 4 entries decrypted successfully; manifest verified.
Rollback check: valid (generation 12).
◐ Luggage ◑ backup ~/backups/test.lug
New password for the backup:
Confirm the new password:
Backed up to /home/user/backups/test.lug as a new Luggage (different id, opened with the new password).
```

### Reclaim unused space (compaction)

Deleting or replacing a secret or a file frees space *inside* the `.lug` file, but does not shrink the file
itself - SQLite keeps those pages on a free list and reuses them later. A Luggage that has seen a lot of
churn can therefore stay much larger than the data actually in it. **Compaction** rewrites the file without
that dead space.

Most of the time you don't have to think about it: for format version 2, cryptoluggage compacts
**automatically**, after a mutating operation, once *both* of these are true - at least 25 mutating
operations have happened since the last compaction, **and** at least 10% of the file is reclaimable. The
first is a cooldown (a whole-file rewrite shouldn't happen after every single `sset`); the second decides
whether it's actually worth doing once that cooldown has elapsed. Working out the answer costs two `PRAGMA`
reads, so if there's still little to reclaim, nothing happens and the question is simply asked again on the
next operation.

To do it yourself, `compact` (or `luggage compact`) inside an open session, or `cl luggage compact <luggage_path>` as a one-shot from
outside one (`--lazy` there, or `compact false` at the prompt, compacts only if the automatic thresholds are already met). Both compact unconditionally by default, whatever the automatic thresholds say, and both work on format
version 1 Luggages too (those have no manifest, so they never auto-compact - manual compaction is their only
route). `key pass` and `luggage upgrade` also compact at the end automatically, since they already rewrite
every row and take a backup anyway.

```
◐ Luggage ◑ compact
Compacted: 316.0 KiB -> 116.0 KiB (200.0 KiB reclaimed).
```

`cl info`'s **Reclaimable space** row tells you how much there is to gain beforehand - and, like the rest of
`cl info`, it needs no passphrase: the figure comes from SQLite's own free-page bookkeeping, not from
anything encrypted, and no `VACUUM` has to be run just to measure it.

**Compaction is atomic**, with the same guarantee `key pass` has - you end up with either the old file or the
new one, never a half-written one. The compacted copy is built alongside the original (which is not touched
at all until the very last step), integrity-checked, and only then swapped into place with an atomic rename.
If the process is interrupted or the machine loses power at any point before that swap, the Luggage is
exactly as it was; at worst a temporary file is left next to it. A failed automatic compaction is reported as
a warning and skipped - the operation that triggered it has already been committed, and is never undone or
turned into an error by it.

### Sign arbitrary data with an open Luggage

`sign <file>` authenticates the **contents of `<file>`** (any bytes) using this Luggage's ML-DSA-87
(FIPS 204, post-quantum) identity - `luggage_id` itself is the verification public key - and prints the
result as a small JSON record (`cl sign <luggage_path> <file>` on the command line). **format_version 2
only**: a format_version 1 Luggage has no such identity and this refuses with a clear message. This is a
stateless primitive: the Luggage never remembers anything about it, and has no opinion on ordering - you
decide whether and where to save the record; embed whatever predecessor reference you want directly in the
next file/message you sign if you need a tamper-evident sequence.

`sign verify <file> <signature>` checks a record file against `<file>`'s contents, using **only the public
key** - no passphrase, no open Luggage, and no `.lug` file at all needed for `--public-key`/
`--public-key-file`. Give it the key one of three ways: `--luggage-path <path>` (reads another Luggage's
plaintext `luggage_id`, no passphrase), `--public-key <hex>` (the bare 5184-hex-char string), or
`--public-key-file <file>` (a file holding that same string, e.g. from `sign export-identity` below). At the
prompt, with none of the three given, it defaults to this session's own open Luggage's identity. On the
command line its exit code is `0` for a valid signature and `1` for an invalid one.

`sign export-identity <output_file>` (`cl sign export-identity <luggage_path> <output_file>` on the command
line) writes the full public key to `output_file`, plain text, no passphrase needed - this is what
provisions a separate, low-trust verifier process/device that only ever needs to answer "is this signature
valid", never anything about the Luggage's actual contents.

`verify` is a subcommand name and wins over a file of the same name: sign such a file as `./verify`.

At the prompt, `sign` only prints the record (this is the `cl` interactive prompt, not a real shell - there's no
`>` redirection); copy/save the printed JSON to a file yourself if you want to keep it. On
the command line the record is the only thing `cl sign` writes to stdout - the System info and Luggage info
boxes and the passphrase prompt go to stderr - so `cl sign <luggage_path> <file> > record.json` saves exactly
the record.

Unlike a symmetric MAC, this is a genuine asymmetric signature: anyone holding only the public key
(`luggage_id`, or the file `sign export-identity` writes) can independently verify a record - producing one
still needs the passphrase (to unwrap the master key the identity is derived from), but verifying it never
does. `cl info`/`-h` help screens show a short `sha256:`-prefixed fingerprint instead of the raw 5184-char
value; `--json` output keeps the full value.

Example:

```
◐ Luggage ◑ sign report.pdf
{
  "version": "cryptoluggage-identity-signature-v1",
  "luggage_id": "...",
  "timestamp": "2026-01-01T12:00:00+00:00",
  "message_hash": "...",
  "algorithms": ["mldsa87"],
  "signatures": {"mldsa87": "..."}
}
```

(save that JSON to `/tmp/record1.json` yourself, then:)

```
◐ Luggage ◑ sign verify report.pdf /tmp/record1.json
Valid signature.
```

### Two derived keys, one job each

A format_version 2 Luggage derives exactly **two** working keys from its one random master secret, via HKDF,
each with its own fixed domain-separation string so neither can ever collide with the other:

1. **The master key itself** - confidentiality only. Encrypts every content row (secrets, the file tree, file
   content, the central index, keyslot `private_info`). Never produces anything a third party could verify.
2. **The ML-DSA-87 identity seed** - integrity/authenticity only. Used *only* to sign (`sign_identity()`, and
   internally the rollback detector) - never to encrypt or decrypt a single byte of Luggage content. Its public
   half *is* `luggage_id`, so anyone can verify a signature without ever touching key 1 or your passphrase.

This split is deliberate: mixing "the key that decrypts your secrets" with "the key that proves something was
signed by you" into fewer keys than necessary is exactly the kind of avoidable key-reuse good cryptographic
hygiene warns against - a bug or side-channel in one capability's use of a key could otherwise leak information
useful against the other. An earlier design had a **third** derived key here - a symmetric signing key backing
a separate `sign()`/`verify_signature()` primitive (a keyed MAC: whoever could verify a record could equally
have forged it, since verifying needed the same master secret that produced it). That third key was removed on
2026-10-13: its only real capability - authenticate something tied to this Luggage - was strictly subsumed by
the asymmetric identity above, which does the same job *and* verifies without the passphrase, so keeping a
second, strictly weaker signing key around bought nothing. format_version 1 has neither concept (no `luggage_id`,
no envelope) and therefore no signing capability at all - unaffected either way, since it never had one.

### Export all secrets to an unencrypted CSV file

You can export all secrets stored within an open Luggage to an unencrypted CSV file using the 
`esecrets <output_csv_path>` command from the Luggage prompt. **format_version 1**: this creates a headerless,
properly-quoted CSV file (via Python's `csv` module) at `<output_csv_path>` containing all secrets, with two
columns (secret name and content), written with `0600` permissions. `esecrets` refuses to overwrite an existing
file at `<output_csv_path>` unless you pass `true` as a second argument (`esecrets <output_csv_path> true`).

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

**format_version 2 (2026-10-13): a richer shape, not the flat two-column one above.** Since a v2 secret can hold
several identities, each with several typed fields and zero-or-more attached files, `esecrets` writes one row
per (secret, identity) instead, with a header row:
```
secret_name,type_or_site,identity_index,fields_json,attachments_json
```
`fields_json` is that identity's fields as a JSON object; `attachments_json` lists any attached files
(`name`/`type`/`file`) - attachment CONTENT is never embedded in the CSV itself. If any secret actually has an
attachment, pass `--attachments-dir <dir>` (`esecrets <path> <dir>` at the prompt as a third argument) to say
where to save those files - `esecrets` refuses (nothing partially exported) if one exists and you didn't; pass
`/dev/null` as the directory to explicitly discard attachment content while still recording its name/type in the
CSV. `isecrets` recognizes this shape by its header row alone, and reads attachment files back from its own
`--attachments-dir` - a plain, headerless two-column file (the format_version 1 shape above) is still read
exactly as it always was, so an old export/script keeps working unchanged.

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

- **Format version 1** (the only format prior to this document's revision; still fully
  supported for reading and writing forever, and available on request - see below): AES-128-CBC
  with a separate HMAC-SHA256 integrity key, both derived from your passphrase via
  [Fernet](https://cryptography.io/en/latest/fernet/) (Fernet splits its 32-byte input key into a
  16-byte signing key and a 16-byte encryption key - hence AES-**128**, not AES-256, despite Fernet's key
  derivation itself producing 32 bytes). The HMAC covers only the token's own bytes: it detects any
  tampering with that specific piece of data before decryption is attempted, but does not by itself detect
  a valid, correctly-encrypted piece of data being moved, swapped, or rolled back to an older version - see
  format version 2 below for that.

- **Format version 2** (the current default; numbered 4 from when this redesign first shipped until
  2026-10-13, when it was renumbered to 2 for continuity - the ORIGINAL format version 2, a different, now-
  removed design, is described a few paragraphs down): AES-256-GCM, with each piece of encrypted data
  additionally authenticated against its own identity within the Luggage (which entry it is, and what kind
  of entry) so that swapping two entries, or moving one to a different slot, is detected as tampering even
  though each piece of data is individually valid. An additional authenticated central index tracks which
  entries currently exist, so deleting or injecting an entry is detected too. It also stores your secrets and
  encrypted file system tree as JSON instead of pickle - see the `-2`/`-3` notes below for why that matters
  even though decryption is already authenticated. On top of that, format version 2 is a structural-privacy
  redesign: every entry's physical location is a random id that is reshuffled on every write, every write
  also relocates a handful of decoy entries so real and decoy writes look identical from outside, secrets
  are a structured model (a type/site, one or more identities, typed fields, optional attached files) rather
  than a single string, and the Luggage's own id is an ML-DSA-87 (post-quantum) public key that can be used
  to verify a signature independently of the passphrase (see "Sign arbitrary data" below). Both `cl create`
  and `Luggage.create_new()` default to format version 2 (the latest this cryptoluggage version supports);
  **creating a brand-new format_version=1 Luggage is no longer supported at all** - `Luggage.create_new(...,
  format_version=1)` always raises `InvalidLuggageParamsError`, no override. An existing format_version 1
  Luggage still opens, re-keys, and upgrades normally - only creating a new one is refused. (An earlier,
  different, intermediate format version 2 - the ORIGINAL format version 2, unrelated to today's despite the
  shared number - existed during this redesign's development but never shipped in a release; it has since
  been removed outright and can no longer be created or opened at all, which is what freed up the number "2"
  for today's redesign to be renumbered into.)

  An existing format version 1 Luggage can be upgraded to format version 2 in place, keeping the same
  passphrase, with `cl luggage upgrade` (or `Luggage.upgrade_format(passphrase, kdf=...)` from the Python API);
  `cl key pass` also triggers this as part of changing the passphrase, with its own typed confirmation (see
  above). Either way, this takes a `.bak` backup first, then re-encrypts every entry under the new format
  inside a single transaction - a crash or interrupt partway through leaves the original format version 1
  file completely untouched, never a half-upgraded one. Format changes only ever happen through an explicit,
  confirmed action like these - never silently, and never as a side effect of `open` or any read. There is
  currently no downgrade path from format version 2 back to 1. A Luggage created with cryptoluggage < 3.1.0
  (see the `-1` notes below) reaches format version 2 via two separate steps -
  `docker/legacy-migrate/migrate-legacy.sh` first (sandboxed, version 0 → 1), then `cl luggage upgrade` or
  `cl key pass` (version 1 → 2) - kept as (at least) two steps deliberately, so the sandboxed migration stays
  small and focused on the one thing it needs to do safely.

Both formats share:

- The encryption key is derived from your passphrase using a key derivation function (KDF), independently of
which format version you use:
  - **Argon2id** (the default for both `cl create` and `Luggage.create_new()`): a memory-hard KDF, meaning
    brute-forcing it in parallel also requires proportionally more memory per guess, which is expensive to
    scale on specialized cracking hardware. Defaults to 2 GiB memory / 1 iteration / 4 lanes (RFC 9106's
    "memory not constrained" recommendation) - deliberately generous, since cryptoluggage is a single local
    interactive tool with no server-side concurrency budget to protect, and secrets are meant to be stored
    long-term. **These defaults are not currently tuned for constrained platforms** (Raspberry Pi, embedded
    devices, phones) - if you need cryptoluggage on such a device, prefer passing explicit
    `argon2_memory_cost_kib`/`argon2_time_cost`/`argon2_parallelism` values sized to that device's available
    memory over falling back to PBKDF2 (below).
  - **PBKDF2**: PBKDF2-HMAC-SHA256 with a high iteration count (1 million by default) and a random salt
    (24 bytes by default). Cheap in memory, which also makes it relatively easy to parallelize on GPU/ASIC
    hardware - resists offline brute-forcing far worse than Argon2id, and cheap enough on any regular
    PC/laptop that there's no longer a good reason to choose it for a *new* Luggage there. **Creating a new
    Luggage with it is no longer supported at all**: `Luggage.create_new(path, passphrase, kdf="pbkdf2")`
    always raises `InvalidLuggageParamsError`, with no override - "accept pbkdf2 only for the upgrade
    migration" is the project's own standing rule here, not a per-device exception. `upgrade_format`
    keeps its own, separate escape hatch (`luggage.upgrade_format(passphrase, kdf="pbkdf2",
    allow_pbkdf2=True)`, emitting a `DeprecationWarning`) - that's the "upgrade migration" case: preserving
    an *existing* pbkdf2 Luggage's kdf across a format upgrade, not creating new pbkdf2 key material from
    scratch. `cl create` has no flag for pbkdf2 at all. Simply *opening* an existing pbkdf2 Luggage is
    always unaffected and needs no escape hatch - only bringing new pbkdf2-derived key material into
    existence (creating a Luggage, or changing its passphrase to pbkdf2) is refused outright.
  - **`change_passphrase` and `upgrade_format` both default to this cryptoluggage version's current
    strongest kdf/settings** (Argon2id, with the library's own default memory/time/parallelism) **regardless
    of what the Luggage used before** - a routine passphrase change or format upgrade is also treated as an
    opportunity to bring an old/weaker kdf up to today's best, not silently preserve it forever. This means
    an existing pbkdf2 (or custom-tuned Argon2id) Luggage does *not* stay that way through a bare `cl key pass`
    or `cl luggage upgrade` - pass `change_passphrase(..., params=LuggageParams(kdf="pbkdf2", ...))` from the
    Python API, or `upgrade_format(..., kdf="pbkdf2", allow_pbkdf2=True)`, to explicitly keep the current
    kdf/settings instead.

- Random IVs/nonces are used for each encryption operation to ensure that identical plaintexts
produce different ciphertexts.

- **Envelope encryption** (part of format version 2, and therefore of every Luggage created by cryptoluggage
>= 4.0.0): the key your data is actually encrypted under is a randomly generated one, independent of
your passphrase, and the passphrase-derived key only *wraps* it. See "Envelope encryption and keyslots"
below.

**Note**: format version 1's use of Fernet (rather than an AEAD primitive directly) follows the
`cryptography` library's own recommendation to prevent accidental misuse. In general, cryptoluggage avoids
re-implementing cryptographic schemes, and instead relies on well-tested libraries.

### Design decisions

This is an index of the *why* behind cryptoluggage's hardening work, gathered in one place instead of left
scattered across `CHANGELOG.md` and small inline notes. Each entry is tagged with the version it landed in;
where a fuller write-up already exists elsewhere in this document, the entry points there rather than
repeating it.

- **Atomic re-key** (v4.0.0): `change_passphrase` runs inside a single transaction, and `cl key pass` takes a
  backup first, so a crash or interrupt partway through can never leave a Luggage half re-keyed.
  `luggage upgrade` reuses the same guarantee - see "Format version 2" above.
- **`open` on a missing path now raises instead of creating one** (v4.0.0): a typo'd path used to silently
  create a new, empty Luggage rather than fail loudly. `Luggage(path)` now raises `FileNotFoundError`; only
  `create_new` creates.
- **CSV export/import hardening** (v4.0.0): `esecrets`/`ecp` refuse to silently overwrite an existing
  destination, and every plaintext export - as well as the `.lug` file itself - is written `0600`. See "File
  permissions are a POSIX concept" below for the platform caveat.
- **KDF parameter validation** (v4.0.0): `LuggageParams` validates its salt/iteration/Argon2id fields with
  typed, range-checked exceptions instead of a bare `assert`/`sys.exit`, so a corrupted or hand-edited
  params row fails predictably instead of crashing the process.
- **`--legacy` stays available, but only inside Docker** (v4.0.0): reading a pre-3.1.0 Luggage still involves
  unpickling its params row, and the restricted unpickler narrows that risk without eliminating it. Rather
  than removing the escape hatch outright, `cl open --legacy` on the host now refuses and points at
  `docker/legacy-migrate/migrate-legacy.sh` instead - a network-disabled container that can only reach the
  one mounted file, so a worst-case exploit of the unpickler stays contained there. See the `-1` entry under
  "Luggage structure" below.
- **The `format_version` field, added ahead of what needed it** (v4.0.0): introduced first as a no-op field
  (absent = version 1), specifically so it could be bound into the next authenticated format's
  authentication tag before that format itself shipped (first the ORIGINAL format version 2, since removed;
  today format version 2, renumbered from 4 on 2026-10-13) - otherwise an attacker could flip a file's
  version back to 1 to skip its integrity checks (a downgrade attack). See "Security model" above for what
  format version 2 actually adds.
- **Argon2id, opt-in becoming the default** (v4.0.0): the
  memory-hard defaults (2 GiB / 1 iteration / 4 lanes) follow RFC 9106's "memory not constrained"
  recommendation rather than OWASP's server-sized numbers, since cryptoluggage is a single local interactive
  tool with no concurrent-login RAM budget to protect. PBKDF2 is deprecated and no longer the default;
  creating a brand-new Luggage with it is refused outright (no override) - it only remains reachable via
  `upgrade_format`'s own escape hatch, for preserving an *existing* pbkdf2 Luggage's kdf across a format
  upgrade. See "Both formats share" above.
- **JSON instead of pickle for secrets/tree, format version 2 only** (v4.0.0): format version 2's AES-256-GCM already
  authenticates the ciphertext, but "knows the key" and "gets code execution in the reading process" are
  different capability tiers - an attacker who recovers your passphrase out-of-band and plants a tampered
  file back for you to reopen would otherwise still get pickle-based code execution. See the `-2`/`-3`
  entries under "Luggage structure" below.
- **`cl luggage upgrade`** (v4.0.0): an explicit, user-initiated v1→v2 migration rather than an automatic
  one, so nothing changes a Luggage's on-disk format as a side effect of merely opening it. Re-derives key
  material fresh from the passphrase you pass in, rather than trusting the already-open session, so a wrong
  passphrase fails cleanly before any write happens.
- **Memory hygiene** (v4.0.0): see the dedicated "Memory hygiene" subsection below.
- **Robustness nits** (v4.0.0): a symlink-cycle guard for directory import, malformed CSV rows skipped with
  a warning instead of crashing the whole import, `create_new` on an existing path now raises
  `FileExistsError` instead of exiting the process (a real behavior change for direct Python API callers),
  and `PRAGMA secure_delete = ON` set explicitly rather than relying on a packaging default.
- **`cl check` and `cl backup`** (v4.0.0): `backup` uses SQLite's own online backup API rather than a raw
  file copy, since a byte-level copy of a database file that's open - even by this same process - isn't
  guaranteed to land on a consistent snapshot. `key pass`/`luggage upgrade`'s own pre-mutation backup step was
  retrofitted to use the same safe method.
- **Rollback detector** (v4.0.0; went through a chained "rollback anchor" design before landing as a
  single signed record): see the dedicated "Rollback detector" subsection below for the full design,
  including why the original chained-record approach was dropped in favor of one signed snapshot.
- **Windows file permissions are a documented gap, not a fix** (v4.0.0 docs): see "File permissions are a
  POSIX concept" below.
- **Defaulting new Luggages to the strongest format/KDF cryptoluggage currently supports** (v4.0.0): both
  `cl create` and `Luggage.create_new()` default to the latest `format_version` and `kdf`, a deliberately
  moving target across releases - the backward-compatibility guarantee is, and stays, that a file created
  today keeps opening forever, never that the *default* for a brand-new file stays pinned to whatever was
  newest when it first shipped. `change_passphrase`/`upgrade_format` likewise default to bringing an
  existing Luggage's kdf up to the current best, rather than silently preserving whatever it had.

- **Envelope encryption and keyslots** (v4.0.0): see the dedicated "Envelope encryption and keyslots"
  subsection below for the full design, including why there is deliberately no "rotate the master key"
  operation.

### Envelope encryption and keyslots

At format version 1, a Luggage's encryption key *is* the passphrase-derived key: change the passphrase and
every entry has to be re-encrypted, and there is exactly one thing in the world that can open the file.
**Format version 4** instead works the way LUKS does:

- The **master key** - what secrets, files, the tree and the central index are all encrypted under - is
  generated with `secrets.token_bytes(32)`. Nothing derives it, and it never changes for the life of the
  Luggage.
- Each **keyslot** stores its own encrypted copy of that master key, wrapped (AES-256-GCM) under a
  key-encryption key supplied by one independent *factor*: a passphrase, run through the same KDF
  machinery as before; a FIDO2 device's `hmac-secret` response (`key add fido`); or a TPM-unsealed blob
  (`key add tpm`) - each of which is simply another factor plugging into the same slot format. A slot also carries **private_info**
  (its type, and the device fingerprint where there is one; called `label` in files written before it was
  renamed, which are still read) encrypted under the master key, so it is readable only once the Luggage is
  already open. It is padded to a fixed minimum size (512 bytes of plaintext, then 256-byte steps), so its
  encrypted length is the same for every kind of key and does not hint at the type; slots written earlier keep
  their unpadded length.
- **Unlocking does not look anything up.** Whatever factor you supply derives its key-encryption key, and
  that is tried against *every* enrolled slot in turn until one authenticates. A slot whose parameters that
  factor cannot even make sense of is simply skipped, exactly like one that fails to authenticate. This is
  what allows a Luggage to store no identification of any key or device in the clear - not even a tag saying
  what kind of key a slot holds, which is why the slot's type lives inside its encrypted private_info and nowhere
  else. (A slot's public key-derivation parameters still have to be readable, so their *shape* can hint at
  the likely factor category; removing the explicit tag does not, and cannot, remove that.)

This is groundwork as much as a feature: the hardware-key and TPM keyslots it exists for are separate,
later work. What it already buys is that enrolling or revoking a way in touches nothing but one small row,
and that a passphrase change rewraps a single keyslot instead of re-encrypting the whole Luggage - leaving
every other enrolled keyslot working, which is the point.

Design notes worth stating explicitly:

- **It is part of format version 2, not a separate switch.** An earlier iteration of this work made the
  envelope an independent, separately-versioned axis (its own `envelope_version` parameters field, and a
  standalone command to turn it on). That was folded into the format itself before that format had ever
  shipped in a release - first attempted as the ORIGINAL format version 2 (which itself never shipped and
  has since been removed outright), then carried over to what was at the time called format version 4
  (renumbered to 2 on 2026-10-13, reusing the number the original format version 2's removal freed up) -
  there was no existing file anywhere that depended on either meaning "no envelope", so nothing stopped
  redefining what the format means while it was still unreleased. The result is one fewer concept to reason
  about: **format version 2 (today's) = AES-256-GCM +
  authenticated central index + envelope/keyslots, always**, and format version 1 has none of it, forever.
  The wrap that binds a keyslot to
  its Luggage still deliberately does *not* include the format version, so a future format upgrade can never
  mean "re-enroll every hardware key, including the one whose device isn't with you right now".
- **There is no "rotate the master key" operation, on purpose.** It was designed and then dropped: a
  rotation that generated a new master key would have to rewrap every keyslot under it, which silently
  drops any keyslot whose factor isn't physically present at that moment - a hardware key left at home
  becomes a way in that quietly stopped working. `key pass`'s per-slot rewrap, which never changes the master
  key, is the only re-keying operation an envelope Luggage has. (If the master key itself is what you
  believe to be compromised, the honest remedy is a new Luggage, not a rotation.)
- **The keyslot row is covered by the authenticated central index**, by digest, exactly as
  every other entry is covered by presence. Someone with write access to the file but no way to unlock it
  cannot forge a *working* keyslot - doing that requires already knowing the master key, in order to wrap
  it - so what this protects against is availability and integrity: a keyslot deleted or corrupted to
  silently break a legitimate way in. That is detected at the next open.
- **Nothing happens to an existing Luggage without being asked.** A format version 1 Luggage keeps deriving
  its key from its passphrase for as long as you leave it alone; `luggage upgrade` is the explicit, one-way
  move to format version 2, which is also what gives it keyslots - one operation, not two. A brand-new
  format_version=1 Luggage can no longer be created at all (see "Both formats share" above) - only an
  existing one keeps working this way.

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

### Rollback detector (format version 2)

Format version 2's authenticated central index proves internal consistency - it detects
individual rows being deleted, injected, or swapped - but it cannot by itself detect the *entire* `.lug` file
being replaced with an older, complete, validly-encrypted backup: that backup was genuinely valid when it was
made, it's just stale, and nothing inside the file records that a newer version of it ever existed.

To mitigate this, opening (or re-keying) a format version 2 Luggage also checks and updates a small local
record - the rollback detector - outside the `.lug` file itself: a single signed snapshot of this Luggage's
own public info (same shape `cl info` reports - name, format version, kdf, size, `luggage_id`), plus the
central index's **generation** counter, the field this whole mechanism exists to compare.

`cl info` also shows this same `generation` value directly, as a `Generation (advisory)` row, read straight
from the plaintext params row (no passphrase needed) - but it is a convenience mirror only, **never the value
actually compared by the rollback check above**: that comparison always re-derives generation from the
authenticated central index (which needs the master key), never from this plaintext copy. The plaintext copy
is forgeable by anyone with write access to the file (no passphrase needed) precisely because nothing
security-relevant trusts it; it exists only so an external observer who keeps their own earlier reading of
this field can notice a decrease since then, without opening the Luggage. It cannot, by itself, catch "the
whole file was restored from an older but validly-signed backup" the way the real, passphrase-gated check
above can - see `ROADMAP.md`'s dated entry on this field for the full reasoning.

(An earlier design chained a growing sequence of these records together, like a git commit log. It was
dropped: nothing ever re-verified more than the last two entries anyway, so the chaining wasn't adding any
tamper-evidence a single always-fresh record doesn't already give on its own - see ROADMAP.md's Interface
section for the full reasoning.)

- Stored under your OS's local (not roaming) per-user config directory, via
  [`platformdirs`](https://pypi.org/project/platformdirs/)'s `user_config_dir` - `$XDG_CONFIG_HOME` on Linux
  (typically `~/.config`), `~/Library/Application Support` on MacOS, `%LOCALAPPDATA%` on Windows (macOS/Windows
  use the same directory platformdirs' `user_state_dir` would too - only Linux's XDG split makes this a real
  choice; moved here from `$XDG_STATE_HOME` on 2026-10-17, the owner's explicit preference). *Local*, not
  roaming, matters: a roamed/synced record could itself be rolled back by the same kind of attacker (one with
  write access to synced storage, but not your passphrase) this is meant to catch - note that unlike
  `XDG_STATE_HOME`, a `$XDG_CONFIG_HOME`-based path is commonly included in config-sync/dotfile-backup setups,
  so that assumption now rests more on how you've set yours up than it used to.
- Keyed by `luggage_id` (see the `-1` entry above), not by file path, since a path alone isn't a stable
  identity across renames, syncing, or moving the file between machines.
- Signed with the Luggage's ML-DSA-87 identity - *producing* the record still needs the passphrase (to
  unwrap the master key the identity is derived from), but *verifying* it needs only the public
  `luggage_id`, never the master secret. It rotates automatically the moment you change the passphrase
  (`key pass`/`luggage upgrade`) - a record signed under the old identity simply stops validating and is
  transparently replaced, it never blocks a legitimate `key pass` (the identity itself is HKDF-derived from
  the master key, which a passphrase change doesn't touch - only its wrapping keyslot is rewrapped). An
  earlier, now-removed symmetric signing primitive (`sign()`/`verify_signature()`, a keyed MAC needing the
  passphrase to verify) used to back this mechanism before format version 2's identity existed, and was also
  separately callable in its own right; both uses were retired on 2026-10-13 in favor of the asymmetric
  identity alone - see "Two derived keys, one job each" below for why.
- On open, if the Luggage's current generation is *behind* the generation recorded in a still-verifying local
  record, `cl open` shows the current vs. previously-seen generation and asks you to type an exact
  confirmation sentence to proceed anyway - the same pattern used elsewhere for other explicit, deliberate
  overrides. From the Python API, this is `PossibleRollbackDetected`; pass `accept_rollback=True` to
  `Luggage(...)` to proceed (this becomes the new locally-trusted baseline).
- **A MISSING or unverifiable local record is always silently tolerated when it comes to actually opening -
  never a confirmation prompt.** A new machine, cleared local application state, or a legitimate passphrase
  change since the record was last written are all ordinary, human-explainable situations: there is simply
  nothing reliable to compare against, so a fresh record is written and this quietly becomes the new
  baseline. `cl info`/the interactive `info` command/the auto-display still surface this as an amber
  "not present" Rollback check row - a heads-up, not a verdict - but nothing blocks opening over it. The
  *only* thing that ever raises `PossibleRollbackDetected`, stopping the open for an explicit typed
  confirmation, is a record that verifies successfully AND reports a higher generation than what's here now
  ("invalid", red).
- The record is updated at open time (and right after a re-key), not on every individual write - so a
  rollback to a generation between two writes of the same still-open session is only caught on the *next*
  open, not immediately.
- This is explicitly a **local trust anchor, not a cryptographic guarantee**: it depends on this local state
  directory not being inside whatever synced/shared storage an attacker can also reach (true by default with
  `platformdirs` on every supported platform), and it can only warn about a rollback if this machine has
  actually opened a newer generation before.
- Format version 1 only: no rollback detector record is checked or written. Nothing about opening or using
  such a Luggage changes.
- **`cl info --check <path>` / `Luggage.check_rollback_detector()`**: a read-only way to ask "does this
  machine's local record confirm it has already seen this Luggage's current state?" without updating it the
  way a regular `open` does. Since verifying the record requires the same signing key `sign()` uses, `--check`
  is the one `cl info` option that asks for the passphrase - `cl info` otherwise never does. The result is
  folded into the same "Rollback check" line `cl info` always shows (see above): green `valid`, amber
  `not present`, or red `invalid`, when `--check` was passed; just colorless `present`/amber `not present`
  when it wasn't. From the Python API, open with `Luggage(..., update_rollback_detector=False)` (skips the
  automatic check/update entirely - no `PossibleRollbackDetected`, no local write) and then call
  `check_rollback_detector()` explicitly, any number of times, with no side effects. A normal open
  (`update_rollback_detector=True`, the default) instead exposes the check as observed *before* its own
  self-heal write, as `Luggage.rollback_check_at_open` - what `cl open`/`cl create`'s auto-display and the
  interactive `info` command actually show, for the reason explained above.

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

**The fixed id scheme below (`-5` through `-1`, non-negative ids for file content) is format version 1's
own, used unchanged since cryptoluggage's first release.** An earlier, intermediate format version 2 - the
ORIGINAL format version 2, a different, now-removed design, unrelated to today's format version 2 despite
the shared number - reused this same scheme with extra authenticated entries, but it never shipped in a
release and has since been removed outright - it no longer exists anywhere in the codebase. **Format
version 2 (today's redesign - numbered 4 from when it first shipped until 2026-10-13, when it was
renumbered to 2 to reuse the number the original format version 2's removal had freed up) uses an entirely
different scheme instead, described in its own subsection right after this one** - only three ids are fixed
(`-1`, `0`, `1`), and every other entry (secrets, the file tree, each file's content, and a number of
meaningless decoy entries indistinguishable from real ones without the master key) lives at a random id
that is reassigned on every write, specifically so the row count and id pattern alone never reveal how much
is actually stored. Read this section for format version 1; skip to "Format version 2's structure" below
for the current default.

IDs `-3`, `-2` and `-1` are always present (format version 1 only):

* `-1`: The Luggage's cryptographic parameters. These include a random salt, which KDF is used and its
  settings (PBKDF2 iteration count, or Argon2id memory/time/parallelism), and the Luggage's format version
  (1 or 2, see "Security model" above). New Luggages default to Argon2id with a 24-byte random salt (PBKDF2's
  1-million-iteration default is used when `kdf="pbkdf2"` is passed explicitly - see "Security model" above);
  all of these values are validated on load and rejected if out of a sane range.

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
      format version 1. Format version 1 never has a `luggage_id` at all - see the format version 2
      subsection below for what that field is today and why format version 1 lacks it.
    * Format version 1 never has keyslots (the `-5`/`-4` entries the ORIGINAL format version 2 used to add -
      removed along with that design itself - never applied to format version 1, and today's format version
      2 keeps its own keyslots and index at different, fixed ids - see below).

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
      Format version 2 (today's) stores secrets as JSON instead, at a random (not fixed) id - see its own
      subsection below for why and where.

* `-3`: The Luggage's secret file system structure. A tree of Dirs and leaf Files is stored here,
  representing the files and directories in the Luggage. Each File and Directory has a name, and Files have arbitrary
  binary contents. This entry contains only the structure of the file system (i.e., names and hierarchy), while the
  actual contents of each File are stored in separate DB entries (those with positive IDs).
  Encryption of this structure is performed using the master cryptographic key. Each time the structure is altered,
  a new random IV is generated for encryption. Like the secrets dict above, format version 1 stores this tree as
  pickle (integrity-checked before decoding, further restricted via the same unpickler); format version 2
  (today's) stores it as JSON instead, at a random id - see below.

### Format version 2's structure

Format version 2 (today's redesign, numbered 4 until the 2026-10-13 renumbering) uses the same
`token_store(id, token)` table, but only three ids are ever fixed - everything else lives at a random id,
reassigned on every write, specifically so the row count, id values, and which rows changed between two
snapshots never reveal how much is actually stored or what was just touched:

* `-1`: the same cryptographic-parameters entry described above (plaintext, needed before decryption can
  even begin) - the one thing format version 2 keeps at a fixed id for the same unavoidable reason format
  version 1 does. Its `luggage_id` is not a random uuid here: it is the hex-encoded raw public half of an
  ML-DSA-87 (FIPS 204, post-quantum) keypair (5184 hex characters), HKDF-derived from the master key and
  never stored. This lets a *separate*, low-trust process verify something this Luggage signed
  (`sign_identity()`/`cl sign`) using only that public string - never the passphrase, never an open Luggage -
  see "Sign arbitrary data" below. A format version 1 Luggage has no `luggage_id` at all; an upgraded one
  gets this ML-DSA-87 identity, not a uuid.
* `0`: the keyslots - same JSON array, same two-key protection, same padding-for-uniform-length idea as
  format version 1's `-5` above, but itself wrapped in the same padded-block format every other entry uses
  (so its *size* doesn't hint at how many keyslots exist either), and chained across extra, still-unencrypted
  nodes if it ever grows past one block (a 1 MiB hard ceiling either way).
* `1`: the **central index** - the authenticated record of where everything else currently lives. It plays
  the role format version 1 has no equivalent of at all: a `generation` counter (bumped on every write, and
  what the rollback detector and the 25-operation compaction cooldown both compare against), a digest of
  the keyslots entry (so `0` being altered or replaced is detected), the full set of ids currently in use
  (so an injected or deleted row is detected even though, unlike format version 1, there is no fixed set of
  ids to compare against), and a map from each logical item (the fixed names `"secrets"`/`"tree"`, or a
  random 128-bit hex id generated for each file or secret attachment) to where it is actually stored right
  now. This is the one thing that ever changes on every single write - everything else (which node holds what)
  is reached by looking something up here first, never by assuming a fixed id - and it is itself the first
  thing relocated and reshuffled whenever it changes, same as any other entry. Chains across extra nodes the
  same way the keyslots entry does if it ever outgrows one block.
* Every other id (secrets, the file tree, each file's actual content, and a handful of meaningless decoy
  entries that exist purely so a real write and a decoy-only write look identical from outside): a randomly
  drawn id from the full signed 64-bit range (so `2` and `-2` are both fair game - only `-1`, `0`, and `1`
  are ever reserved), resolved only by looking it up in the central index above. Secrets are stored as a
  single JSON entry (a dictionary of structured `Secret` objects, not a dictionary of strings - see "Create
  a new secret" above), and so is the file tree, exactly like format version 1's `-2`/`-3` except at a
  random rather than fixed location. A secret here is a type/site plus zero or more *identities* (separate
  accounts for the same site), each with open-ended typed fields (`username`, `password`, an OTP seed, ...)
  and zero or more attached files (e.g. an SSH/PGP private key) - a richer shape than format version 1's
  plain string per secret name, built to hold more than one account's worth of credentials under one entry.
  Content too big for a single ~4 KiB block (a large file, mainly) is split across a doubly-linked chain of
  these nodes instead, so editing one part of it only ever touches the blocks that actually changed.
  Every write relocates not just the one real entry being written, but also a handful of existing,
  genuinely-meaningless decoy entries (seeded at creation, replenished as real entries are deleted and later
  reclaimed) to fresh random ids with fresh random content - so from outside, a write that changes one
  secret and a write that changes nothing real at all are indistinguishable. Deleting an entry does not
  shrink the row count either: the row becomes eligible to be reused as one of those decoys on some later
  write, instead of being removed outright.
