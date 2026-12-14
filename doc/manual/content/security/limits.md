# Limits

What cryptoluggage does **not** do, stated plainly.

| Limit | Detail |
|---|---|
| **Unlocked means unlocked** | malware, a keylogger or a memory dump of a running session sees what you see |
| **Weak passphrase** | the one thing an offline attacker can attack. The meter is a nudge, not a certified score: it ignores dictionary attacks |
| **TPM slot** | while one exists, anyone running commands as your user on that machine opens the Luggage unattended. A locked screen is the guard |
| **FIDO2 slot** | touch-only by default; resetting the key kills the slot in *every* Luggage at once |
| **TPM across reboots** | enrolment and unlock are verified on a real fTPM; behaviour across reboots and boot-chain changes is still being verified |
| **Write access** | an attacker who can write the file cannot read it or forge a working keyslot, but can delete or roll it back. Detected, not prevented |
| **Rollback detector is local** | it warns only if this machine saw a newer generation, and its state directory must be out of the attacker's reach |
| **Metadata** | file existence, total size, format version, KDF cost, `luggage_id`, and for a FIDO2 slot whether it needs the key's PIN |
| **Revoking is not rotating** | removing a keyslot does not help against a key already extracted |
| **Deleting reaches the current file only** | older copies (backups, a synced folder's history), and disk blocks not yet reused, can still hold what was deleted |
| **Backups are new Luggages** | TPM and FIDO2 slots do not carry over; enrol them again |

## Size

**A Luggage holding about 1 GiB works. That is the largest size tested: nothing is claimed beyond it.** It is not
built to be enormous. Every change rewrites the whole central index, whose size grows with the number of files and
stored blocks, so **changes get slower as a Luggage grows, and many small files cost more than a few large ones**.
Now and then a delete or an overwrite also rewrites the whole file (not on Windows).

Measured at 1 GiB of content, plus 1000 secrets, in two shapes:

| | 16 files of 64 MiB | 65,536 files of 16 KiB |
|---|---|---|
| size of the `.lug` file | 1.2 GiB | 1.5 GiB |
| open (the file already cached by the system / not) | 1.3 s / 2.3 s | 2.7 s / 4.4 s |
| close | 0.8 s | 1.2 s |
| change a secret | 3 s | 10 s |
| add a 1 KiB file | 0.9 s | 2.6 s |
| move or rename a file | 0.8 s | 2.0 s |
| delete one file (64 MiB / 16 KiB) | 4 s | 12 s |
| read one file (64 MiB / 16 KiB) | 0.4 s | 0.3 s |
| add a folder of 1000 files of 1 KiB | 1.2 s | 2.0 s |
| add a file of 256 MiB | 6 s | 7 s |
| first file list in the window, or `file info` (the window's later lists reuse it) | 6 s | 7 s |
| extract half of it (512 MiB) | 3 s | 8 s |
| delete half of it (512 MiB) | 20 s | 16 s |
| `check` | 13 s | 15 s |
| `compact` | 4 s | 7 s |
| `backup` | 24 s | 33 s |
| first change of a Luggage last written by an earlier version (once) | 8 s | 8 s |

For comparison, changing a secret took 0.7 s with 60 MiB stored and 1.8 s with 250 MiB (16 files in both).
The rows for changing a secret and for deleting include rewriting the whole file (compaction). In a Luggage of this
size that happens only now and then, or with `--purge`, and the other times those changes are faster: see
[Maintenance](../using/maintenance.md#compact).

**The machine:** one fast desktop (a recent 12-core processor, plenty of RAM, fast NVMe storage), Linux, Python 3.13.
It was busy with other work all along, except for the three rows just
named, measured later on the same machine when it was mostly idle. Times on an idle machine, a slower one, a hard disk, a network folder, Windows or
macOS were not measured. In the table, open, and
changing a secret, adding, moving and deleting one file, are the median of 3 runs; the rest ran once. **Read the times
as rough:** runs of the same change differed by as much as sevenfold, and an earlier series of single runs on the same
machine was slower, with up to 3.4 s to change a secret, 7.7 s to add a small file and 16 s for the one-time first
change. The file list time is the program's part only; drawing the list in the browser was not measured.

**Unlocking comes on top.** The test Luggages used the cheapest Argon2id setting. A real one also takes the time, and
by default the 2 GiB of memory, of its own key derivation at every open. `backup` creates a new Luggage, so it needs
those 2 GiB too.

**Memory.** Apart from that, opening, ordinary changes, `check` and extracting stayed under 260 MiB with files up to
64 MiB. **A file is held whole in memory**, several times over at the worst moment: with a single file of 1 GiB, adding,
reading, extracting, checking and backing up each peaked at about 2.2 GiB, and deleting it at 1.2 GiB. (A single file
of 1 GiB worked; bigger ones were not tried.)

**Disk space.** The `.lug` file is about 1.2 times its content with large files, and 1.5 times with files of 16 KiB:
every row is 4 KiB, and a file takes at least one. Leave free, next to the Luggage:

- for an ordinary change, up to about 100 MiB for SQLite's journal;
- for a delete, a journal about as big as what is deleted (690 to 860 MiB when deleting 512 MiB);
- for compaction and `backup`, a second copy of about the size of the file. Compaction runs **by itself** as the last
  step of some changes (not on Windows), so any delete or overwrite may need this room (see
  [Maintenance](../using/maintenance.md#compact)).

**A synced folder** has all of this to deal with. A compaction rewrites the whole file, which the
synchronization may well send again in full. Any other change, besides the content, rewrites the index (about 5 MiB with
16 large files, 12 MiB with 65,536 files) and, for changes to files, the file tree.

**Repeated use does not make the file grow without end.** In 20 rounds of adding, deleting, adding again and deleting
an 8 MiB file, the 1 GiB Luggages grew by 19 MiB and 29 MiB, most of it in the first round, and stayed about level.

## Memory

Two best-effort mitigations, neither a guarantee:

- Secrets are **redacted from reprs** (`<SecretsDict: N secrets>`), so a traceback or debugger does not print them.
- Passphrases are read into a **mutable `bytearray`** straight from the terminal and zeroed after use; the `Luggage`
  methods accept `bytes`/`bytearray` for the same reason. That needs a real terminal (a console on Windows, read a
  character at a time; otherwise it falls back to `getpass`), and it cannot reach copies made inside the `cryptography` library's KDF, or pages the OS already
  swapped out.

## File permissions

The `.lug`, exported CSVs and extracted files are created `0600`. That is real protection on Linux and macOS. **On
Windows it is effectively a no-op**: `os.chmod` modes do not implement Unix permission semantics there, and ACLs are
not set. This is an accepted, documented gap; Windows is a last-resort platform (see [Operating systems](../using/platforms.md)).
What protects the files there is the folder they are in (a folder of your own profile is private to your account).
