# Maintenance

The remaining commands of the `luggage` group (`create`, `open` and `info` are in [Create and open](start.md)).

::cl-switch::

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-gui" markdown>

The web interface does one of these for you: **compaction**. In the **Keyslots** tab, with no keyslot selected, the
luggage's details show a **Space efficiency** bar: how much of the file is live data. When at least 10 % of it could be
given back (what deleting secrets and files leaves free inside the file), a **Compact** button appears next to it; it
rewrites the file without that room and says how much it reclaimed. The same automatic compaction as on the command line
runs by itself when its conditions are met, so the button is for doing it now.

::gui-shot gui-compact.png::

::gui-shot gui-compact-done.png::

Checking the whole luggage (`luggage check`), backing it up to a new independent one (`luggage backup`) and opening a
luggage in an older format (`open --legacy`) are command-line only: switch to **CLI** above.

</div>

<div class="cl-pane cl-pane-cli" markdown>

## Command group `luggage`

```cl-example
$ cl help luggage
```

### check

Decrypts and validates every entry; it also verifies the authenticated index, so a row deleted,
injected or swapped by someone with write access (but no passphrase) is found.

```cl-example
@fresh
! cl create vault.lug
! cp "$CL_DOCS_ASSETS/examples/secrets.csv" secrets.csv
! cl secret import vault.lug secrets.csv
! sh "$CL_DOCS_ASSETS/examples/make-files.sh"
! cl file import vault.lug archive /
! cl file import vault.lug work /
$ cl luggage check vault.lug
```

```cl-example
$ cl luggage check -h
```

### backup

Writes a **new, independent Luggage** (`0600`): new id, new master key, and a new password you choose. Because the
id differs, TPM and FIDO2 slots do **not** carry over; enrol them again on the copy.

```cl-example
$ cl luggage backup vault.lug copy.lug
$ cl luggage info copy.lug
```

```cl-example
$ cl luggage backup -h
```

### compact

Compaction rebuilds the file without what is no longer in it, so that no piece of what was removed stays behind (see
[Deleting](../security/format.md#deleting)). It copies the whole file, so the time it takes grows with its size. It runs
**by itself** as the last step of a change:

- **at once** after a keyslot revocation or a passphrase change;
- **at once** after any delete or overwrite in a Luggage smaller than 50 MiB, where it takes under a second;
- in a bigger one, when deletes and overwrites of secrets and files have piled up: **25 of them**, or **10 % of the
  file** free. Until then pieces of what was removed can stay in the file;
- and otherwise, to give room back, once at least 25 changes have passed since the last one *and* at least 10 % of the
  file is reclaimable.

To not wait, add `--purge` to `secret rm` or `file rm`, or run `compact` afterwards. In Python, `lug.purge()` rebuilds
the file if removals are waiting, and `lug.pending_removals()` says how many are.

Not on Windows, where it is not available yet. It writes a complete new
copy next to the Luggage and swaps it in, so it needs free disk space for that copy (a synced folder may start
uploading it). Compaction is atomic: the old file or the new one, never half. Run it by hand any time (`--lazy` obeys
the thresholds):

The copy is built in a folder next to the Luggage, named `.cryptoluggage-compact-` and some random characters, and
removed when compaction ends. A killed process (or a power cut) leaves it behind, with a complete encrypted copy that
can hold content you delete later. Opening or compacting that Luggage removes it, but only when it can prove that this
is safe: the folder was made by a compaction of this very file, on this machine, nothing is using it, and the Luggage is
not older than it was then. Otherwise a warning names the folder and says why it stays; once you are sure you do not
need it, delete it yourself. That is also what happens with folders left by earlier versions, with `format_version` 1,
and on the other machines of a synced folder.

```cl-example
$ cl luggage compact vault.lug
```

```cl-example
$ cl luggage compact -h
```

For a Luggage last written by a version that left deleted content in the file, `compact` (without `--lazy`), like the
first change to a secret, file or folder, also removes that content. This one time the whole Luggage is read.

How big a Luggage can sensibly get is in [Limits](../security/limits.md#size).

### Old formats

There is no upgrade command. A luggage in an older format is refused by every command except
`cl open --legacy <luggage>`: it asks you to type `UPGRADE` after warning that cryptoluggage makes **no backup copy**
and that the change **cannot be reversed**, then upgrades the file in one all-or-nothing step (the passphrase stays,
the KDF is reset to the current strongest) and opens it. Copy the file first if you want a safety net.

</div>

</div>
