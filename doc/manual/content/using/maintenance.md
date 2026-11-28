# Maintenance

The remaining commands of the `luggage` group (`create`, `open` and `info` are in [Create and open](start.md)).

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

Deleting removes the data from the file at once (see [Deleting](../security/format.md#deleting)). The space it took
is free *inside* the file: later changes use it again, but the file does not shrink by itself. Compaction shrinks it.
It runs **automatically** once at least 25 changes have passed since the last one *and* at least 10 % of the file is
reclaimable, as the last step of the change that gets there, so that change takes longer. It writes a complete new
copy next to the Luggage and swaps it in, so it needs free disk space for that copy (a synced folder may start
uploading it). Compaction is atomic: the old file or the new one, never half. Run it by hand any time (`--lazy` obeys
the thresholds):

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
