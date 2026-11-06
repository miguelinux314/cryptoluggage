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

Deleting frees space *inside* the file but does not shrink it. It compacts **automatically** once at least 25
mutating operations have passed *and* at least 10 % is reclaimable. Compaction is atomic: the old file or the new one,
never half. Run it by hand any time (`--lazy` obeys the thresholds):

```cl-example
$ cl luggage compact vault.lug
```

```cl-example
$ cl luggage compact -h
```

### upgrade

Upgrades an older on-disk format in place (no backup copy is written, the passphrase stays). It also resets the
KDF settings to the current strongest. A Luggage already in the current format has nothing to upgrade.

```cl-example
$ cl luggage upgrade -h
```
