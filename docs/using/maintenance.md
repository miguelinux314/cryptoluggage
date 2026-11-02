# Maintenance

## Inspect without opening

`cl info` needs **no passphrase**: it shows only what the file reveals to anyone. Add `--json` for machines,
`--quiet` to skip the PyPI version lookup, `--check` (the one option that asks for the passphrase) to verify the
[rollback check](../security/rollback.md).

```cl-example
@fresh
! cl create vault.lug --exit-after-create
$ cl info vault.lug --quiet
```

Colours: **green** = best available, **amber** = worth upgrading, **red** = a real finding, **blue** = informational.

## Check

Decrypts and validates every entry; on format 2 it also verifies the authenticated index, so a row deleted,
injected or swapped by someone with write access (but no passphrase) is found.

```cl-example
@fresh
! cl create vault.lug --exit-after-create
$ cl luggage check vault.lug
```

## Back up

Writes a **new, independent Luggage** (`0600`): new id, new master key, and a new password you choose. Because the
id differs, TPM and FIDO2 slots do **not** carry over; enrol them again on the copy.

```cl-example
@fresh
! cl create vault.lug --exit-after-create
$ cl luggage backup vault.lug copy.lug
$ cl luggage info copy.lug
```

## Compact

Deleting frees space *inside* the file but does not shrink it. Format 2 compacts **automatically** once at least 25
mutating operations have passed *and* at least 10 % is reclaimable. Compaction is atomic: the old file or the new one,
never half. Run it by hand any time (`--lazy` obeys the thresholds):

```cl-example
@fresh
! cl create vault.lug --exit-after-create
$ cl luggage compact vault.lug
```

## Upgrade the format

A format-1 Luggage (anything from before 4.0.0) is upgraded **only on request**: `cl luggage upgrade` or
`cl key pass`. It takes a `.bak` first and re-encrypts everything in a single transaction, so an interruption leaves
the original untouched. There is no downgrade.

```cl-example
@fresh
! cl create vault.lug --exit-after-create
$ cl luggage upgrade vault.lug
```
