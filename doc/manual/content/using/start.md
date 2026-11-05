# Create and open

A Luggage is one `.lug` file. These commands live in the `luggage` group; `create`, `open` and `info` are also
available at the top level (`cl create` is `cl luggage create`). The rest of the group
(`upgrade`, `compact`, `check`, `backup`) is in [Maintenance](maintenance.md).

## Command group `luggage`

```cl-example
$ cl help luggage
```

### create

Asks for a new passphrase twice, with a strength bar, and writes the file. Add `--fido2-nopin`, `--fido2-pin`,
`--tpm-machine` or `--tpm-os` for a Luggage whose only keyslot is hardware (see
[Keyslots](keyslots.md#a-luggage-with-a-single-hardware-keyslot)).

```cl-example
@fresh
$ cl create vault.lug
```

```cl-example
$ cl create -h
```

### open

Asks for the passphrase (or tries an enrolled FIDO2 key or TPM first) and lands on the
[interactive shell](shell.md). A path that does not exist raises: it never creates a Luggage from a typo.

```cl-example
$ cl open vault.lug
^ quit
```

```cl-example
$ cl open -h
```

### info

`cl info` needs **no passphrase**: it shows only what the file reveals to anyone. Add `--json` for machines,
`--keyslots` for just the keyslot kinds as JSON (`{"keyslots": [{"kind": "passphrase|fido2|tpm2", "needs_pin": true|false|null, "unlockable_here": true|false|null}], "counts": {...}}`; the same data is `cryptoluggage.keyslot_kinds(path)`), `--quiet` to skip the PyPI version lookup, `--check` (the one option that asks for the passphrase) to verify the
[rollback check](../security/rollback.md).

```cl-example
$ cl info vault.lug --quiet
```

Colours: **green** = best available, **amber** = worth upgrading, **red** = a real finding, **blue** = informational.

```cl-example
$ cl info -h
```
