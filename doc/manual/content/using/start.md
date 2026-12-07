# Create and open

::cl-switch::

A Luggage is one `.lug` file. These commands live in the `luggage` group; `create`, `open` and `info` are also
available at the top level (`cl create` is `cl luggage create`). The rest of the group
(`upgrade`, `compact`, `check`, `backup`) is in [Maintenance](maintenance.md).

Everything in a luggage is **encrypted at rest, always**. When you open one, what you read is decrypted **only in
memory**: nothing is written out unless you choose to extract it.

## Make one, then open it

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`cl create` asks for a passphrase twice (with a strength bar) and writes the file. It is closed again at once: `cl open`
then checks that the passphrase you just set really works and lands you in the [interactive shell](shell.md).
`cl info` shows what the file reveals to anyone, **without a passphrase**.

```cl-example
@fresh
@boxes
@show-passphrase
$ cl create vault.lug
$ cl info vault.lug --quiet
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

::gui-start::

Press **Create luggage**, give the folder and the name, choose **Passphrase** and type it twice. The luggage is made and
closed again; open it once, with that passphrase, to prove that it works.

::gui-shot gui-create-form.png::

::gui-shot gui-create-done.png::

::gui-shot gui-create-unlock.png::

</div>

</div>

## Command group `luggage`

```cl-example
$ cl help luggage
```

### create

Asks for a new passphrase twice, with a strength bar, and writes the file (`--pass`, the default, says so
explicitly). The luggage is closed again as soon as it is created: open it with `cl open` before adding anything, which
checks that the passphrase or key you just set really works. Add `--fido2-nopin`, `--fido2-pin`,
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
`--keyslots` for just the keyslot kinds as JSON (`{"keyslots": [{"kind": "passphrase|fido2|tpm2", "needs_pin": true|false|null, "unlockable_here": true|false|null}], "counts": {...}}`; the same data is `cryptoluggage.keyslot_kinds(path)`), `--identity` to print just the identity public key (`cl info vault.lug --identity > identity.pub`), `--fido2` to list the connected FIDO2 keys with their `--fido2-device` index, `--quiet` to skip the PyPI version lookup, `--check` (the one option that unlocks the Luggage, through the usual TPM, FIDO2 and passphrase order) to verify the
[rollback check](../security/rollback.md).

```cl-example
$ cl info vault.lug --quiet
```

Colours: **green** = best available, **amber** = worth upgrading, **red** = a real finding, **blue** = informational.

```cl-example
$ cl info -h
```
