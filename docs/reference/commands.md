# Commands

`cl` is an alias of `python -m cryptoluggage`. Seven **groups**; each exists one-shot
(`cl <group> <sub> <luggage_path> [args]`) and inside the [shell](../using/shell.md) (`<group> <sub> [args]`).

| Group | Purpose | Subcommands |
|---|---|---|
| `secret` | secrets | `ls`, `cat`, `set`, `rm`, `qr`, `export`, `import`, `info` |
| `file` | encrypted files | `ls`, `tree`, `cat`, `icat`, `import`, `extract`, `mv`, `rm`, `info` |
| `luggage` | the vault file | `create`, `open`, `info`, `upgrade`, `compact`, `check`, `backup` |
| `key` | keyslots | `list`, `add`, `remove` (`rm`), `pass` |
| `tpm` | the TPM broker | `install`, `uninstall`, `info` |
| `sign` | signing | `<file>`, `verify`, `export-identity` |
| `util` | utilities | `passgen`, `help`, `info` |

`info` exists in every group and never prints a secret value. Top-level words `open`, `create`, `info`, `help`,
`check`, `backup`, `compact`, `passgen`, `sign` and the secret/file shortcuts are listed in the
[shell page](../using/shell.md#shortcuts).

## Live help

The text below is the output of `cl help -v` from this very build.

```cl-example
$ cl help -v
```

## Removed names

No aliases are kept: `keys`, `key-add`, `key-revoke`, `trust-hw-key`, `trust-machine`, `repass`, `passwd`,
`upgrade`, `tpm-install` / `tpm-status` / `tpm-uninstall`, `verify-signature`, `key-rename`, the type-specific
`key add-*` / `remove-*`, `sign info`, `sign verify-identity`. Use `key list`, `key add <type> [<mode>]`,
`key remove`, `key pass`, `luggage upgrade`, `tpm …`, `sign verify`.
