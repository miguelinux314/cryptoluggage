# Install

```bash
pip install cryptoluggage          # the `cl` command
pip install 'cryptoluggage[pdf]'   # + printable recovery sheets
```

| Need | Version |
|---|---|
| Python | 3.10 or later |
| Platform | Linux (primary), macOS, Windows (last resort: [no file permissions](security/limits.md#file-permissions)) |
| `cl` | same as `python -m cryptoluggage` |

Check what this machine supports:

```cl-example
$ cl util info --quiet
```

??? note "Optional pieces"
    - **FIDO2 key**: `fido2` is a normal dependency; nothing else to install. See [Hardware key](using/fido2.md).
    - **TPM**: Linux only, needs a one-time privileged install of the `cryptoluggage-tpmd` broker. See [TPM](using/tpm.md).
    - **Portable binary**: a one-file `cl` built with PyInstaller, see `packaging/portable/` in the repository.
    - **Luggages from before 3.1.0**: migrate inside a sandboxed container with `docker/legacy-migrate/migrate-legacy.sh`.
