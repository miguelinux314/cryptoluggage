# Environment

| Variable | Effect |
|---|---|
| `CRYPTOLUGGAGE_NO_UPDATE_CHECK=1` | never query PyPI for latest versions in the System info banner every command prints (`cl info` and `cl util info` take `--quiet` for the same) |
| `CRYPTOLUGGAGE_CACHE_DIR` | where the once-a-day version-lookup cache lives (default: the platform cache dir) |
| `CRYPTOLUGGAGE_NO_FIDO2=1` | do not try a FIDO2 key at open (same as `--no-fido2`) |
| `CRYPTOLUGGAGE_FIDO2_TIMEOUT=<s>` | touch deadline in seconds (default 30) |
| `CRYPTOLUGGAGE_NO_TPM=1` | do not try the TPM at open (same as `--no-tpm`) |
| `CRYPTOLUGGAGE_DEBUG=1` | show tracebacks |
| `XDG_CONFIG_HOME` | root of the local state: rollback records and TPM local secrets (`~/.config/cryptoluggage`) |

## Files cryptoluggage writes outside the `.lug`

| Path | What | Lost means |
|---|---|---|
| `~/.config/cryptoluggage/` rollback records | one signed record per Luggage | a `not present` row; nothing else |
| `~/.config/cryptoluggage/tpm-slot-<id>.json` | the local auth secret of a TPM slot | that TPM slot stops working; other slots unaffected |
| `<luggage>.bak` | pre-change backup taken by `key pass` / `luggage upgrade` | nothing; delete when satisfied |
