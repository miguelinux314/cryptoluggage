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

## Memory

Two best-effort mitigations, neither a guarantee:

- Secrets are **redacted from reprs** (`<SecretsDict: N secrets>`), so a traceback or debugger does not print them.
- Passphrases are read into a **mutable `bytearray`** straight from the terminal and zeroed after use; the `Luggage`
  methods accept `bytes`/`bytearray` for the same reason. That is POSIX-only and needs a real tty (otherwise it falls
  back to `getpass`), and it cannot reach copies made inside the `cryptography` library's KDF, or pages the OS already
  swapped out.

## File permissions

The `.lug`, exported CSVs and extracted files are created `0600`. That is real protection on Linux and macOS. **On
Windows it is effectively a no-op**: `os.chmod` modes do not implement Unix permission semantics there, and ACLs are
not set. This is an accepted, documented gap; Windows is a last-resort platform.
