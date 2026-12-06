# In other projects

How we use cryptoluggage from other programs: the Python library for code, the `cl` command for people. The examples
use made-up names; the code has been run against this version, with a software TPM and a software security key
where hardware is involved (the only change is that on a real machine the key and TPM are found by themselves).

## Install

```text
pip install cryptoluggage
```

Python 3.10 or newer. Hardware keys and the TPM need system packages on top (a FIDO2 key needs the usual udev rules; the
TPM needs `tpm2-tools` and the broker service, installed once by a human with `cl tpm install`): see
[Hardware key](../fido2.md) and [TPM](../tpm.md).

## The library in a few lines

```python
import os
from cryptoluggage import Luggage

passphrase = os.environ["MYAPP_VAULT_PASSPHRASE"]   # exported by a person beforehand; never written down or logged

with Luggage("project.lug", passphrase) as vault:    # closes the file, and releases its lock, on leaving
    token = vault.secrets["registry/token"]          # a str; by convention "user: ..." / "pass: ..." lines
    vault.secrets["registry/token"] = token + "\nnote: rotated"        # secrets behave like a dict, saved at once
    data = vault.encrypted_fs["/certs/server.pem"]   # a file: bytes; a folder: another view of the tree
```

- `Luggage.create_new(path, passphrase)` makes a new one (it refuses to touch a file that exists).
- Files go in with `vault.encrypted_fs["/dir/name"] = io.BytesIO(data)` (or a path on disk), and out with `export`.
- A `Luggage` is **exclusive**: while one process has it open, another gets `LuggageInUseError`. A `cl gui` tab that
  still shows it counts.
- Use a luggage **in the thread that opened it**.

## A service that starts by itself: the TPM

The situation: a daemon, a scheduled job or a CI runner on one machine, started with nobody there to type anything.

A person does this once:

```text
cl tpm install                           # the broker service, once per machine: prints the script, asks, then uses sudo
cl key add vault.lug --tpm-os            # or --tpm-machine; asks for a typed confirmation
```

and keeps the passphrase keyslot too, as the way back in when the TPM binding lapses. The service then does:

```python
from cryptoluggage import Luggage, BadPasswordOrCorruptedException

try:
    vault = Luggage("/srv/app/vault.lug", passphrase=None, try_tpm=True)    # only the TPM is tried
except BadPasswordOrCorruptedException as refused:
    log.error("vault did not open: %s", refused.tpm_failure_reason)          # a short, secret-free reason
    raise SystemExit(1)
```

What to know:

- The TPM keyslot opens **only on that machine**, as the user who enrolled it, with the same `HOME` and `XDG_*`
  settings (the local secret it needs lives in that user's configuration directory).
- It opens for **anyone running as that user on that machine**: that is the point for a daemon, and the reason the
  machine itself is the guard.
- **It lapses on purpose** when the boot state it is bound to changes (`os`: bootloader or Secure Boot certificates;
  `machine`: firmware and its settings). The reason says "the boot state changed"; a human re-enrols with the
  passphrase. A bootable USB drive left in during start-up can cause it too: see the [TPM page](../tpm.md).
- A `session` binding dies at every reboot, so it suits a luggage a person opens after boot, not a service.

## A one-time login: a FIDO2 key

The situation: an operator starts something, proves they are there, and is done; nothing about it stays on the machine.

```text
cl key add vault.lug --fido2-pin        # touch + the key's PIN; --fido2-nopin for touch only
```

In code, give the library the key as the *only* way tried, and let it ask your program for the touch and the PIN:

```python
import getpass
from cryptoluggage import Luggage
from cryptoluggage.fido2_keyslot import Fido2Factor, Fido2Interaction

class Ask(Fido2Interaction):                       # a new one for every attempt
    def prompt_up(self):
        print("Touch your security key now...")
    def request_pin(self, permissions, rp_id):
        return getpass.getpass("Key PIN: ") or None     # None cancels; never stored, never retried
    def request_uv(self, permissions, rp_id):
        return True                                     # False for a touch-only keyslot

key = Fido2Factor(interaction=Ask(), uv="required")     # "discouraged" for touch only
retries = key.pin_retries()                             # (attempts left, needs replug) or None; no touch
if retries and (retries[0] <= 2 or retries[1]):
    raise SystemExit("The key is nearly locked: use another way in.")
vault = Luggage("vault.lug", passphrase=None, try_tpm=False, try_fido2=False, extra_factors=[key])
```

What to know:

- **Check the PIN attempts first**, as above: the library does not. A key locks after a few wrong PINs, and one wrong
  PIN costs one attempt however many keyslots the luggage has. Never loop on a failed PIN.
- Do not use `try_fido2=True` for this: it tries *both* modes, so after a wrong PIN a touch-only attempt follows, and
  a touch-only luggage gets a PIN prompt.
- A call blocks until the touch (30 seconds by default; `CRYPTOLUGGAGE_FIDO2_TIMEOUT`).
- Resetting the key kills the keyslot in **every** luggage that uses it: keep a passphrase.

## Tests and development luggages

A luggage that holds nothing personal (test fixtures, a browser session you can recreate) can be made and managed by the
program itself:

```python
import secrets
from cryptoluggage import Luggage

throwaway = secrets.token_urlsafe(32)                   # never leaves memory
Luggage.create_new("fixture.lug", throwaway, argon2_memory_cost_kib=8 * 1024).close()   # a light derivation: the secret is random
```

For a test suite, keep the tests away from the machine's real state and hardware:

| Variable | Effect |
|---|---|
| `CRYPTOLUGGAGE_ANCHOR_DIR=<temporary folder>` | the rollback records and TPM secrets go there, not into the user's configuration directory |
| `CRYPTOLUGGAGE_NO_TPM=1` | never talk to a TPM or its broker |
| `CRYPTOLUGGAGE_NO_FIDO2=1` | never look for a security key |

Never point a test at a person's real luggage.

## What goes wrong, and what it means

| Exception | Meaning | What to do |
|---|---|---|
| `BadPasswordOrCorruptedException` | no keyslot accepted what was given (wrong passphrase, key absent, PIN wrong, TPM refused), or the file is damaged | read `tpm_failure_reason` (TPM); never retry in a loop |
| `LuggageInUseError` | another process has it open | wait, or ask who |
| `FileNotFoundError` | no such file (a luggage is never created by opening) | fix the path |
| `LuggageIntegrityError` | the file does not match its own checks: damaged or tampered with | stop; restore from a backup |
| `PossibleRollbackDetected` | the file is older than this machine last saw | stop and tell a person; **never accept it automatically** |
| `KeyslotError` | a keyslot operation cannot be done (already there, the last one, ...) | fix the request |

## Habits that keep it safe

- The passphrase reaches code through a prompt (`getpass`), an environment variable a person exported, or a value made
  in-process. It is never printed, logged, put on a command line or written to a file.
- Print a secret only when asked for that specific secret. `print(vault.secrets)` shows only a placeholder, but
  `vault.secrets["x"]` is the value.
- Anything that decrypts to disk (`file extract`, `secret export`) leaves plaintext: say so, use a private folder, and
  delete it afterwards.
- An open luggage can change its own keys without being asked again: do it only when told to.
