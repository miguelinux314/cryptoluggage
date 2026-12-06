# Agent skill

This is the working description our AI coding agents follow when a task involves a luggage, written for people to read
too. It is not optimal for every agent, but it is what we have found works. You can paste it, shortened as you like, into
an agent's instructions or skill file.

!!! info "It describes this version"
    The commands are those of the version this manual was built from (`cl help` always shows the ones you have).
    Check any claim by running the command or reading the signature before relying on it.

## What it is

`cryptoluggage` stores named text **secrets** and an encrypted **file tree** in one SQLite file (`*.lug`). A random
master key is wrapped under one or more **keyslots** (passphrase, FIDO2 key, this machine's TPM, a browser passkey); any
one of them opens the file. The library is `cryptoluggage.Luggage`; the command is `cl`.

## Rules

1. **The passphrase never leaves the person's hands.** It is not echoed, logged, written to a file, put on a command
   line or pasted into chat. It reaches code only through a prompt (`getpass`; the `cl` prompts), an environment
   variable a person exported beforehand and the program reads with `os.environ`, or a throwaway value generated in
   the program for a luggage that holds nothing personal.
2. Do not run `export PASSPHRASE=...`, `echo $PASSPHRASE`, a bare `env` or `printenv`, or put a passphrase in a heredoc.
   To check that a variable is set: `[ -n "$VAR" ] && echo set || echo unset`.
3. **Print a secret's value only when asked for that specific secret.** Listing names is fine. Never `print` a whole
   secrets dictionary of real data.
4. Do not write a passphrase, or where it is kept, into notes, memory files, documentation or commits.
5. Anything that decrypts to disk (`file extract`, `secret export`) leaves plaintext. Do it only when asked, in a private
   folder, and say it must be deleted afterwards. They refuse to overwrite without `--force`.
6. **An open luggage can change its own keys without being asked again** (`key add`, `key remove`, `key pass`, the web
   page). Nothing will stop you, so change keys only when asked, and do not add a guard of your own.
7. **Never run privileged steps**: `cl tpm install` / `uninstall` (or anything with `sudo`) change a system service, and
   their typed confirmation is for a person. `--print-only` (prints the script, changes nothing) is fine.
8. **Hardware keyslots need a human present.** Enrolling or unlocking a FIDO2 key, a TPM keyslot or a passkey needs a
   typed confirmation, a touch or a PIN. If only those keyslots exist, ask a person to run the step.
9. **Remove a keyslot only when it was named.** Revoking a slot for a device that is not at hand can lock everyone out.
   Do not delete files under the configuration folder (`~/.config/cryptoluggage/`): they hold rollback records and TPM
   secrets.
10. **Never create a hardware-only luggage** (no passphrase keyslot at all) on your own: a lost or reset key, or a
    TPM or firmware change, loses the data for good.
11. **The web interface (`cl gui`) is for a person at a browser.** Do not start it, drive it with scripted requests,
    or touch its own setup (`cl gui setup`, `cl gui reset`, `cl tray install`): these change the person's own
    environment, and a scratch `HOME` does not isolate them.
12. **Do not copy a person's luggage files** (no `cp`, `rsync`, archive, `cl luggage backup`) unless asked, and never
    restore an older copy over one. Test on throwaway luggages you create.

The one exception to rules 8 and 10 is a **development luggage**: one that holds nothing personal (re-creatable browser
sessions, test fixtures) and that the project's own instructions say is yours to manage. For those, make a random
in-process passphrase, enrol an OS-bound TPM keyslot, check that `Luggage(path, passphrase=None)` opens it, and then remove
the passphrase keyslot. If it ever becomes unopenable, delete and recreate it.

## The command line

Commands are grouped; the form is `cl <group> <subcommand> <luggage> [arguments]`. `cl help` lists the groups,
`cl <group>` shows one, and `cl <group> <subcommand> -h` shows a command's card.

| Group | What it does | Examples |
|---|---|---|
| `secret` | named text | `cl secret ls\|cat\|set\|rm\|mv\|qr\|export\|import` |
| `file` | the encrypted file tree | `cl file ls\|tree\|cat\|icat\|import\|extract\|mv\|rm` |
| `luggage` | the file itself | `create`, `open`, `info`, `check`, `backup`, `compact` (`cl create`, `cl open`, `cl info` are shortcuts) |
| `key` | keyslots | `cl key list\|add\|remove\|pass` |
| `sign` / `verify` | signatures | `cl sign vault.lug file sig.json`, `cl verify vault.lug file sig.json` |
| `tpm` | the TPM broker | `cl tpm info` (read-only); `install` and `uninstall` are a human's |

Things to know:

- **Do not parse the output** of `cl`: it is made for people, and every command prints boxes first. The exceptions are
  `cl info --json`, `cl info --keyslots` and `cl info <luggage> --identity`.
- `cl info <luggage>` needs **no passphrase** and shows what the file reveals to anyone: run it first on an unfamiliar file.
- The prompt commands (`cl open`, `cl create`) are interactive and need a terminal; piping into them does not work. From
  a program, use the library.
- `cl open` tries an enrolled TPM keyslot, then a FIDO2 key, then asks for the passphrase. A missing path is an error: it
  never creates a luggage.

## The library

See [In other projects](projects.md) for working code. The short version:

```python
from cryptoluggage import Luggage

with Luggage("project.lug", passphrase) as vault:      # exclusive; closes on leaving
    vault.secrets["name"] = "user: me\npass: ..."      # a dict of str; saved at once
    names = list(vault.secrets)                        # names only
    data = vault.encrypted_fs["/dir/file"]             # a file's bytes
```

Public exceptions: `BadPasswordOrCorruptedException`, `LuggageInUseError`, `LuggageIntegrityError`,
`PossibleRollbackDetected` (never accept it automatically), `KeyslotError`, `InvalidLuggageParamsError`.

## Picking a keyslot for a job

| Job | Keyslot |
|---|---|
| A daemon or scheduled job on one machine, unattended | **TPM**, bound to the OS (or the machine); keep a passphrase as the way back |
| A login where a person must be present each time | **FIDO2 key**, touch and PIN |
| Carried between machines, shared, or the recovery path | **Passphrase** |
| Tests and development | a random in-process passphrase |

## When to stop and ask

Stop and tell a person when: the luggage will not open and the reason is not a plain typo; the rollback check fires; a
step needs `sudo`, a touch, a PIN or a typed confirmation; a change would remove a keyslot or create a hardware-only
luggage; or you are about to write decrypted data somewhere that is not a private temporary folder.
