# TPM test plan for when the machine can be rebooted

Covers the ROADMAP "Still open" TPM items that need a reboot or a boot-chain change. Run on one machine at a time
(laptop first; then desktop), as a normal user in the `cryptoluggage-tpm` group. Not for agents to run: step 0 and
the PCR-change part need you at the keyboard.

Use a throwaway Luggage only, never the real one. Keep its passphrase slot so a failure is never a lockout.

```
CL="python3 -m cryptoluggage"      # from the dev worktree; or plain `cl` once reinstalled
T=~/tmp/claude-cryptoluggage3/tpm-reboot.lug
```

## 0. Before the reboot (set up, record, reboot)

| Step | Command | Expect |
|---|---|---|
| 0.1 | `$CL create $T` (passphrase of your choice) | new Luggage |
| 0.2 | `$CL tpm info` | `TPM reachable: True`, daemon version shown |
| 0.3 | The persistent unbound level has no `key add` mode (only machine/os/session), so use the API: `python3 -c "from cryptoluggage import Luggage; from cryptoluggage.tpm_keyslot import Tpm2Factor; import getpass, os; l = Luggage(path=os.path.expanduser('$T'), passphrase=getpass.getpass()); l.enroll_keyslot(Tpm2Factor(bind='none')); l.close()"` | persistent, unbound |
| 0.4 | `$CL key add $T --type tpm --mode machine` (type `MACHINE`) | PCR-bound, with local auth secret |
| 0.5 | `$CL key add $T --type tpm --mode machine --no-auth` | PCR-only, no local auth secret |
| 0.6 | `$CL key add $T --type tpm --mode os` (type `OS`) | PCR-bound (OS level) |
| 0.7 | `$CL key add $T --type tpm --mode session` (type `REBOOT`) | tmpfs secret, until reboot |
| 0.8 | `$CL key list $T` | 5 TPM slots + the passphrase slot; HOSTS shows this machine |
| 0.9 | For the `--no-auth` slot: list the state and runtime dirs (`ls ~/.config/cryptoluggage ${XDG_RUNTIME_DIR}/cryptoluggage`) | no auth-secret file for that slot |
| 0.10 | `$CL info $T` with no passphrase prompt (TPM auto-unlock) | opens through a TPM slot |
| 0.11 | Reboot | |

## 1. After a plain reboot (nothing in the boot chain changed)

| Step | Check | Expect |
|---|---|---|
| 1.1 | `systemctl is-active cryptoluggage-tpmd.socket` | `active` (socket-activated) |
| 1.2 | `$CL tpm info` | reachable; `/run/cryptoluggage-tpmd` exists, mode 0700, owned by the daemon user |
| 1.3 | Open `$T` through the persistent slot | opens |
| 1.4 | Open through the `machine` and `os` slots | open (PCR state is stable across a reboot) |
| 1.5 | Open through the `--no-auth` PCR-only slot | opens; still no auth-secret file anywhere |
| 1.6 | `session` slot | does **not** open (tmpfs cleared); `key list` still shows it; the passphrase still opens `$T` |
| 1.7 | `$CL key remove $T <session slot id>` | removed cleanly; a stale local entry is cleaned up |
| 1.8 | After 30 s idle: `systemctl is-active cryptoluggage-tpmd` | `inactive` (idle timeout), `/run/cryptoluggage-tpmd` gone; next call restarts it |

## 2. After the boot chain changes (a different PCR value; do these one at a time, last)

Revert each change afterwards. A failure here must never lock you out: the passphrase slot is the fallback.

| Step | Change | Expect |
|---|---|---|
| 2.1 | **OS level:** update shim/GRUB (`sudo apt install --reinstall grub-efi-amd64 shim-signed`, then reboot) | `os` slot stops opening; `none`, `machine` and `machine --no-auth` still open |
| 2.2 | **Machine level:** change a firmware setting (boot order or Secure Boot on/off), reboot | `machine` and `machine --no-auth` stop opening (and `os`); `none` still opens |
| 2.3 | For each lapsed slot: `$CL key list $T`, then open with the passphrase | clear failure message, passphrase works, no crash or hang |
| 2.4 | Re-enroll one slot after reverting the change | opens again |

## 3. Quick checks that need no reboot

| Step | Check | Expect |
|---|---|---|
| 3.1 | `$CL tpm info`: "Parameter encryption" | `False` (not implemented; moot on an fTPM) |
| 3.2 | `python3 -m pytest test/test_tpm_hardware.py -q` with `CRYPTOLUGGAGE_HW_TESTS=1` | 8 passed |
| 3.3 | `sudo CRYPTOLUGGAGE_SUDO_TESTS=1 $(command -v python3) -m pytest -v test/test_tpmd_sudo.py` (own terminal) | 6 passed |
| 3.4 | Non-Debian refusal | not testable on a Debian machine; only the mocked unit test covers it |

## Record

Per machine: date, kernel, `systemctl --version`, result of each numbered step, and any unexpected message verbatim.
Then update the ROADMAP "Still open" TPM bullets: what is now verified on which machine.
