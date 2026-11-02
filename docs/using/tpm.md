# TPM

On Linux a Luggage can unlock with **this machine's TPM**: nothing typed, as long as the TPM (or its broker) is reachable.

!!! info "Status"
    Verified on a real fTPM (broker, enrolment, unlock); the behaviour across reboots and boot-chain changes
    is still being verified (`doc/tpm-reboot-test-plan.md`).

## Why a broker instead of the `tss` group

Membership of `tss` (owner of `/dev/tpmrm0`) is chip-wide: it includes `tpm2_clear` and the ability to trip the
dictionary-attack lockout of unrelated objects. Instead cryptoluggage installs a small system service,
`cryptoluggage-tpmd`, which alone holds `tss` and exposes three operations (`hello`, `seal`, `unseal`) scoped to
its own sealed format; it cannot clear, persist, import, export, sign or quote. Your user joins a separate
`cryptoluggage-tpm` group that only reaches the daemon's socket. Nothing is stored on the chip between requests.

```mermaid
flowchart LR
  cl["cl (your user<br/>group cryptoluggage-tpm)"] -- "unix socket<br/>hello / seal / unseal" --> d["cryptoluggage-tpmd<br/>(SupplementaryGroups=tss)"]
  d -- "/dev/tpmrm0" --> tpm[(TPM)]
  classDef acc fill:#f9dcdc,color:#1a1a1a,stroke:#d63a3a,stroke-width:2px;
  class d acc;
```

## Install, check, remove

Debian/systemd for now; elsewhere the script is printed for manual review. Machine-level: no Luggage, no passphrase.

```text
$ cl tpm install --print-only   # print the script and do nothing else
$ cl tpm install                # print, ask for INSTALL, then run via sudo
$ cl tpm info                   # read-only: which route (daemon / direct / none)
$ cl tpm uninstall              # remove the service; touches no users, groups or keyslots
```

```cl-example
$ cl tpm info
```

## Enrol

```text
$ cl key add vault.lug --type tpm --mode machine
```

| Mode | Bound to | Lapses on | Confirm |
|---|---|---|---|
| `machine` | firmware PCR 0-3 | firmware update, firmware or Secure-Boot setting change | `MACHINE` |
| `os` | boot chain PCR 4, 7 | shim/GRUB/systemd-boot or Secure-Boot certificate update | `OS` |
| `session` | nothing, but its local secret lives in tmpfs | the next reboot, by design | `REBOOT` |

`--no-auth` (`machine`/`os` only) drops the local secret file: the boot state is the only gate, the model of
`systemd-cryptenroll` TPM2 unlock. Refused for `session`. The persistent PCR-unbound level (`PERMANENT`) is
library-only: `Tpm2Factor(bind="none")`.

`cl open` tries the TPM first; `--no-tpm` / `CRYPTOLUGGAGE_NO_TPM=1` skips it.

!!! danger "While a TPM slot exists"
    Anyone who can run commands as your user on this machine opens the Luggage without typing anything. A locked
    screen is what stands between them and it. The slot also depends on a per-user secret in
    `~/.config/cryptoluggage/` (unless `--no-auth`); losing it, or moving the file to another machine, disables
    *this* slot only. Keep a passphrase you cannot lose.

Hygiene on every open, nothing to configure: a `session` slot enrolled here that has expired is revoked
automatically (a slot from another machine is never touched); an `os` slot that can no longer be unsealed gets a
one-line nudge to re-enrol.
