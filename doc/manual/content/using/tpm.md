# TPM

!!! os "Linux only"
    The TPM keyslot needs `tpm2-tools`, systemd and Unix sockets, so it exists on Linux only (tested on a real TPM). There
    is nothing for macOS yet, and on Windows the commands refuse with a message. See [Operating systems](platforms.md).

::cl-switch::

## What it is for

The TPM is a way in that needs **this machine, as it is booted**: nothing is typed, nobody has to be there. It is made
for **programs that start by themselves**: a service, a scheduled job, a CI runner, a script that opens a luggage at
login. If the machine's boot state changes in the way you bound the keyslot to, it stops opening and a person must
re-enrol it with another way in, which is the point.

The cost is that anyone who can run commands as your user on that machine can open the luggage too: the machine is the
guard. For a login where a person must be present each time, use [a hardware key](fido2.md) instead.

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

!!! warning "Discrete TPM chips: the key can be read off the board"
    cryptoluggage does not use TPM parameter encryption. What a TPM keyslot seals is the Luggage's **master key**, and it
    passes between the processor and the TPM **unencrypted**, when the slot is created and at every unlock. With a
    **discrete** TPM (a separate chip, reached over an LPC, SPI or I2C bus), somebody with physical access who taps that
    bus while this happens can record the key; the PCR binding and the local secret do not prevent it. Reading secrets off
    this bus is a published attack (against disk encryption that relies on a TPM alone). A **firmware** TPM (Intel PTT,
    AMD fTPM) has no external bus to tap. The master key never changes: whoever recorded it can open every copy of that
    Luggage, and removing the keyslot does not undo that (only a new Luggage, for example from `cl luggage backup`, has a
    new key). If somebody getting at the hardware is a threat to you and your TPM is a discrete chip, or you do not know
    which kind it is, do not add a TPM keyslot.

## Command group `tpm`

```cl-example
$ cl help tpm
```

### install

Debian/systemd for now; elsewhere the script is printed for manual review. Machine-level: no Luggage, no passphrase.
`cl tpm install --print-only` prints the script and does nothing else; without it, only its size and SHA-256 are shown (the same hash as
`--print-only | sha256sum`), `INSTALL` is asked, then it runs via sudo. The service runs its own root-owned copy of the
code: after updating cryptoluggage, run `cl tpm install` again (it replaces a running service). `cl tpm info` says when
the installed copy differs.

```cl-example
$ cl tpm install -h
```

### uninstall

Removes the service; it touches no users, groups or keyslots.

```cl-example
$ cl tpm uninstall -h
```

### info

Read-only: which route this machine has (daemon / direct / none).

```cl-example
$ cl tpm info -h
```

If the `tpm2-tools` programs are missing, `cl tpm install` adds a first step to the same hashed script that installs
the package (`apt-get install -y tpm2-tools`; best-effort `dnf`/`yum`, `zypper`, `pacman`, `apk` by distribution).
It is **tested only on Debian/Ubuntu (apt)**. On an unknown distribution it installs nothing and asks you to install
the `tpm2-tools` package yourself. `cl tpm info` says "not installed" when they are missing.

## Enrol

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

```text
$ cl key add vault.lug --tpm-machine
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

Open the **Keyslots** tab, press **Add keyslot** and choose a **TPM** kind. Read the warning and **Confirm**. From then
on the luggage opens by itself on this machine: lock it and open it again, and it asks for nothing.

::gui-shot gui-tpm-kinds.png::

::gui-shot gui-tpm-warning.png::

::gui-shot gui-tpm-added.png::

::gui-shot gui-tpm-reopen.png::

::gui-shot gui-tpm-opened.png::

</div>

</div>


| Mode | Bound to | Lapses on | Confirm |
|---|---|---|---|
| `machine` | firmware PCR 0-3 | firmware update, firmware or Secure-Boot setting change | `MACHINE` |
| `os` | boot chain PCR 4, 7 | shim/GRUB/systemd-boot or Secure-Boot certificate update | `OS` |
| `session` | nothing, but its local secret lives in tmpfs | the next reboot, by design | `REBOOT` |

`--no-auth` (`machine`/`os` only) drops the local secret file: the boot state is the only gate, the model of
`systemd-cryptenroll` TPM2 unlock. Refused for `session`. The persistent PCR-unbound level (`PERMANENT`) is
library-only: `Tpm2Factor(bind="none")`.

!!! warning "Unplug bootable drives"
    A USB stick or other removable drive that boots, left in while the computer starts, can change the boot
    measurements, and a `machine` or `os` slot opens only with the ones it was sealed to. `cl` says so when such a drive
    is plugged in, before sealing a slot and when a slot is refused. While one is plugged in, sealing a `machine` or `os`
    slot is confirmed by typing **`BOOTUSB`** instead of the word above (or `HARDWARE` for `cl create`), in `cl` and in
    `cl gui` alike. It sees only what is plugged in **now**: what counts
    is what was in at the last start, so after unplugging a drive, restart before trying again, and a drive already
    pulled out gives no warning. `python3 -m cryptoluggage.boot_media` lists the drives it sees (USB and removable ones,
    without root; a plain FAT or ISO 9660 drive is listed as possibly bootable).

`cl open` tries the TPM first; `--no-tpm` / `CRYPTOLUGGAGE_NO_TPM=1` skips it. If the TPM does not open it, the
line says why, e.g. `TPM: policy check failed (the boot state changed)` or `TPM: cryptoluggage-tpmd is not reachable`.

!!! danger "While a TPM slot exists"
    Anyone who can run commands as your user on this machine opens the Luggage without typing anything. A locked
    screen is what stands between them and it. The slot also depends on a per-user secret in
    `~/.config/cryptoluggage/` (unless `--no-auth`); losing it, or moving the file to another machine, disables
    *this* slot only. Keep a passphrase you cannot lose.

Hygiene on every open, nothing to configure: a `session` slot enrolled here that has expired is revoked
automatically (a slot from another machine is never touched); an `os` slot that can no longer be unsealed gets a
one-line nudge to re-enrol.
