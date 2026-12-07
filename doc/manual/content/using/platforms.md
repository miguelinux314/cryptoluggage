# Operating systems

cryptoluggage is developed and tested on **Linux**. Everything else below is stated as what has been done, not what is hoped.

| | Linux | macOS | Windows |
|---|---|---|---|
| Library, `cl` commands, interactive shell, `.lug` files | tested | not tested | not tested |
| Passphrase keyslots | tested | not tested | not tested |
| [Hardware key (FIDO2)](fido2.md) | tested, real key | not tested | not tested |
| [Web interface](gui.md) (`cl gui`) | tested | not tested | does not work yet |
| [Tray icon and background service](gui.md#tray-icon-and-background-service) | tested | no | no |
| [TPM keyslots](tpm.md) | tested, real TPM | no | no |
| Files created `0600` (the `.lug`, exports, extracted files) | yes | yes | not enforced, see [Limits](../security/limits.md#file-permissions) |

- **tested**: used and covered by the test suite on that system.
- **not tested**: never run there. It may work or not.
- **does not work yet**: known to fail: the web interface's set-up uses Unix-only calls.
- **no**: needs something only Linux has: D-Bus and systemd for the tray icon and the background service,
  `tpm2-tools`, systemd and Unix sockets for the TPM.

A feature that is not for every system carries a box like this one at the top of its page:

!!! os "Linux only"
    The box says what the feature needs and what has been tested. The first line is always one of
    **Linux only** (needs Linux parts) or **Tested on Linux only** (not tried elsewhere).

The packages are not tied to a system (`pip install cryptoluggage` works anywhere Python 3.10 or later does), so
a failure elsewhere is worth a report, but it is not covered by what is tested.
