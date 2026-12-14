# Operating systems

cryptoluggage is developed and used on **Linux**. Everything else below is stated as what has been done, not what is hoped.

| | Linux | macOS | Windows |
|---|---|---|---|
| Library, `cl` commands, `.lug` files | tested | automated tests only | automated tests only |
| Passphrase keyslots | tested | automated tests only | automated tests only |
| [Hardware key (FIDO2)](fido2.md) | tested, real key | no real key tried | no real key tried (through Windows' own prompts) |
| [Web interface](gui.md) (`cl gui`) | tested | not tried | automated tests only |
| [Tray icon and background service](gui.md#tray-icon-and-background-service) | tested | no | automated tests only |
| [TPM keyslots](tpm.md) | tested, real TPM | no | no: refused with a message |
| Files created `0600` (the `.lug`, exports, extracted files) | yes | yes | not enforced, see [Limits](../security/limits.md#file-permissions) |
| [Prebuilt program](install.md#prebuilt) | x86-64 | Apple Silicon | x86-64 |

- **tested**: used and covered by the test suite on that system.
- **automated tests only**: tests of it run on GitHub's machines of that system, with stand-ins for hardware. No person has
  used it there: it may well fail, and a report is welcome.
- **not tried**, **no real key tried**: never run there. It may work or not.
- **no**: needs something only Linux has: D-Bus and systemd for the tray icon and the background service on Linux,
  `tpm2-tools`, systemd and Unix sockets for the TPM.

## What is different on Windows

- **Files.** The `.lug` and the files you extract are not made private to your account by the program (`0600` is not enforced);
  they are as private as the folder they are in. The web interface keeps its own luggage in
  `%LOCALAPPDATA%\cryptoluggage` (never the roaming folder). Compacting a luggage (`cl compact`, and the automatic one) is not
  done: Windows does not let a file that is open be replaced, so the file keeps its size after deletions (deleted content is
  still erased in place).
- **Passphrase prompt.** Typed without echo, a character at a time, into a mutable buffer as on Linux. Input piped or
  redirected into `cl` is read from there, as on Linux, and its copies in memory cannot all be wiped.
- **TPM.** TPM keyslots are not available; `cl tpm`, `key add --tpm-*` and the TPM choices of the web interface say so
  and do nothing. A luggage that has a TPM slot (made on Linux) still opens with its other keyslots.
- **Hardware key (FIDO2).** Windows keeps a program that is not run as administrator from talking to a security key
  directly, so cryptoluggage uses Windows' own WebAuthn dialogs for it (the same prompts a browser shows). The keyslot,
  the salts and the key derivation are the very ones used on Linux: **a key enrolled on Linux opens the same luggage on
  Windows, and the other way round**. Differences: the automatic attempt of `cl open` is skipped (use `cl open --fido2`, so
  that no Windows dialog appears for every luggage with a hardware-key slot), Windows asks for the PIN itself, and the
  program never creates the key's credential through Windows (enrol a new key once on Linux, or from a prompt run as
  administrator, where the program talks to the key directly). Needs Windows 11 (WebAuthn API version 4 or later);
  passkey slots with a security key are not opened this way.
- **Tray icon and background service.** `pip install cryptoluggage[tray]` adds the packages for the icon (a padlock in the
  notification area, same menu as on Linux). `cl tray install` adds `cl gui` to the programs started at login (your own
  *Run* registry entry, no administrator needed, listed in Settings > Apps > Startup) and starts it; `cl tray uninstall`
  stops it and removes the entry. There is no automatic restart after a crash, and the icon's "Exit" stops every `cl gui` of
  yours at once, without letting it close its luggages first.
- **Choosing a file in the web interface** uses the tkinter dialogs of the Python that runs it; a bundled `cl.exe`
  has none, and asks for the path to be typed.
- **A secret's or folder's name** that Windows does not accept as a file name (`:`, `?`, `CON`, a trailing dot) is stored as
  it is and fails when extracted to a Windows disk.

A feature that is not for every system carries a box like this one at the top of its page:

!!! os "Linux only"
    The box says what the feature needs and what has been tested. The first line is always one of
    **Linux only** (needs Linux parts) or **Tested on Linux only** (not tried elsewhere).

The packages are not tied to a system (`pip install cryptoluggage` works anywhere Python 3.10 or later does), so
a failure elsewhere is worth a report, but it is not covered by what is tested.
