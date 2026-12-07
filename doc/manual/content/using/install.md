# Install

cryptoluggage is one Python package (3.10 or newer): the library, the `cl` command and the web interface come together.

!!! os "Tested on Linux only"
    Developed and tested on Linux. macOS and Windows are not tested, and some features (the TPM, the tray icon, the web
    interface on Windows) do not run there at all: see [Operating systems](platforms.md).

## The package

Make a virtual environment if you like, then install it from PyPI. The recording shows the whole thing on a Debian-like
machine; the last command checks that it works.

```cl-example
@recorded pip-install
$ cl info --quiet
```

To upgrade, `pip install --upgrade cryptoluggage`. A luggage made by an older version keeps opening; `cl info <luggage>`
says what format it is.

## One file, no Python (AppImage)

`make appimage` (podman or docker) builds `dist/cryptoluggage-<version>-x86_64.AppImage`: the command line and the web
interface in a single executable file, with its own Python. Make it executable and run it like `cl`:

```console
$ chmod +x cryptoluggage-*-x86_64.AppImage
$ ./cryptoluggage-*-x86_64.AppImage info --quiet
$ ./cryptoluggage-*-x86_64.AppImage gui setup
```

It needs a 64-bit Linux with glibc 2.36 or newer (Debian 12, Ubuntu 22.10 and later). If your system lacks FUSE, add
`--appimage-extract-and-run` before the command. A FIDO2 key still needs the access rights described below.

The AppImage leaves out what needs the rest of the system: the **tray icon** (it uses the system's GTK) and the
**TPM broker** (it needs `tpm2-tools` and a service installed as root). It finds a broker that is already installed
on the machine, but install and update the broker with the package: doing it from the AppImage is untested.

## What else a hardware key or the TPM needs

Nothing, unless you use them:

| For | You need | Then |
|---|---|---|
| a FIDO2 key | the usual access rights to the key (the `udev` rules of your distribution, for example the `libu2f-udev` package) | `cl info --fido2` lists the keys it can see |
| the TPM | `tpm2-tools`, and the broker service | `cl tpm install` prints the script, asks, and uses `sudo` itself; see [TPM](tpm.md) |

After you upgrade cryptoluggage, run `cl tpm install` again if you use the TPM: the broker runs its own copy of the code,
and `cl tpm info` says when that copy differs.

## The web interface

Nothing to install apart from the package:

```text
$ cl gui                  # opens it in your browser, on port 10099 of this machine
$ cl tray install         # keeps it running from login on, with a tray icon
```

Where it listens, how it is set up and unlocked, and how the background service is built are in
[Web interface](gui.md#what-it-listens-on).
