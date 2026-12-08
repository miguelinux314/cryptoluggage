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

## Option: one file, no Python (AppImage)

If you cannot or do not want to install Python packages, the **AppImage** is the command line and the web interface in a
single executable file, with its own Python inside. It is an option, not the recommended way: use the package above when
you can, because the AppImage leaves some things out (summary below).

**Get it** from the [GitHub releases](https://github.com/miguelinux314/cryptoluggage/releases) page: the file is called
`cryptoluggage-<version>-x86_64.AppImage`, and `SHA256SUMS` next to it lets you check the download
(`sha256sum -c SHA256SUMS`). Or build it yourself with `make appimage` (podman or docker), which writes it to `dist/`.

**Use it** like `cl`: make it executable, then put the command after its name.

```console
$ chmod +x cryptoluggage-*-x86_64.AppImage
$ ./cryptoluggage-*-x86_64.AppImage info --quiet
$ ./cryptoluggage-*-x86_64.AppImage gui setup
```

If your system lacks FUSE, add `--appimage-extract-and-run` before the command. To upgrade, download the new file: there
is no updater, and your luggages are not touched.

!!! warning "Limitations of the AppImage, in short"
    - **Linux on x86-64 only**, with glibc 2.36 or newer (Debian 12, Ubuntu 22.10 and later). Elsewhere, use the package.
    - **No tray icon** (`cl tray`): it needs the system's GTK. `cl gui` itself is included.
    - **No TPM setup from it.** The broker needs `tpm2-tools` and a service installed as root, so install and update it
      with the package. The AppImage finds a broker that is already installed on the machine; using a TPM keyslot through
      it is **untested**.
    - **FIDO2 keys are included but untested through the AppImage.** The access rights described below still apply.
    - **File paths are typed.** The native file chooser is left out.
    - **How much was checked:** it builds, and `info --quiet` and `--help` run from it (with `--appimage-extract-and-run`).
      **Not verified:** `cl gui` end to end from the AppImage, running it directly through FUSE, other distributions.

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
