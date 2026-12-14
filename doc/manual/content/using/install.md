# Install

cryptoluggage is one Python package (3.10 or newer): the library, the `cl` command and the web interface come together.

!!! os "Used by hand on Linux only"
    Developed and used on Linux. On Windows and macOS automated tests run, but nobody has used it there by hand or with
    a real security key: see [Operating systems](platforms.md).

## The package

Make a virtual environment if you like, then install it from PyPI. The recording shows the whole thing on a Debian-like
machine; the last command checks that it works.

```cl-example
@recorded pip-install
$ cl info --quiet
```

To upgrade, `pip install --upgrade cryptoluggage`. A luggage made by an older version keeps opening; `cl info <luggage>`
says what format it is.

## Prebuilt programs { #prebuilt }

If you cannot or do not want to install Python packages, each release also carries ready-made programs with their own
Python inside: the command line and the web interface. The package above is still the recommended way, because the
programs leave some things out.

**[Download the latest release](https://github.com/miguelinux314/cryptoluggage/releases/latest)**

| System | File | Needs |
|---|---|---|
| Linux, x86-64 | `cryptoluggage-<version>-x86_64.AppImage` | glibc 2.36 or newer (Debian 12, Ubuntu 22.10 and later) |
| Windows, x86-64 | `cryptoluggage-<version>-windows-x86_64.zip` | Windows 11 to use a security key |
| macOS, Apple Silicon | `cryptoluggage-<version>-macos-arm64.tar.gz` | |

Releases up to 4.0.0 carry only the Linux AppImage. Test builds (`-dev-`, `-rc`) are on the
[list of all releases](https://github.com/miguelinux314/cryptoluggage/releases), marked *Pre-release*: do not trust them
with your only copy of a Luggage.

!!! warning "The 4.0.0 AppImage cannot use security keys"
    It lacks a file of the FIDO2 library, so a Luggage with a FIDO2 slot does not open with it, and it says that the
    Luggage file does not exist. Nothing is wrong with your Luggage: use the package, or a later program.

**Check the download** against `SHA256SUMS`, which is next to it:

```console
$ sha256sum --ignore-missing -c SHA256SUMS          # Linux
$ shasum -a 256 --ignore-missing -c SHA256SUMS      # macOS
```

On Windows, compare what `Get-FileHash <file>` prints with the line for that file.

=== "Linux"

    Make the file executable, then put the command after its name:

    ```console
    $ chmod +x cryptoluggage-*-x86_64.AppImage
    $ ./cryptoluggage-*-x86_64.AppImage info --quiet
    $ ./cryptoluggage-*-x86_64.AppImage gui setup
    ```

    If your system lacks FUSE, add `--appimage-extract-and-run` before the command.

=== "Windows"

    Extract the zip into a folder of its own and keep its files together. In a terminal in that folder:

    ```console
    > .\cl.exe info --quiet
    > .\cl.exe gui setup
    ```

    `clw.exe` is the same program without a console window, used by `cl tray install`. The program is not signed, so
    Windows SmartScreen warns the first time: *More info*, then *Run anyway*.

=== "macOS"

    ```console
    $ tar -xzf cryptoluggage-*-macos-arm64.tar.gz
    $ xattr -dr com.apple.quarantine cl
    $ ./cl/cl info --quiet
    ```

    The program is not signed or notarized by Apple, so macOS blocks a downloaded copy until the `xattr` line removes its
    quarantine mark. There is no program for Intel Macs: use the package.

To upgrade, download the new file: there is no updater, and your Luggages are not touched.

!!! warning "Limitations of the prebuilt programs"
    - **No tray icon** (`cl tray`) on Linux and macOS. `cl gui` itself is included.
    - **No TPM setup from them.** The broker needs `tpm2-tools` and a service installed as root: install and update it
      with the package. The AppImage finds a broker already installed on the machine; using a TPM keyslot through it is
      **untested**.
    - **File paths are typed** in the web interface: the native file chooser is left out.
    - **What is checked:** a program is published only after it has, as packaged, created a Luggage, stored and read back
      secrets and files, checked, compacted and backed it up, refused a wrong passphrase, and loaded its security-key
      support. **Not checked:** `cl gui`, and a real security key, except by hand with the Linux AppImage.

To build one yourself: `make appimage` (Linux, with podman or docker), `container/windows/build.ps1` (on Windows) or
`sh container/macos/build.sh` (on a Mac).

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
