# Web interface

`cl gui [<luggage_path>]` starts a small web server inside the `cl` process and opens your browser at
`http://localhost:10099/`. Nothing else is installed: only Python and cryptoluggage. `--no-browser` only prints the address.
Ctrl+C stops it and closes everything. The server also stops after 30 minutes without use.

## What it listens on

- Only the two loopback addresses, `127.0.0.1` and `::1` (the browser opens `localhost`, which can mean either), only port **10099**. If the port is taken on either, `cl gui` says so in one line and exits; it never picks another. On a machine without an IPv6 loopback it listens on `127.0.0.1` alone.
- A request is refused unless its `Host` is exactly `127.0.0.1:10099` or `localhost:10099`, and a POST also carries
  that same origin in `Origin`. No CORS headers are ever sent, so other web pages cannot talk to it.
- Strict content-security policy, no framing, no caching, no referrer. Only a fixed list of packaged files is served.

## Unlocking

The page itself is protected by the **web UI luggage**, `~/.config/cryptoluggage/webui.lug` (file `0600`, directory
`0700`, never overwritten). It holds the list of recent luggages (path, pinned, last used) and no secrets. On first run
you choose how it opens: password, security key (touch or touch + PIN) or TPM, the same kinds as `cl create`, a passkey
(see below), or no passphrase.

Until it is unlocked every endpoint except the unlock page answers 401. Wrong attempts are throttled for the whole
server: 1, 2, 4, 8, 16, 30 s between attempts, and 15 min after ten wrong ones in a row. A successful unlock gives
one session (one at a time) with a random token that the page keeps for this tab only and sends in a header, never in
a URL or cookie. It ends after 5 minutes without use, or with **Lock**, and closes the open luggage.

## Passkeys

The page can use a WebAuthn **passkey** (a security key, this device's authenticator, or a synced passkey) as a keyslot:
in the Keys tab ("Add key", "passkey"), to unlock any luggage ("Use passkey"), and to unlock the web UI luggage.
It needs the page to be open as `http://localhost:10099/` (a passkey belongs to a domain, not an IP address): `cl gui` opens
that address, and says so if you opened another. The server receives the 32-byte PRF output over the loopback connection, uses it
once, and never logs it. See [Keyslots](keyslots.md#passkeys-webauthn) for what each kind of passkey can and cannot do.

## Using it

After unlocking you see the recent luggages (pinned first, pin and forget buttons), the `*.lug` files found under the
directory where `cl gui` was started, and a field for any path. Opening one asks for its passphrase, key or TPM as
`cl open` does. Four tabs: Secrets, Files, Keys, Utilities, with the same rules as the command line (a secret
rename never overwrites, extraction never overwrites unless you confirm, files are written `0600`, nothing is
written to temporary files for previews). Disk paths are typed, because a browser cannot name a file on the machine.
Copying a password clears the clipboard after 20 s when the browser allows it. As on the command line, an open
luggage allows key changes without re-authentication: the Keys tab adds and removes keyslots and changes the
passphrase without asking for the current one (see [Keyslots](keyslots.md)).

## Tray icon and background service

`cl gui` shows a padlock in the system tray (a StatusNotifierItem: KDE Plasma, or GNOME with the AppIndicator extension):
green while the GUI is closed (locked, no session) and orange while it is open (unlocked). A click opens a new browser tab on
`http://localhost:10099/`. The icon is drawn by a small helper process that `cl gui` starts and feeds; it needs `python3-gi`
and `librsvg` for `/usr/bin/python3` and quits when `cl gui` does. Without them (or without a tray) there is just no icon, and
`cl gui` runs as before. `--no-tray`, or the environment variable `CRYPTOLUGGAGE_NO_TRAY`, turns it off.

To have `cl gui` always running, started at login and again whenever it exits, install the user service (no `sudo`):

```
$ sh systemd/install.sh
```

It writes `~/.config/systemd/user/cryptoluggage-gui.service` (running `cl gui --no-browser`, `Restart=always`) and enables it.
Remove it with `systemctl --user disable --now cryptoluggage-gui.service`.

```cl-example
$ cl gui -h
```
