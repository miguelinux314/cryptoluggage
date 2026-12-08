# Web interface

!!! os "Tested on Linux only"
    The web interface is developed and tested on Linux only. For Windows the code exists (its set-up, its place under
    `%LOCALAPPDATA%` and the process handling) but has not been run there. macOS has not been tried. The tray icon and the
    background service are [Linux (D-Bus, systemd) and, untested, Windows](#tray-icon-and-background-service). See
    [Operating systems](platforms.md).

`cl gui [<luggage_path>]` starts a small web server inside the `cl` process and opens your browser at
`http://localhost:10099/`. Nothing else is installed: only Python and cryptoluggage. `--no-browser` only prints the address.
Ctrl+C stops it and closes everything. The server also stops after 30 minutes without use (`--no-idle-exit`, which the
[background service](#tray-icon-and-background-service) uses, keeps it running).

## What it listens on

- Only the two loopback addresses, `127.0.0.1` and `::1` (the browser opens `localhost`, which can mean either), only port **10099**. If the port is taken on either, `cl gui` says so in one line and exits; it never picks another. On a machine without an IPv6 loopback it listens on `127.0.0.1` alone.
- A request is refused unless its `Host` is exactly `127.0.0.1:10099` or `localhost:10099`, and a POST also carries
  that same origin in `Origin`. No CORS headers are ever sent, so other web pages cannot talk to it.
- Strict content-security policy, no framing, no caching, no referrer. Only a fixed list of packaged files is served.

## Setting it up

The page itself is protected by the **web UI luggage** (file `0600`, directory `0700`). It holds the page's own data:
the list of recent luggages (path, pinned, last used) and its settings, no secrets.

It has **one place**: `.config/cryptoluggage/webui.lug` in your account's home directory, the one the system's account
database gives, normally `~/.config/cryptoluggage/webui.lug`. No environment variable moves it, `HOME` and
`XDG_CONFIG_HOME` included, so `cl gui`, its background service, `cl gui setup` and `cl gui reset` always mean the same
file. This machine's records about that luggage (its [rollback record](../security/rollback.md) and, with a TPM, the
keyslot's local secret) are kept in the same directory. If you had set up the GUI somewhere else (with
`XDG_CONFIG_HOME` pointing there), that set-up is no longer used; it is left where it is.

It is **set up in a terminal only**. The web server never creates or replaces it, so nobody who merely reaches its port
can choose how it opens. The first `cl gui` asks, before it opens the port; so do `cl gui setup` and
`cl tray install`. You choose one of: password, security key (touch, or touch + PIN), TPM (machine or OS), or no
passphrase. An empty password is the same as "no passphrase". The TPM kinds need the typed word `HARDWARE`, "no
passphrase" the typed word `OPEN`; for a security key the touch is the confirmation. A set-up that fails or is
interrupted leaves nothing behind, and an existing set-up is never overwritten. Without a terminal (under a service,
say) `cl gui` prints what to run and exits with status 78.

A page opened while there is no set-up stays locked: it only shows the command to type in a terminal, `cl gui setup`.

```cl-example
$ cl gui setup -h
```

### What a GUI that opens by itself gives away

With **no passphrase** or a **TPM** nothing is typed, and the page opens by itself for whoever asks. That is meant, but
know what it means:

!!! warning
    Anyone who can reach the GUI's port gets in without typing: not just your account, but also **other accounts on the
    same machine** and **sandboxed apps that have network access**. Whoever gets in can **read and overwrite your files**
    as you, and open luggages that need no typing.

The set-up says so and asks for the typed word. If that is more than you want to give away, choose a password or a
security key.

## Unlocking

Until the GUI is unlocked every endpoint except the unlock page answers 401. Wrong attempts are throttled for the whole
server: 1, 2, 4, 8, 16, 30 s between attempts, and 15 min after ten wrong ones in a row. A successful unlock gives
one session (one at a time) with a random token that the page keeps for this tab only and sends in a header, never in
a URL or cookie. It ends after 5 minutes without use, or with **Lock GUI**, and closes every open luggage.

## Starting over

Resetting deletes only the GUI's own set-up (recent luggages, pins, settings). Your luggages and their keys are not
affected.

- **While the GUI is unlocked**, **Reset GUI** deletes the set-up and ends the session. The server accepts this only from
  the unlocked page. Then set it up again in a terminal with `cl gui setup`.
- **While it is locked** (a forgotten passphrase, a lost key), the server resets nothing for anybody. Being able to type
  in a terminal on the machine is what shows that it is you: **Reset GUI** is a link that shows the command to **type**
  there, `cl gui reset`. The page copies nothing: do not paste into your terminal what a web page gives you. If plain
  `cl` may not be found (cryptoluggage installed in a virtual environment), the page also shows the program's full name
  to type instead. Answer the questions, then reload the page. A running `cl gui` or the background service uses the new
  set-up at once: no restart, and nothing of the old one (a session, the waiting time after wrong attempts) carries over.

```cl-example
$ cl gui reset -h
```

You can type `cl gui reset` from **any directory and any terminal** of your user, also one whose `XDG_CONFIG_HOME`,
`HOME` or virtual environment differ from the server's. You give no path and set no variable: the set-up has its
[one place](#setting-it-up).

- It needs a terminal, shows the **exact path** of what it is about to remove, and asks for the word `RESET`.
- The old set-up is removed **only once the new one is ready**. If you cancel, or the new one cannot be made, the old one
  is still in place, and the command says so.
- It removes only a regular file of yours that reads as a luggage. A symbolic link, or a file too damaged to read as a
  luggage, is left alone: if it is your broken set-up, move it away yourself, then run `cl gui setup`.

## Passkeys

The page can use a WebAuthn **passkey** (a security key, this device's authenticator, or a synced passkey) as a keyslot:
in the Keys tab ("Add key", "passkey") and to unlock any luggage ("Use passkey"). The terminal set-up of the GUI cannot
create a passkey in the browser, so it does not offer one; a web UI luggage that already has a passkey keyslot still
unlocks with it.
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

## Several open luggages

You can have several luggages open at once. The name at the **bottom left** is a button with a small triangle. It opens
the list of open luggages above it:

- **Click a name** to switch to it. The one on screen is marked. Each entry shows the file's folder too.
- **The padlock** next to a name locks that luggage only; the others stay open. If it was the one on screen, the one you
  looked at before takes its place, or you get the front page if none is left.
- **Open or create a luggage...** takes you to the front page. Nothing is closed; the same button there (for example
  "2 open luggages") brings you back.

::gui-shot gui-multi-list.png::

::gui-shot gui-multi-front.png::

**Lock GUI** locks all of them and the GUI. So do 5 minutes without use, reloading the page, resetting the GUI and
stopping `cl gui`. With the page left idle inside a luggage, all open luggages are locked.

If you have unsaved changes, switching or locking asks before discarding them. When you leave a luggage, what it showed is
removed from the page and any question it was asking (a security key's PIN too) is cancelled. Something you had already
started, such as an import, goes on in that luggage; if it fails, you are told when you return to it.

Opening a file that is already open, also through a link to it, just shows it. A **copy** of an open luggage (a backup,
say) cannot be opened beside the original: lock the original first. This keeps the machine's protection against
[rolled-back files](../security/rollback.md) working. While one luggage waits for a security key or the TPM, another cannot
start using it.

## Tray icon and background service

!!! os "Linux only"
    On Linux the tray icon is a D-Bus StatusNotifierItem and the background service a systemd user service (tested). On
    Windows the icon comes from `pystray` (`pip install cryptoluggage[tray]`) and `cl tray install` adds `cl gui` to your
    login programs: written, never run on Windows. Without them `cl gui` still runs from a terminal. See
    [Operating systems](platforms.md).

`cl gui` shows a padlock in the system tray (a StatusNotifierItem: KDE Plasma, or GNOME with the AppIndicator extension):
green while the GUI is closed (locked, no session) and orange while it is open (unlocked). A click opens a new browser tab on
`http://localhost:10099/`. A right click shows **Open**, **Lock GUI** and **Exit**. **Lock GUI** ends the session at once and closes the luggages it holds: use it when you closed the tab
without locking (a closed tab does not lock; a new tab is refused until the session is locked or expires). **Exit** stops every `cl gui` of your user, which
closes the luggages they hold, so that `cl` can open them again; one that does not stop in time is killed, and text you
had not saved in a page is lost. With the background service below, a new, locked GUI starts a couple of seconds later.
Other `cl` commands, such as an open prompt in a terminal, are not touched. The icon is drawn by a small helper process that `cl gui` starts, feeds, and starts again if it
stops; it needs `python3-gi` and `librsvg` for `/usr/bin/python3` and quits when `cl gui` does. Without them (or without
a tray) there is just no icon, and `cl gui` runs as before. `--no-tray`, or the environment variable
`CRYPTOLUGGAGE_NO_TRAY`, turns it off.

To have `cl gui` and its icon always there, install it as a **systemd user service** (no `sudo`; it is refused as root):

```
$ cl tray install
```

It first sets up the GUI if there is no set-up yet (asking in the terminal); an existing one is kept as it is, and you are
asked to unlock it once to check that it works. (One that opens with a passkey only cannot be checked in a terminal, and
the command says so.) Then it writes `~/.config/systemd/user/cryptoluggage-gui.service`, enables it and starts it. If
anything fails, or you press Ctrl+C, it undoes what it did and nothing else. Running it again updates the unit and
restarts the service, which ends an open GUI session. It tells you if there is no systemd user session (it then does
nothing), no graphical session, or no tray support.

The service runs the `cl` you installed it with (`cl gui --no-browser --no-idle-exit`). It does not stop after 30 idle
minutes, so the icon stays; sessions still end after 5 idle minutes. It starts with your graphical session
(`graphical-session.target`), so the icon is back after you log out and in again; a desktop that never activates that
target does not start it. It is restarted whenever it exits, except when the GUI has no set-up: after setting it up
again, start it with `systemctl --user start cryptoluggage-gui.service` if it is not running.

`cl tray uninstall` stops, disables and removes the service. The GUI's set-up is kept. Both commands take
`--print-only`, which shows what would be written and run and changes nothing.

```cl-example
$ cl tray
```

```cl-example
$ cl gui -h
```
