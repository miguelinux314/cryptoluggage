# Web interface design (Option C, 2026-11-05)

Goal: open a Luggage, edit its secrets and browse its files from the browser, with nothing to install beyond Python and
cryptoluggage. **Built:** `cl gui` (cryptoluggage/web.py, static page in cryptoluggage/webui/), over the method layer
`cl serve` (cryptoluggage/serve.py, hidden). The Electron prototype (branch `gui`) and the Tauri plan are dropped.

> **`cl gui [luggage]`** starts an HTTP server in the Python process, bound to the loopback addresses **127.0.0.1 and
> [::1], port 10099** (fixed; if either is busy it prints one line and exits, no fallback port), and opens the default browser at `http://localhost:10099/` (the host name a passkey needs). **`cl serve`** is the same method layer over
> JSON lines on stdin/stdout, kept hidden; the web server calls the same `Server` methods, so there is one implementation.

## 1. Decisions

| Question | Choice | Why |
|---|---|---|
| Shell | **A local web server + the system browser** (Option C) | No npm, no Electron/Tauri, no packaging; the user's own browser; stdlib `http.server` only. |
| Crypto and hardware | The existing Python library, unchanged | FIDO2, TPM, keyslots, format 2 and the rollback record stay in one place. |
| Frontend | Plain JavaScript (no framework, no `innerHTML`), four screens | Tiny dependency surface; strict CSP possible. |
| Link | `fetch` to `/api/<method>` with JSON; prompts as long-polled events | Same method names as the protocol below. |
| Gate | A **web UI luggage** unlocks the page | A vault page reachable by any local program or web page must not be open by default. |
| Set-up and reset | **The terminal only** sets the web UI luggage up; the server resets it only for the unlocked session (owner, 2026-11-28) | Whoever reaches the port is not thereby the owner; whoever can write to the disk is, for this purpose. No separate set-up code. |
| A GUI that opens by itself (no passphrase, TPM) | **Kept automatic for everyone who can reach the port, with a plain warning** (owner, 2026-11-28) | See rule 4. No launch secret. |

## 2. Architecture

```
browser tab  <-- HTTP, localhost:10099 -->  ThreadingHTTPServer  -->  App (gate, throttle, session)
                                                                        |-- web UI Backend (worker thread, webui.lug)
                                                                        `-- session
                                                                              |-- lobby Backend (what needs no luggage)
                                                                              |-- id 1 -> Backend (worker thread, a Luggage)
                                                                              |-- id 2 -> Backend (worker thread, a Luggage)
                                                                              `-- opening Backend (at most one)
```

- Each `Backend` is a `serve.Server` with its own worker thread (sqlite connections are thread-bound); a request becomes one
  method call and its reply. Prompts (touch, PIN, passphrase) are events in a numbered ring (`GET /api/events?after=N&wait=S`,
  `GET /api/gate/events` before unlock) and are answered with `luggage.provide` (`/api/gate/provide` before unlock).
- **Several luggages** (section 2.1): a session holds any number of them, each in a `Backend` of its own.
- **Web UI luggage**: `~/.config/cryptoluggage/webui.lug` (`$XDG_CONFIG_HOME` honoured; an older `manager.lug` is
  renamed to it), file `0600` in a `0700` directory. It holds the page's own data only: `recents`, a JSON list of
  `{path, pinned, last_used, empty}`, and `settings`.
- **Set-up** (`cryptoluggage/gui_setup.py`): only in a terminal, by `cl gui setup`, by a `cl gui` that finds no web UI
  luggage (before it opens the port) and by `cl tray install`. **No request to the server creates or replaces the file.**
  Kinds: password, fido2-nopin, fido2-pin, tpm-machine, tpm-os, none (an empty passphrase, also what an empty password
  means); typed `OPEN` (none) or `HARDWARE` (TPM), the touch for a security key. A browser passkey cannot be made in a
  terminal and is not offered; existing passkey web UI luggages unlock as before. The file is built as a draft in a
  private directory and published with a hard link, which cannot replace anything, so the server never sees a half-made
  one; a failure or interrupt removes the draft and the machine's local records of it, and nothing else. Never created
  in a directory of another user. Without a terminal, `cl gui` exits with status 78 (`EXIT_NO_GUI`).
- **Changed on disk**: the server tells web UI luggages apart by their public `luggage_id` (re-read only when the file's
  inode, size or times change). When the file is gone or is another one, the session ends, its luggages are closed, and
  the throttle and the memory of the empty passphrase are cleared; a running unlock that succeeds meanwhile gives no
  session (`gui_changed`). So `cl gui reset` (or `rm` + `cl gui setup`) takes effect in a running server.
- **Endpoints**: public (before unlock): the eight static files of `STATIC_FILES` (page, four scripts and style sheet,
  favicon, the two pdf.js files), `GET /api/gate/state` and `GET /api/gate/events`, and `POST /api/gate/unlock`,
  `try_empty`, `auto` and `provide` (all under `/api/gate/`). Everything else needs the
  session token (`Authorization: Bearer ...`) and is 401 without it: `POST /api/gate/reset`, `POST /api/<method>` for
  every method below, plus `session.lock`, `session.state`, `session.fresh`, `browser.list` (recents and the `*.lug`
  found under the working directory, bounded, no symlink escapes), `recents.add`, `recents.pin`, `recents.delete`,
  `settings.get`, `settings.set`, `disk.read_text` (regular files only), `disk.write_text` (0600, no overwrite unless
  asked), `disk.choose_file`, `disk.choose_files`, `disk.choose_folder`, `disk.stat_paths` and `disk.check_new`.
- **`gate/state`** is `locked` or `no_gui`. It carries no command and no path of the GUI. Its one addition for set-up
  and reset is `program`, present only when plain `cl` is likely not found in the user's terminal: the shell words to
  type instead (the `cl` script the server was started with, else `<python> -P -m cryptoluggage`), computed once at
  start, `~/` for the account's home directory. The server cannot see the user's `PATH`, so "plain `cl` works" means
  that `cl` found in `~/.local/bin`, `/usr/local/bin`, `/usr/bin` or `/bin` is that very file.
- **The page puts no command on the clipboard.** `cl gui reset` (locked screen) and `cl gui setup` (no set-up) are
  constants of the page, shown as text to type. A page served by another program on the port cannot be stopped from
  showing something else, but the user then types what he reads instead of pasting what he cannot check.
- **Where the GUI is** (`cryptoluggage/gui_record.py`): the GUI's place follows `XDG_CONFIG_HOME` / `HOME`, which a
  service and a terminal need not share. So one record per user, `<home>/.config/cryptoluggage/gui-location.json`, with
  `<home>` from the **password database** (no environment variable moves it): `{"version": 1, "webui_path",
  "anchor_dir", "luggage_id"}`, `0600`, written atomically, only when it changes. `anchor_dir` is the writer's
  `CRYPTOLUGGAGE_ANCHOR_DIR` (normally null). Written by: a `cl gui` once it has its port, and again whenever its
  `gate/state` is asked (so the server whose page is on screen is the one on record); `cl gui setup` and `cl gui reset`
  after success. A `cl gui` without a port yet (first-run set-up, or exit 78 with no terminal) writes it only if no
  record names another file that exists. It is read only if it is a regular file of the user, not writable by others,
  and names an absolute, printable `<dir>/cryptoluggage/webui.lug`. It is a hint, never an authority.
- **`cl gui reset`** (`gui_setup.reset_main`) needs a terminal for input and output. The places considered are the
  record's and this shell's default (without a usable record also the account's default); `--config-home` names the only
  one. One is used without asking when both agree, or when the record's file is the recorded one and the shell's default
  does not exist. Otherwise (two set-ups, a record whose file is missing or replaced, an unusable record) the full paths
  are listed and the user picks one. It then shows the exact path (and where it really leads when a directory is a
  link) and asks for `RESET`. Only a regular file (not a symbolic link) of this user, in a directory of this user, that
  reads as a luggage is removed; anything else is left, with a note to move it by hand. A GUI luggage cannot be told from
  another luggage without unlocking it: what makes it one is its place. A `-journal`, `-wal` or `-shm` beside it stops
  the reset. Order: the new luggage is made as a draft and proven to open; the old file is moved into the private draft
  directory; what was moved is checked again (inode and `luggage_id`); the draft is published with a hard link, which
  cannot replace anything; only then is the old one deleted. Any failure or interrupt before that puts the old one back
  the same way (never over anything); if that is impossible it stays in the draft directory and its path is printed.
  Ctrl+C, SIGTERM and SIGHUP do not cut that roll-back short (a SIGTERM or SIGHUP takes effect after it). A reset
  that is killed (SIGKILL) can leave the old one in its `.gui-setup-*/previous-webui.lug`: `cl gui setup` and
  `cl gui reset` look for one in the directory of every place considered and print its path; they never move or delete
  it. The
  set-up runs with `XDG_CONFIG_HOME` of the chosen place (and the record's `anchor_dir`), so the machine's records about
  the new luggage, the TPM keyslot's among them, are where that server looks.
- `cl gui setup` finds the place the same way; if a set-up is there it says so and suggests `cl gui reset`.
- **`gate/reset`** (`{"confirm": true}`) deletes the web UI luggage and ends the session. It needs the current session
  token, checked again once no new session can start; without it nothing changes.
- **`gate/unlock`** takes exactly one of: a `passphrase`; a `passkey` `{credential_id, prf}`; `"method": "fido2"` (with
  an optional `pin`); or `"method": "tpm"`. A `method` that does not match what is sent, and a request naming none of
  these, are `bad_params`. The gate opens with `allow_prompt: false`: it never asks for a passphrase through events.

### 2.1 Several open luggages: how a request is bound to one

- **The server has no "current luggage".** A successful `luggage.open` / `luggage.create` gives the luggage an id
  (`secrets.token_urlsafe(16)`, never reused) and returns it as `luggage`. Every method of `cryptoluggage/serve.py` acts
  on one open luggage and **must carry that id**, except the two that open one (`OPEN_METHODS`) and those listed in
  `NO_LUGGAGE_METHODS` (`app.version`, `luggage.info`, `luggage.strength`, `luggage.create_warning`, `secrets.generate`,
  `keys.warning`), which refuse it. A method added later is bound to a luggage unless it is listed. No id: `bad_params`,
  also when only one is open. Unknown, closed or from an earlier session: `unknown_luggage` (404). It is never answered
  with 401, which means the whole session is gone. The web layer takes `luggage` (and `tag`) out of the parameters, so the
  method layer, and `cl serve`, never see them.
- **One worker per luggage.** A slow request of one blocks no other. Requests of one luggage run in order. Locking one
  tells its worker to end: what was already queued runs first, in that luggage; later requests get `unknown_luggage`; the
  reply waits up to 60 s for the file to be released and says `closed: false` if it is still busy. A new open of that
  file waits for it.
- **Lock all**: `session.lock`, idle expiry, a new session, `gate/reset`, a web UI luggage changed on disk and the
  server's shutdown end every worker of the session (all are told first, then joined with one shared deadline), the one
  still opening included; whatever an open achieves afterwards is discarded. `session.fresh` ends every luggage and the
  open in progress, and keeps the session.
- `luggage.info` for a file that is open answers `{name, open_luggage}` without reading it: closing any descriptor of a
  file drops the process's POSIX locks on it, which SQLite takes, and the file's own worker may be writing.
- **Files a worker holds** (`open_luggage`, 409): no request reads or writes, on any thread, a file held by an open,
  opening, or closing worker, nor the GUI's own luggage; writing also covers their SQLite side files. The disk paths a
  request names (and every file of a folder to import) are looked at before it starts, and again around each actual read
  or write (`Server.disk_guard`). While a worker runs a request, opens or closes, the file now at its luggage's path
  counts as held too (compaction puts a new one there). An open claims its path under the same lock, after waiting up to
  5 s for a read or write of that file (`busy`). While any luggage is open, a file whose public id cannot be read is
  not opened (`busy`). The gate state looks at the GUI's own luggage through SQLite only (no fingerprint of the file),
  because its worker may have it open.
- **Opening what is open**: a path whose file is the very file one of the workers holds (device and inode of the locked
  descriptor, looked at again after every request, because compaction puts a new file at the path) returns that id with
  `already_open: true` and tries no secret. Another file with the same `luggage_id` (a copy) is `copy_open`, checked
  before the open (public id) and again after it. Two copies open at once would share one rollback record, and closing
  the older one last would lower it silently. Another file put at an open luggage's path is a different file.
- **Prompts**: events carry `luggage` (also while it is still opening), the request's `tag` and, for a PIN or passphrase,
  `prompt`, a random id. `luggage.provide` goes to the worker `luggage` names and an answer must repeat `prompt`, so a PIN
  typed for one question cannot answer another. `luggage.provide` with the opening luggage's id is the only request that
  reaches a luggage before it is open.
- **What is shared between luggages**: one `open` / `create` at a time (a later one cancels the earlier one's pending
  prompt, as at the gate, and is `busy` if that does not free it within 5 s); one operation that may use a security key
  or the TPM at a time in the session (`busy`, not queued), so the PIN-retry gate cannot be passed twice on one count;
  the event ring. The library's per-luggage local state is keyed by `luggage_id`, which no two open ones share.
  `os.umask`, which is per process, is only changed by the terminal set-up, before the server listens.
- **Threads**: only an authenticated session creates workers: one per open luggage, one for the lobby, at most one
  opening; a failed open ends its own. There is **no limit on the number of open luggages**.
- **In the page** (`app.js`): everything a luggage's screen does goes through a *view* made for that one id
  (`makeView`): `view.call` adds the id, and once the view is left it sends nothing, hands no reply or error to the old
  code, opens no dialog and writes no note. Leaving a screen (`leaveScreen`) cancels its questions and prompts, empties
  its fields, drops previews, object URLs and the PDF document, and renumbers the screen; whatever was waiting for the
  server checks that number before it draws. A change that fails after its view was left is kept with that luggage and
  shown when the user is back. An open that succeeds after the user left its screen is locked again. The events a screen
  shows are those with its own `tag`; a prompt for a screen this tab has left is cancelled, another tab's is ignored.

### Protocol

Over JSON lines (`cl serve`) a request is `{"id": 7, "method": "secrets.list", "params": {...}}`; reply `{"id": 7, "ok": true, "result": ...}` or `{"id": 7, "ok": false, "error": {"code": "wrong_passphrase", "message": "..."}}`. Events have no id: `{"event": "touch", "text": "Touch your security key to unlock."}`. Over HTTP the body is the `params` object and the reply is `{"ok": true, "result": ...}` or `{"ok": false, "error": {...}}` with status 200 / 400 (404 not found, 409 exists or busy, 429 throttled, 401 unauthorized).

| Method | Params | Result / notes |
|---|---|---|
| `luggage.info` | `path` | public info only (no passphrase): format, keyslot kinds, **uv hints** (to pick PIN vs touch UI) |
| `luggage.create` | `path`, `kind`: `password` \| `fido2-nopin` \| `fido2-pin` \| `tpm-machine` \| `tpm-os` \| `none` \| `passkey`, `passphrase?`, `confirm?`, `pin?`, `passkey?` | reuses the hardware-only create flow; emits `touch` / `pin_required` events; refuses an existing path |
| `luggage.open` | `path`, `passphrase?`, `passkey?`, `only?` (`tpm` \| `fido2`), `pin?`, `accept_rollback?`, `allow_prompt?` | tries the keyslots in the library's usual order (or only what was given); emits `touch`, `pin_required`, `passphrase_required` (not with `allow_prompt: false`); result `{secrets: n, files: n}` |
| `luggage.provide` | `kind`: `pin` \| `passphrase`, `value` | answers a `*_required` event (below). Over HTTP also `luggage` and `prompt` (2.1; the gate's takes an optional `prompt`) |
| `luggage.close` | | zeroes keys, closes the file; the process stays up. Over HTTP: that one luggage |
| `secrets.list` | | `[{index, name}]` sorted, names only |
| `secrets.get` | `name` | text |
| `secrets.set` | `name`, `text` | create or replace |
| `secrets.rename` | `name`, `new_name` | never overwrites (`secret mv` semantics) |
| `secrets.delete` | `name` | |
| `secrets.generate` | `kind` (the Ctrl+G list) | a generated password, to insert in the editor |
| `files.tree` | | the whole tree: `[{path, type: dir\|file, size}]` (names and sizes, no content) |
| `files.import` | `disk_path`, `virtual_path` | file or folder from disk (the CLI's `file import`) |
| `files.extract` | `virtual_path`, `disk_path`, `overwrite?` | to a path the user chose in a save dialog; 0600, never overwrites unless asked |
| `files.mkdir`, `files.move`, `files.delete` | paths | `files.delete` of a folder reports how many entries go |
| `files.view` | `virtual_path` | text up to 256 KiB, else `{binary: true, size}` (preview only; no temp files) |
| `keys.list` | | the `key list` rows (slot id, kind, created, device, difficulty), plus the same public facts `cl info` prints for the file (format, KDF, keyslot counts and uv hints, rollback status) |
| `keys.add` | `kind` (the `key add` kinds), `passphrase?` | emits `touch` / `pin_required` events like `luggage.open`; the slot's confirmations are the CLI's |
| `keys.remove` | `slot_id` | refuses the last slot and asks the GUI to confirm; the library's own checks apply |
| `keys.change_passphrase` | `new`, `slot_id?`, `allow_empty?` | the current passphrase is not asked for (an open luggage allows key changes without re-authentication). The library picks the slot: the one that unlocked the session if it is a passphrase slot, else the only one; a `slot_id` naming another is refused (`keyslot_error`) |
| `sign.sign` | `virtual_path` or `disk_path` | the JSON record of `cl sign` (ML-DSA-87) |
| `sign.verify` | `disk_path`, `record`, `public_key?` | boolean plus reason |
| `sign.export_identity` | `disk_path` | writes the public key file |
| `rollback.check` | | the verdict of `cl info --check` (ok, unknown, invalid) and the record's generation |
| `app.version` | | library and protocol versions |

Prompts that need the user (touch, PIN, passphrase retry) are **events and answers through `luggage.provide`**, so the server never reads a terminal. The CLI's `CliFido2Interaction` already separates "announce" from "ask"; `serve` adds a second implementation that emits events instead of printing.

## 3. Screens

### 3.1 Front page
Clean: the ASCII logo (monospace, centred, the orange of the CLI), two buttons under it, nothing else.

```
              <logo>

     [ Open a Luggage... ]   [ Create a new one... ]

     recent: ~/vault.lug  (optional, off by default)
```

- **Open** -> the file browser (recents pinned first, `*.lug` found under the working directory, a path field) -> `luggage.info` -> an unlock panel that fits the file: passphrase field if a password slot exists; "Touch your key" (and a PIN field only when every FIDO2 slot's hint is `required`) for security keys; the TPM is tried without asking. Several slot kinds show the same panel, trying the library's order (it already prefers the hinted mode, so a PIN Luggage costs one touch). A wrong passphrase or PIN shows an inline error and allows a retry; the PIN retry counter is shown when the key reports it.
- **Create** -> path field -> choose the first slot kind (password with a confirm field and a strength hint, security key without/with PIN, TPM machine/OS) -> the same confirmations as the CLI (typed `HARDWARE` for TPM kinds; the touch confirms a FIDO2 key) -> opens the new Luggage.
- Recents live in the web UI luggage and store only paths, never names of secrets.

### 3.2 Inside a Luggage
A thin top bar: the file name and four tabs, **Secrets**, **Files**, **Keys** and **Utilities**. No settings page.

**Several luggages.** At the bottom left, the name of the luggage on screen is a button with a small triangle. It opens,
upwards, the **open luggages**: each with its file name, its folder and a **padlock button** ("Lock <name>", the rounded
solid padlock of the tray icon) that locks that one only; the one on screen is marked, a click on another switches to
it. The last entry, **Open or create a luggage...**, goes to the front page and closes nothing; the front page shows the
same control ("2 open luggages") while any is open. Escape or a click outside closes the list. When two open luggages
have the same file name, the control and the padlock's name include the folder. **Lock GUI** locks everything. After
locking the luggage on screen, the one shown before it takes its place, or the front page if none is left. Switching,
locking the one on screen, going to the front page and Lock GUI ask first when there are unsaved edits (the same
question as when changing tabs); locking another one asks nothing. A luggage comes back on its information view.

**Secrets tab**
- Search box on top (filters by name as you type, case-insensitive; same glob rule as `sls` if `*?[` is typed).
- Left: the list, `[n] name` style, with `/` delimiters aligned like `sls`. `+ New` button on the list header.
- Right: clicking a name loads its text in an editable monospace area. Buttons: **Save** (the commit), **Revert**, **Rename**, **Delete** (asks to confirm), **Generate...** (the four password kinds; the result is inserted at the cursor) and **Copy** (copies the selected text or the value after the cursor's `pass:` line; the clipboard is cleared after 20 s).
- The text is fetched only when selected and dropped from memory when another secret is chosen or the Luggage is locked. Unsaved changes prompt before leaving.

**Files tab**
- Search box on top (name filter; matching nodes are shown with their folders expanded).
- A tree of the virtual filesystem: folders expandable, files with size. Folder and file icons, nothing else.
- Context menu / toolbar: **Import files...** and **Import folder...** (insertion: a typed path on the server machine; a browser cannot name dropped files), **Extract...** (a typed path), **New folder**, **Rename / Move** (also drag within the tree), **Delete** (confirm, shows the count for folders).
- Double-click opens a preview for text files (read-only) or "binary, N bytes - extract?".
- Long imports show a progress bar and a Cancel (the library already rolls back a cancelled directory import).

**Keys tab**
- A table of the keyslots with the same columns as `key list` and, above it, the box `cl info` prints for the file (format, KDF, the public keyslot summary, rollback status), so what an outsider can see and what you see after unlocking sit together.
- **Add key...** (password, security key without PIN or with PIN, TPM machine / OS / session): the CLI's wording and confirmations, with the touch and PIN prompts as dialogs. **Remove** (confirm; the last slot cannot be removed), **Change passphrase** (the new one, twice; the current one is not asked for), and **Identify** (touch a connected key and mark the slot it opens). As in the CLI, an open luggage allows key changes without re-authentication.

**Utilities tab**
- **Signature**: sign a file (from disk or inside the Luggage) and save the record; verify a file against a record and a public key or the Luggage; export the public identity.
- **Rollback check**: run the check, show ok / unknown / invalid with the explanation the CLI gives, and the local record's generation.

## 3.3 The user service (`cl tray`)

`cl tray install` / `uninstall` (`cryptoluggage/tray_service.py`; the unit text is part of the package) manage a systemd
**user** unit, `cryptoluggage-gui.service`; refused as root. It runs the `cl` in use as
`cl gui --no-browser --no-idle-exit`, with `XDG_CONFIG_HOME` set to the installing shell's configuration home, and is
`PartOf` / `WantedBy` `graphical-session.target`, `Restart=always`, `RestartPreventExitStatus=78` (no set-up: no loop).
`--no-idle-exit` keeps the process, and so the tray icon, alive; sessions expire as ever.

Install: set up the web UI luggage, or check that the existing one opens (never made again; a passkey-only one cannot be
checked in a terminal and is reported as such), **before** the unit is enabled or started; then write, `daemon-reload`,
`enable`, `restart`, and require the service to stay `active/running` for 4 s. Any failure or interrupt (SIGINT,
SIGTERM, SIGHUP) undoes what this run did and only that: a web UI luggage it made, the unit (or the earlier unit comes
back, with its earlier enabled and active state). A unit not written by this command (or by the former
`systemd/install.sh`), a link or a masked unit is neither replaced nor removed. Uninstall: `disable --now`, remove the
unit, keep the web UI luggage. Both have `--print-only`.

## 4. Security rules

1. **Binding**: the two loopback addresses only (`127.0.0.1` and `[::1]`), port 10099 only. Both are held while the
   server runs: the browser is sent to the name `localhost`, which can mean either, so a free `[::1]` would let another
   local program be shown as this page. If either is taken the server does not start; only a machine without an IPv6
   loopback runs on `127.0.0.1` alone. Nothing here protects the port while `cl gui` is not running. `Host` must be exactly `127.0.0.1:10099` or `localhost:10099` (against DNS rebinding); a POST must carry `Origin` equal to the server's own origin; JSON content type on POSTs; body at most 4 MiB. No CORS headers, ever.
2. **Headers**: `Content-Security-Policy: default-src 'self'; ...` (no inline script, no remote content, no frames: `frame-src 'none'`, `frame-ancestors 'none'`; `worker-src 'self'` for pdf.js), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.
3. **Static files**: a fixed allowlist (`STATIC_FILES` in `web.py`, eight paths); no directory listing, no path joined from the request.
4. **Gate**: until the web UI luggage is unlocked every other endpoint is 401. Unlock attempts are throttled server-wide (not per client value): the k-th consecutive wrong attempt delays the next by min(2^(k-1), 30) s; the 10th starts a 15 min lockout (doubling per further lockout, at most 1 h). A throttled attempt is not even tried. What is sent decides what is tried, and every wrong passphrase, passkey or security-key attempt counts; only the TPM button and attempts that tested nothing (no key, no touch in time, PIN withheld) do not. The clock is injectable for tests.
   **A web UI luggage that opens by itself** (no passphrase, or a TPM keyslot) is opened by `gate/auto` and
   `gate/try_empty` for any client, so **anyone who can reach the port gets in without typing: also other accounts on the
   machine and sandboxed applications with network access. A session reads and overwrites the user's files and opens
   luggages that need no typing.** This is a decision (finding F6), and the set-up warning says it in these words
   (`gui_setup.AUTOMATIC_ACCESS`).
5. **Session**: one at a time; token from `secrets.token_urlsafe(32)` (256 bits), compared with `hmac.compare_digest`, sent in a header, never a cookie or URL, kept by the page in `sessionStorage` (this tab). It expires after 5 min without a request (the events poll does not count; a request that is still running does, and the time starts again when it ends) and on **Lock GUI**, which closes every open luggage and the web UI luggage and drops the event rings.
6. **No logging of bodies or params**: the server logs `METHOD path status` and method names with ok/error codes, never query strings, bodies or tokens. What the client chose (path, method name) is logged as bounded printable ASCII.
7. Secrets and file content are never written to disk by the page (no temp files for preview; extraction only to the typed path, mode 0600, never overwriting unless confirmed). The editor buffer is cleared on lock, on switching to another luggage and after 5 min idle in the page (which locks every open luggage); clipboard copies are cleared after 20 s (best effort: the browser may refuse).
8. Hardware events show what the touch is for; a PIN is requested only when needed and never remembered. A rejected PIN is not offered again within the operation, and with two or fewer PIN attempts left (or a key that wants to be replugged) no PIN is sent at all (`pin_retries_low`); the page has no way to override that.
9. The server is the **same library**: its rollback record, locking and `check()` behave as in the CLI; the same luggage opened from the CLI at once is refused by the library's lock.
10. **Bounds on clients**: a request has 30 s in all to arrive; at most 64 connections at a time (503 beyond that), of which at most 16 may be public event polls that wait. This bounds threads and memory; it does not stop a local program from keeping the server busy.

11. **New Luggage files replace nothing** (library, so the CLI, `cl serve` and the page alike): `create_new` writes a
    draft in a new private directory next to the target and gives it the name with a hard link (or an exclusively
    created copy where there are no hard links). Anything at the target, a dangling link included, or a leftover sqlite
    side file of it, is refused and left as it is; the clean-up of a failed hardware-only or passkey-only creation
    removes only the file with the new `luggage_id`.

Known limits: any local program running as the same user can read the user's files anyway; a session can write any file
of the user (`disk.write_text`, `files.extract` and `sign.sign`, each replacing only with `overwrite`), the web UI
luggage's path included, although no route creates or replaces that luggage as such; whoever can reach the port can try
the public ways to unlock and can answer or cancel a pending prompt; the page's JavaScript memory cannot be zeroed like a
`bytearray`.

### 4.1 Passkeys

`passkey.js` (`window.PasskeyUI`) runs the WebAuthn ceremonies; the rest of the page only calls `PasskeyUI.enrol()` and `PasskeyUI.getSecret()`.
- **Origin**: relying party id `localhost`, so the page must be served at `http://localhost:<port>/`; the server's Host/Origin checks stay exact.
- **Enrol** (Keys tab, create flow): `navigator.credentials.create` with `prf.eval.first = salt` (32 random bytes, per slot), then
  one assertion for the secret (or the creation result if the browser gives it) and one more as a check. The page sends
  `{credential_id, salt, prf, uv, prf_check, uv_check, attachment}` (base64); the server requires the two outputs to be equal and the two
  user-verification flags to be equal, 32 bytes each, a 32-byte salt, a credential id of 16 to 1023 bytes; else nothing is enrolled.
  No PRF support (`prf.enabled` false and no result) is refused in the page, before anything is sent.
- **Unlock**: the page reads the credential ids, salts and `uv` hints (public) from `luggage.info` / the gate state, calls
  `credentials.get` with `evalByCredential`, and sends `{credential_id, prf}`. A wrong secret or an unknown credential gives the same error
  as a wrong passphrase and feeds the same throttle; a malformed payload is `bad_params` (400) and does not.
- **Kek**: `HKDF-SHA256(ikm = prf, salt = slot salt, info = domain || luggage_id || credential id || slot_id)`, then the usual AES-GCM wrap of the master key.
- **Slot layout**: the credential id, salt and `uv` hint are in the slot's `wrapped_key` as a small JSON container (`"t": "passkey"`), the type and
  attachment in the encrypted label; `params` stays `{}`.

## 5. Security review (2026-11-28)

An independent review of the web interface and the passkey keyslot covered the points this section used to list. What
needed no design decision is fixed (CHANGELOG, v4.0.1, "Security review fixes"; the rules above describe the result):
both loopback addresses, one PIN retry per wrong PIN and the retry gate, the unlock throttle, session expiry and locking,
bounds on stalled clients, the recents value, the log, the CSP and smaller defects.

Decided since:

- **F1** (anyone who reached the port could reset the web UI luggage, set it up again and get a session): reset needs the
  session token, and set-up is possible in a terminal only (section 2).
- **F6** (a GUI that opens by itself gives a session to any local client; the warning understated it): accepted, with a
  warning that says so (rule 4).

**This does not clear the interface for release.** These findings need a decision and are unchanged:

- what a local client that is not the user's browser may still do through the public gate endpoints: try to unlock
  (with a security-key keyslot, offering the plugged-in key a PIN, throttled and behind the retry gate) and answer or
  cancel a pending unlock prompt;
- the port while `cl gui` is not running;
- the passkey relying party `localhost` being shared by every local port, and what the public gate state lists;
- the throttle's state not surviving a restart (the user service no longer restarts the server for being idle);
- the "pause the idle timer" setting;
- no check at browser enrolment that a PIN or biometric changes the passkey's secret;
- whether the page should ever offer to send a PIN to a key that is almost out of attempts.

Not verified: any real security key or TPM through these paths, and browsers other than headless Chromium.
