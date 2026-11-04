# Desktop GUI design (draft, 2026-11-04)

Goal: a small desktop app to open a Luggage, edit its secrets and browse its files. Nothing here is built yet.

> **`cl gui`** is the command you type: it starts the app window (`cl gui [luggage]` opens that file's unlock panel
> directly). Behind it the app starts the background Python process described next.
>
> **`cl serve`** is that background process, a new hidden command (`cl gui` and the app launch it; nobody types it): the Python program the app starts in the background.
> It reads one JSON request per line on its standard input and answers on its standard output, holding one open
> Luggage. It opens no network port, and the window never touches a `.lug` file itself. It is not built yet.

## 1. Decisions

| Question | Choice | Why |
|---|---|---|
| Shell | **Tauri 2** | Small binary, system webview, no bundled Chromium, permissions are explicit. Electron works the same way with a Node child process, but is ~10x larger and ships a whole browser to update. |
| Crypto and hardware | **The existing Python library, unchanged**, run as a **sidecar** process | FIDO2, TPM, keyslots, format 2 and the rollback record already live in Python and are tested. Re-implementing them in Rust or JS would fork the format. |
| Frontend | Plain **TypeScript + Svelte** (or vanilla), no UI kit | Four screens; keep the dependency surface tiny. |
| Link | JSON lines over the sidecar's **stdin/stdout** | No network port, nothing else on the machine can talk to it. |
| Packaging | PyInstaller one-folder build of `cl serve`, shipped as a Tauri sidecar | One installable per OS; users need no Python. |

## 2. Architecture

```
Tauri window (webview)  <-- invoke / events -->  Rust shell  <-- stdin/stdout JSON lines -->  python -m cryptoluggage serve  (started by cl gui)
```

- The Rust side only starts and stops the sidecar, shows native dialogs (open, save, folder) and forwards messages. It never sees a passphrase, a secret or file content other than as opaque pass-through.
- **New CLI command `cl serve`** (hidden from the normal help): reads one JSON request per line, writes one JSON reply per line, plus unsolicited **event** lines. One process holds **one open Luggage** at a time.
- All logic is Python: the GUI is a thin view. Every method below is a few lines over `Luggage` / `Main` code that already exists.

### Protocol

Request `{"id": 7, "method": "secrets.list", "params": {...}}`; reply `{"id": 7, "ok": true, "result": ...}` or `{"id": 7, "ok": false, "error": {"code": "wrong_passphrase", "message": "..."}}`. Events have no id: `{"event": "touch", "text": "Touch your security key to unlock."}`.

| Method | Params | Result / notes |
|---|---|---|
| `luggage.info` | `path` | public info only (no passphrase): format, keyslot kinds, **uv hints** (to pick PIN vs touch UI) |
| `luggage.create` | `path`, `kind`: `password` \| `fido2-nopin` \| `fido2-pin` \| `tpm-machine` \| `tpm-os`, `passphrase?` | reuses the hardware-only create flow; emits `touch` / `pin_required` events; refuses an existing path |
| `luggage.open` | `path`, `passphrase?` | tries the keyslots in the library's usual order; emits `touch`, `pin_required`, `tpm_busy`; result `{secrets: n, files: n}` |
| `luggage.provide` | `kind`: `pin` \| `passphrase`, `value` | answers a `*_required` event (below) |
| `luggage.close` | | zeroes keys, closes the file; the process stays up |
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
| `keys.change_passphrase` | `slot_id`, `old`, `new` | |
| `sign.sign` | `virtual_path` or `disk_path` | the JSON record of `cl sign` (ML-DSA-87) |
| `sign.verify` | `disk_path`, `record`, `public_key?` | boolean plus reason |
| `sign.export_identity` | `disk_path` | writes the public key file |
| `rollback.check` | | the verdict of `cl info --check` (ok, unknown, invalid) and the record's generation |
| `app.version` | | library and sidecar versions |

Prompts that need the user (touch, PIN, passphrase retry) are **events from the sidecar and answers through `luggage.provide`**, so the sidecar never reads a terminal. The CLI's `CliFido2Interaction` already separates "announce" from "ask"; `serve` adds a second implementation that emits events instead of printing.

## 3. Screens

### 3.1 Front page
Clean: the ASCII logo (monospace, centred, the orange of the CLI), two buttons under it, nothing else.

```
              <logo>

     [ Open a Luggage... ]   [ Create a new one... ]

     recent: ~/vault.lug  (optional, off by default)
```

- **Open** -> native file picker (`*.lug`) -> `luggage.info` -> an unlock panel that fits the file: passphrase field if a password slot exists; "Touch your key" (and a PIN field only when every FIDO2 slot's hint is `required`) for security keys; the TPM is tried without asking. Several slot kinds show the same panel, trying the library's order (it already prefers the hinted mode, so a PIN Luggage costs one touch). A wrong passphrase or PIN shows an inline error and allows a retry; the PIN retry counter is shown when the key reports it.
- **Create** -> save-as dialog -> choose the first slot kind (password with a confirm field and a strength hint, security key without/with PIN, TPM machine/OS) -> the same confirmations as the CLI (typed `HARDWARE` for TPM kinds; the touch confirms a FIDO2 key) -> opens the new Luggage.
- "Recent" is **off by default** and stores only paths, never names of secrets.

### 3.2 Inside a Luggage
A thin top bar: the file name, a **Lock** button (closes the Luggage and returns to the front page), and four tabs, **Secrets**, **Files**, **Keys** and **Utilities**. No settings page.

**Secrets tab**
- Search box on top (filters by name as you type, case-insensitive; same glob rule as `sls` if `*?[` is typed).
- Left: the list, `[n] name` style, with `/` delimiters aligned like `sls`. `+ New` button on the list header.
- Right: clicking a name loads its text in an editable monospace area. Buttons: **Save** (the commit), **Revert**, **Rename**, **Delete** (asks to confirm), **Generate...** (the four password kinds; the result is inserted at the cursor) and **Copy** (copies the selected text or the value after the cursor's `pass:` line; the clipboard is cleared after 20 s).
- The text is fetched only when selected and dropped from memory when another secret is chosen or the Luggage is locked. Unsaved changes prompt before leaving.
- Secrets still in the old structured shape show their text form read-only with a banner "run `cl secret flatten`".

**Files tab**
- Search box on top (name filter; matching nodes are shown with their folders expanded).
- A tree of the virtual filesystem: folders expandable, files with size. Folder and file icons, nothing else.
- Context menu / toolbar: **Import files...** and **Import folder...** (insertion: native pickers, or drag from the file manager onto the tree), **Extract...** (a save dialog; for a folder a folder dialog), **New folder**, **Rename / Move** (also drag within the tree), **Delete** (confirm, shows the count for folders).
- Double-click opens a preview for text files (read-only) or "binary, N bytes - extract?".
- Long imports show a progress bar and a Cancel (the library already rolls back a cancelled directory import).

**Keys tab**
- A table of the keyslots with the same columns as `key list` and, above it, the box `cl info` prints for the file (format, KDF, the public keyslot summary, rollback status), so what an outsider can see and what you see after unlocking sit together.
- **Add key...** (password, security key without PIN or with PIN, TPM machine / OS / session): the CLI's wording and confirmations, with the touch and PIN prompts as dialogs. **Remove** (confirm; the last slot cannot be removed), **Change passphrase**, and **Identify** (touch a connected key and mark the slot it opens).

**Utilities tab**
- **Signature**: sign a file (from disk or inside the Luggage) and save the record; verify a file against a record and a public key or the Luggage; export the public identity.
- **Rollback check**: run the check, show ok / unknown / invalid with the explanation the CLI gives, and the local record's generation.

## 4. Security rules for the GUI

1. The sidecar listens on **no socket**; only the parent's pipes. It exits when its stdin closes.
2. Secrets and file content are never written to disk by the app (no temp files for preview; extraction only to the path the user picked, mode 0600).
3. **Auto-lock**: after N minutes idle (default 5) and when the window is minimised; the Luggage is closed and the editor buffer cleared.
4. Passphrases are sent once to the sidecar and cleared from the webview field right after; no logging of params, ever (the sidecar logs method names and codes only).
5. Clipboard copies expire (20 s); the webview content-security-policy forbids remote content and inline scripts; Tauri permissions are limited to the dialogs, the sidecar and a fixed list of commands.
6. The webview never gets a filesystem API: all disk access goes through the sidecar after a user-chosen path.
7. The sidecar is the **same signed-off library**; its rollback record, locking and `check()` behave exactly as in the CLI. Opening the same Luggage from the CLI at once is refused by the library's own lock.
8. Hardware events show what the touch is for (the CLI wording already says it); a PIN is requested only when needed and never remembered.

## 5. What this needs from the library

- `cl serve` and an event-based interaction object (no terminal I/O in the open and create flows: today those paths call `prompt_toolkit` and `getpass`; they need a small seam so the PIN, passphrase and confirmations can come from the caller).
- A listing method returning the whole file tree with sizes (today `print_tree` prints).
- A cancellation hook for long imports (exists for Ctrl+C; expose it as a callable).
- Nothing in the file format changes.

## 6. Plan

1. **Sidecar** (`cl serve`, plus `cl gui` as the launcher that finds and starts the app, the methods above, tests with the software FIDO2 authenticator and a fake terminal-less interaction). Testable without any GUI.
2. **Skeleton app**: Tauri project in `gui/`, front page, open with a passphrase, Lock.
3. **Secrets tab** (list, search, editor, CRUD, generate, copy).
4. **Files tab** (tree, search, import, extract, move, delete, preview).
5. **Create flow**, hardware prompts (touch, PIN), **Keys tab**, **Utilities tab**, auto-lock, clipboard expiry.
6. **Packaging**: PyInstaller sidecar per OS, Tauri bundles (AppImage/deb, then macOS/Windows if wanted).
7. Independent security review of `serve` and the prompt seam before any release (project rule for anything touching keyslots).

Estimated size: sidecar ~600 lines + tests; frontend ~1500 lines.

## 7. Risks and open points

- **FIDO2/HID access inside a packaged app** needs the same udev rules as the CLI; the Linux package must document them. macOS needs no extra rule; Windows needs the Hello-style helper for FIDO2 (the library's own limits apply).
- **TPM** use goes through the existing `cryptoluggage-tpmd` broker; the GUI only reports its state.
- A PyInstaller sidecar is ~40-60 MB; acceptable, but the Python-version pin must follow the library.
- Webview memory cannot be zeroed like a `bytearray`: the editor text of the open secret lives in the page until it is dropped. State this in the security docs rather than imply otherwise.
- Electron instead of Tauri would change only section 1's shell row and Rust-side glue (Node `child_process` instead of Tauri's sidecar API); sections 2-6 hold unchanged.
- Keyslot management is in the first version (decided 2026-11-04): it is the riskiest part, so it gets the independent review first and its confirmations are the CLI's, word for word.
