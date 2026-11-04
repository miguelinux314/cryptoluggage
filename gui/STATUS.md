# GUI prototype status (2026-11-04, branch `gui`)

## What exists
- `cl serve` (hidden; `cryptoluggage/serve.py`): JSON lines on stdin/stdout, every method of the design's protocol table, plus
  `luggage.strength`, `luggage.create_warning`, `keys.warning`, `keys.identify`. Touch, PIN and passphrase prompts are events
  (`touch`, `touch_done`, `pin_required`, `passphrase_required`, `info`) answered with `luggage.provide` (`pin`, `passphrase`, `cancel`).
  Stdout is reserved for the protocol (fd 1 is redirected to stderr); stderr gets method names and error codes only.
  Typed confirmations are the CLI's words: hardware `create` TPM = `HARDWARE`, `keys.add` = `TRUST`/`MACHINE`/`OS`/`REBOOT`,
  `keys.remove` down to no passphrase = `LOSE`/`NOPASS`, rollback = `ACCEPT`; the server refuses without the word (`confirmation_required`
  carries the warning text and the word).
- Seam in the library: `Main.trust_hw_key(..., fido2_device=None)`. Nothing else in existing code changed except the hidden `serve`/`gui` dispatch in `__main__`.
- `cl gui [file.lug]` (`cryptoluggage/gui_launcher.py`) starts the Electron app in `gui/`.
- Electron app in `gui/`: front page (wordmark + padlock), unlock panel adapted to the file, Create flow (5 kinds), Secrets, Files,
  Keys, Utilities tabs, Lock, 5 minute idle auto-lock, lock on minimise, 20 s clipboard expiry, dark theme with the orange accents.
  Security: contextIsolation, no nodeIntegration, renderer sandbox, strict CSP (no inline script/style, no remote), fixed preload surface,
  method allowlist in the main process, navigation/new windows/permissions denied, paths enter only through native dialogs or a drop.

## How to run
See `gui/README.md`: `cd gui && npm install && node node_modules/electron/install.js && npm start` (or `cl gui`).
Electron 33 is installed and works in this worktree's `gui/node_modules` (network was available; npm 12 skips the download step by default).

## Tested
- `python3 -m pytest test/test_serve.py`: 26 tests, all pass (passphrase Luggages; FIDO2 with test/fake_fido2.py: create, open by touch, PIN
  through events with wrong-PIN retry, enrolling a key, identify, removing the passphrase with the LOSE word; real `serve` subprocess:
  protocol hygiene when library code prints, exit on stdin close, no passphrase or secret value on stderr).
- `test/test_fido2_keyslot.py`, `test/test_hardware_only_create.py` (touched code path): all pass except
  `test_cl_open_no_device_connected_behaves_as_today`, which also fails without my changes (it needs no real key, and this machine has one or fails on its own).
- `node --check` on all JS; `npm test` (3 Node tests: bridge against the real process, allowlist vs server methods).
- Headless smoke test under `xvfb-run` of the real Electron app + real `cl serve` (21 checks): CSP/no-require/forbidden-method checks, wrong-passphrase
  inline retry, unlock, tabs, secret create/save/filter/glob/generate, discard prompt, files tab, keys table, rollback check, lock clears the DOM.
- Full pytest suite (24 min): 766 passed, 10 skipped, 7 failed. All 7 also fail on the unmodified `dev` tip (aa0c16d, checked by running them on a
  `git archive` of it): `test_cl_open_no_device_connected_behaves_as_today`, `test_hardening::test_prompt_help_for_grouped_and_top_level_commands`,
  `test_hardening::test_guided_add_tpm_asks_for_the_scope`, and four `test_tpmd` tests on the typed-confirmation prompt text. None is touched by this branch.

## Not tested / known missing
- Never run against real hardware (FIDO2 key, TPM). The Create/Keys hardware flows in the UI were not driven (they start with native dialogs);
  the server side of FIDO2 enrolment/PIN is tested with the software authenticator. TPM kinds: only the typed-word refusal is tested.
- Not driven in the smoke test: native dialogs (open/save/folder pickers), drag and drop, Copy and the clipboard expiry, idle auto-lock timing,
  Utilities sign/verify/export in the UI (the server methods are tested), changing a passphrase in the UI (server tested).
- Not implemented: import progress bar and Cancel (the import blocks; no cancellation hook exposed yet), PIN retry counter display,
  "recent files" (off by default in the design), packaging (PyInstaller sidecar / Electron builder), Tauri port (notes in README).
- `files.mkdir` uses the library's `dir_from_path` plus a tree write; empty folders persist (tested), but it relies on a private method (`_replace_root_dumps`).
- Folder import puts the folder inside the chosen target (library rule); extracting a folder puts it inside the chosen folder.
- A passphrase or PIN lives as a Python/JS string while in transit (not zeroable); the sidecar zeroes its bytearray copy. The editor text of an open
  secret lives in the page until the tab is left or the Luggage locked (as the design states).
- The `luggage` skill (`.claude/skills/luggage/SKILL.md`) and `.claude/ROADMAP.md` live in the main checkout (gitignored) and were NOT updated
  (the task forbade touching it): add `cl serve` / `cl gui` (hidden commands) when merging.
- No independent security review of `serve` yet (project rule for keyslot code; required before merging).
