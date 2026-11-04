# Cryptoluggage desktop GUI (prototype)

An Electron window around the Python library. All logic stays in Python: the window talks JSON lines to a
background process, `cl serve` (hidden command, `python -m cryptoluggage serve`), which holds one open Luggage.
Design: `doc/gui-design.md` (sections 2-6 apply as written; only the shell is Electron instead of Tauri).

## Run

```
cd gui
npm install
# npm 11+/12 blocks Electron's download step; if `npm start` says Electron failed to install, run once:
node node_modules/electron/install.js
npm start                   # or: npm start -- /path/to/file.lug      or, from anywhere:  cl gui [file.lug]
```

`cl gui` runs `gui/node_modules/.bin/electron gui` and tells the app which Python to use (the one running `cl`).
The app starts `python -m cryptoluggage serve` itself; set `CRYPTOLUGGAGE_PYTHON` to pick another interpreter.
If Chromium's sandbox refuses to start (no user namespaces and no SUID `chrome-sandbox`), run Electron with `--no-sandbox`
(the window's own renderer sandbox stays on).

For a hardware key the user needs the same udev rules as the CLI.

## Layout

- `main.js` Electron main: window, strict CSP, fixed IPC (`cl:request` with a method allowlist, native dialogs, clipboard expiry).
- `preload.js` the window's whole surface (`window.luggage`), `contextIsolation` on, `nodeIntegration` off, renderer sandboxed.
- `sidecar.js` the bridge to `cl serve` (Node `child_process`, JSON lines on stdin/stdout, no network port).
- `renderer/` plain HTML/CSS/JS, no framework, no `innerHTML`, no inline script or style, no remote content.
- `test/bridge.test.js` Node test of the bridge against the real process; `test/smoke-main.js` headless Electron smoke test.

## Tests

```
npm run check       # node --check on every JS file
npm test            # bridge test (needs a Python with cryptoluggage's dependencies: CRYPTOLUGGAGE_PYTHON or ~/venv)
CRYPTOLUGGAGE_RUNTIME_DIR=/some/tmp xvfb-run -a ./node_modules/.bin/electron --no-sandbox test/smoke-main.js -- /path/to/existing.lug 'its passphrase'
python3 -m pytest test/test_serve.py        # the Python side (software FIDO2 authenticator)
```

## Porting to Tauri 2 (the original plan)

Not built here: Tauri needs system packages that were not installable in the build environment
(`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libsoup-3.0-dev`, `build-essential`,
`curl`, `wget`, `file`, plus Rust). With them installed: replace `main.js`/`preload.js`/`sidecar.js` by a small Rust shell that
(1) spawns `python -m cryptoluggage serve` as a sidecar and forwards `invoke('request', {method, params})` and its event lines,
(2) exposes the same native dialogs and the 20 s clipboard clear, (3) keeps the method allowlist from `sidecar.js`. `renderer/`
only talks to `window.luggage` (`call`, `onEvent`, the `choose*` dialogs, `copyWithExpiry`, `saveTextFile`, `loadTextFile`,
`pathForDroppedFile`), so it moves over unchanged once those are provided by the Tauri side.
