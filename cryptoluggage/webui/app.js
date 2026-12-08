'use strict';
// Cryptoluggage web interface. A thin view: every operation is a request to the local Python server
// (cryptoluggage/web.py). No innerHTML anywhere: all text, including secret names and values, goes in
// through textContent / .value. The session token lives in sessionStorage (this tab only), is sent in a
// header and never in a URL or cookie.

const IDLE_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_SECONDS = 20;
const GENERATE_KINDS = [
  ['safe64', '64 chars, letters digits - _ . ~'], ['alpha32', '32 chars, letters and digits'],
  ['full32', '32 chars, all symbols'], ['alpha16', '16 chars, letters and digits'],
];
const KEY_KINDS = [
  ['password', 'Passphrase', 'a passphrase you type'],
  ['fido2-nopin', 'FIDO2, touch only', 'a FIDO2 security key, opens with a touch'],
  ['fido2-pin', 'FIDO2, touch + PIN', 'a FIDO2 security key, opens with a touch and its PIN'],
  ['tpm-machine', 'TPM, machine', "this machine's TPM; lapses if the firmware changes (PCR 0-3)"],
  ['tpm-os', 'TPM, OS', "this machine's TPM; lapses if the boot chain changes (PCR 4,7)"],
  ['tpm-session', 'TPM, session', "this machine's TPM; works until the next reboot"],
];
const CREATE_KINDS = KEY_KINDS.filter(([kind]) => kind !== 'tpm-session');
// What this machine's server cannot do at all (the gate state says so): TPM keyslots are not offered on Windows.
const PLATFORM = { tpm: true };
const usableKind = (kind) => PLATFORM.tpm || !kind.startsWith('tpm');
const usableGroups = (groups) => groups.map(([title, kinds]) => [title, kinds.filter((kind) => usableKind(Array.isArray(kind) ? kind[0] : kind))])
  .filter(([, kinds]) => kinds.length);
// Passkeys (passkey.js): a way to unlock the GUI and luggages, to create them and to add as a keyslot (the PASSKEY HOOK 2-4 marks).
// ---------------------------------------------------------------- tiny DOM helpers
function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key === 'value') node.value = value;
    else if (key === 'text') node.textContent = value;
    else if (key === 'style') node.style.cssText = value;      // CSSOM, allowed by the strict CSP (no inline style attributes)
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}
// `text` with the bootable-drive words of a TPM warning (cryptoluggage/boot_media.py, HEADLINE) set apart, so they do not
// read as boilerplate. Strings and elements for el() or append(): the text itself only ever becomes text nodes.
function marked(text) {
  return String(text ?? '').split(/((?:possibly )?bootable drive plugged in)/i)
    .map((part, i) => (i % 2 ? el('strong', { class: 'drivemark', text: part }) : part));
}
const $app = () => document.getElementById('app');
function render(...nodes) { $app().replaceChildren(...nodes); }

// A result of an action in the right column (copied, saved, extracted...): shown there, in a slot kept free, in larger
// type; the pill below is only for messages without such a place.
let noteSlot = null, noteTimer = null;
function note(text, ms = 8000, cls = '') {
  if (!noteSlot || !document.body.contains(noteSlot)) return status(text, ms === 0 ? 0 : Math.min(ms, 6000));
  clearTimeout(noteTimer);
  noteSlot.textContent = text || '';
  noteSlot.className = cls ? `resultnote ${cls}` : 'resultnote';
  if (text && ms) noteTimer = setTimeout(() => { noteSlot.textContent = ''; }, ms);
}
function newNoteSlot() { noteSlot = el('div', { class: 'resultnote', role: 'status' }); return noteSlot; }

let statusTimer = null;
function status(text, ms = 4000, spinning = false) {
  // On the pages with the framed logo the message appears inside the frame, in a slot kept free from the start so
  // the frame never changes size; elsewhere it is the pill at the bottom of the window.
  const slot = document.getElementById('framestatus');
  const box = slot || document.getElementById('status');
  document.getElementById('status').className = '';
  clearTimeout(statusTimer);
  if (!text) { box.className = slot ? 'framestatus' : ''; return; }
  box.replaceChildren(...(spinning ? [el('span', { class: 'spinner' })] : []), el('span', {}, marked(text)));
  box.className = slot ? 'framestatus show' : 'show';
  if (ms) statusTimer = setTimeout(() => { box.className = slot ? 'framestatus' : ''; }, ms);
}

const openModals = new Set();                // how to cancel each pop-up that is up
function closeModals() {
  const box = document.getElementById('modals');
  for (const field of box.querySelectorAll('input, textarea')) field.value = '';
  for (const close of [...openModals]) close(null);
  box.replaceChildren();
}
function modal(build) {
  return new Promise((resolve) => {
    const overlay = el('div', { class: 'overlay' });
    const close = (value) => { openModals.delete(close); overlay.remove(); resolve(value); };
    openModals.add(close);
    overlay.append(build(close));
    document.getElementById('modals').append(overlay);
    const focusable = overlay.querySelector('input, textarea, button.primary, button');
    if (focusable) focusable.focus();
  });
}
// While the open luggage is shown, questions, confirmations and error messages appear in its right column (the selected
// element is put back afterwards) instead of in a pop-up. Pop-ups remain for the other pages and for the Keys dialog.
let mainRight = null;
// The way to accept an EMPTY passphrase: a checkbox, unchecked, that must be ticked before an empty field is accepted. Typing
// a passphrase makes the box irrelevant. `onChange` runs when the box changes.
function emptyBox(onChange) {
  const box = el('input', { type: 'checkbox', class: 'emptycheck' });
  box.addEventListener('change', onChange);
  return { box, row: el('label', { class: 'emptybox', title: 'Anyone who has the file can then open it' }, box, el('span', { text: 'Accept empty passphrase' })) };
}
let rightPanelCancel = null;                 // closes the open question, if any (a click elsewhere in the view dismisses it)
const dismissRightPanel = () => { if (rightPanelCancel) rightPanelCancel(); };
const rightIsLive = () => mainRight !== null && document.body.contains(mainRight) && !mainRight.querySelector('.askpanel');
function rightPanel({ title, text, label, note, input = false, initial = '', password = false, browse = null, yes = 'OK', no = 'Cancel', danger = false, kind, options = null, groups = null, word = null, acceptEmpty = false }) {
  return new Promise((resolve) => {
    const host = mainRight;
    const saved = [...host.childNodes];
    const field = input ? el('input', { class: 'mono', value: initial, type: password ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false' }) : null;
    const done = (v) => { field && (field.value = ''); rightPanelCancel = null; host.replaceChildren(...saved); resolve(v); };
    const cancel = () => done(kind === 'prompt' || kind === 'choice' || kind === 'warning' ? null : false);
    const empty = acceptEmpty ? emptyBox(() => sync()) : null;
    let acceptButton = null;
    const allowed = () => !empty || field.value !== '' || empty.box.checked;       // an empty field needs the box ticked
    const sync = () => { if (acceptButton) acceptButton.disabled = !allowed(); };
    const accept = () => { if (allowed()) done(kind === 'prompt' ? field.value : kind === 'warning' ? word : true); };
    const chooser = !browse ? null : el('button', { text: 'Browse...', title: browse === 'save' ? 'Choose the folder; the file name stays' : 'Choose with the system dialog',
      onclick: async () => {
        try {
          const r = await http('POST', browse === 'file' ? '/api/disk.choose_file' : '/api/disk.choose_folder',
            { any: true, start: field.value ? (browse === 'file' || browse === 'save' ? dirname(field.value) : field.value) : state.root });
          if (!r.path) return;
          field.value = browse === 'file' ? r.path : browse === 'save' ? r.path.replace(/\/$/, '') + '/' + (basename(field.value) || 'file') : r.path.replace(/\/$/, '') + '/';
        } catch (err) { status(String(err.message || err), 5000); }
      } });
    rightPanelCancel = cancel;
    if (field) field.addEventListener('keydown', (e) => { if (e.key === 'Enter') accept(); if (e.key === 'Escape') cancel(); });
    if (field && empty) field.addEventListener('input', sync);
    const panel = el('div', { class: 'askpanel' },
      title ? el('div', { class: 'fname', text: title }) : null,
      text ? el('div', { class: 'asktext' }, marked(text)) : null,
      label ? el('div', { class: 'siglabel', text: label }) : null,
      field ? el('div', { class: 'sigrow' }, field, chooser) : null,
      note ? el('div', { class: 'muted', text: note }) : null,
      empty ? empty.row : null,
      ...(groups || []).flatMap(([gname, items]) => [el('div', { class: 'groupname', text: gname }),
        ...items.map(([value, name, hint]) => el('button', { class: 'block kind', title: hint, onclick: () => done(value) }, name))]),
      ...(options || []).map(([value, name, hint]) => el('button', { class: 'block', title: hint, onclick: () => done(value) }, name)),
      groups && no ? el('button', { class: 'block cancelfull', text: 'Back', onclick: cancel }) : null,
      el('div', { class: 'btngroup' }, no && !groups ? el('button', { text: no, onclick: cancel }) : null,
        options || groups ? null : (acceptButton = el('button', { class: danger ? 'danger' : '', text: yes, onclick: accept }))));
    sync();
    host.replaceChildren(panel);
    (field || panel.querySelector('button:not([disabled])'))?.focus();
  });
}
// A plaintext write that met a symbolic link at its path wrote NOTHING and answered 'symlink' with the real path the link
// leads to. Say so and, if the user agrees, run the write again at that path (the server again refuses to follow a link
// there). `attempt(path)` does one write (and may ask its own questions); it returns false when the user declined.
// Resolves to the path finally written, or null when the user declined.
async function writeFollowingLink(path, attempt, ask = confirmDialog) {
  for (;;) {
    try {
      if ((await attempt(path)) === false) return null;
      return path;
    } catch (err) {
      if (err.code !== 'symlink' || !err.resolved) throw err;
      if (!(await ask(`${path} is a link to ${err.resolved}.\nWrite to ${err.resolved} instead?`, { yes: 'Write there' }))) return null;
      path = err.resolved;
    }
  }
}
function confirmDialog(text, { yes = 'OK', danger = false, title = 'Please confirm' } = {}) {
  if (rightIsLive()) return rightPanel({ title, text, yes, danger, kind: 'confirm' });
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box', text }),
    el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(false) }),
      el('button', { class: danger ? 'danger' : 'primary', text: yes, onclick: () => close(true) }))));
}
function messageDialog(text, title = 'Notice') {
  if (rightIsLive()) return rightPanel({ title, text, no: null, kind: 'confirm' });
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box', text }),
    el('div', { class: 'actions' }, el('button', { class: 'primary', text: 'OK', onclick: () => close(true) }))));
}
// The word the server asks for while a bootable drive is plugged in (boot_media.CONFIRM_WORD): this one the user types,
// a click is not enough.
const BOOT_DRIVE_WORD = 'BOOTUSB';
function typedDialog(warning, word, title = 'Warning') {
  return modal((close) => {
    const input = el('input', { class: 'mono', autocomplete: 'off', spellcheck: 'false' });
    const go = el('button', { class: 'primary', text: 'Confirm', disabled: true, onclick: () => close(input.value) });
    input.addEventListener('input', () => { go.disabled = input.value !== word; });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && input.value === word) close(input.value); });
    return el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box' }, marked(warning)),
      el('div', { class: 'row' }, el('span', {}, 'Type exactly ', el('b', { class: 'mono', text: word }), ' to proceed:'), input),
      el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }), go));
  });
}
// A warning with Cancel and Confirm, nothing to type: for setting up hardware keys, the TPM or "No passphrase". The click
// is the confirmation; the page sends the server the word it asks for (the API keeps the word so scripts cannot skip it).
function warningDialog(warning, word, title = 'Warning') {
  if (word === BOOT_DRIVE_WORD) return typedDialog(warning, word, title);
  if (rightIsLive()) return rightPanel({ title, text: warning, yes: 'Confirm', kind: 'warning', word });
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box' }, marked(warning)),
    el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }),
      el('button', { text: 'Confirm', onclick: () => close(word) }))));
}
function promptText(label, initial = '', { password = false, title = '', note = '', browse = null, yes = 'OK', acceptEmpty = false } = {}) {
  if (rightIsLive()) return rightPanel({ title, label, note, input: true, initial, password, browse, yes, kind: 'prompt', acceptEmpty });
  return modal((close) => {
    const input = el('input', { class: 'mono', value: initial, type: password ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false' });
    const empty = acceptEmpty ? emptyBox(() => sync()) : null;
    const ok = el('button', { class: 'primary', text: 'OK', onclick: () => done() });
    const allowed = () => !empty || input.value !== '' || empty.box.checked;
    const sync = () => { ok.disabled = !allowed(); };
    const done = () => { if (!allowed()) return; const v = input.value; input.value = ''; close(v); };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') done(); if (e.key === 'Escape') close(null); });
    if (empty) input.addEventListener('input', sync);
    sync();
    return el('div', { class: 'panel' }, title ? el('h2', { text: title }) : null,
      el('div', { class: 'row' }, el('label', { text: label }), input), empty ? empty.row : null,
      el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }), ok));
  });
}
function choiceDialog(title, options) {
  if (rightIsLive()) return rightPanel({ title, options, kind: 'choice' });
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }),
    ...options.map(([value, label, hint]) => el('button', { style: 'display:block;width:100%;text-align:left;margin:4px 0', onclick: () => close(value) },
      el('b', { text: label }), el('span', { class: 'muted', text: '  ' + hint }))),
    el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }))));
}

async function guarded(action, { what = 'The operation' } = {}) {
  try { return await action(); } catch (err) {
    status('');
    await messageDialog(`${err.message || err}`, `${what} failed`);
    return undefined;
  }
}

// A path as shown to the user: the home directory as ~ (the server expands it again).
function tilde(p) { return state.home && String(p).startsWith(state.home + '/') ? '~' + String(p).slice(state.home.length) : String(p); }
function dirname(p) { const parts = String(p).split('/'); parts.pop(); return parts.join('/') || '/'; }
function basename(p) { return String(p).split(/[\\/]/).filter(Boolean).pop() || ''; }
function joinVirtual(dir, name) { return (dir === '/' ? '' : dir) + '/' + name; }
function parentOf(p) { const i = p.lastIndexOf('/'); return i <= 0 ? '/' : p.slice(0, i); }
// key: value lines as a two-column table: the names right-aligned, the values left-aligned. Rows are [name, value, bold];
// those without a value are left out.
// "2 (see security model)": the format version, then a link to the security model page of the project's site.
const SECURITY_MODEL_URL = 'https://miguelinux314.github.io/cryptoluggage/security/';
function formatValue(info) {
  return el('span', {}, `${info.format_label || String(info.format_version)} `, '(see ',
    el('a', { class: 'doclink', href: SECURITY_MODEL_URL, target: '_blank', rel: 'noopener noreferrer', title: 'The security model, on the project site' },
      el('em', { text: 'security model' })), ')');
}
// The rollback verdict as the CLI shows it: green "valid", red "invalid", yellow when there is nothing to compare with.
function rollbackValue(rb, info) {
  let text, cls;
  if (rb.status === 'ok') { text = 'valid'; cls = 'okmsg'; }
  else if (rb.status === 'invalid') { text = 'invalid'; cls = 'error'; }
  else if (info && info.format_version < 2) { text = 'N/A'; cls = 'warn'; }
  else { text = 'not present'; cls = 'warn'; }
  return el('span', { class: cls, text, title: rb.explanation || '' });
}
function kvTable(rows) {
  const shownValue = (v) => v !== undefined && v !== null && v !== '' && v !== '-';
  const body = rows.filter((r) => r && shownValue(r[1])).map(([name, value, bold]) =>
    el('tr', {}, el('th', { text: name }), el('td', {}, value instanceof Node ? value : bold ? el('b', { text: value }) : String(value))));
  return el('table', { class: 'kv' }, el('tbody', {}, ...body));
}
// A text box as tall as its content (the column scrolls, not the box).
function fitTextarea(t) {
  t.style.height = 'auto';
  t.style.height = (t.scrollHeight + 2) + 'px';
}
function humanSize(n) {
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB']; let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${units[i]}`;
}
function globToRegExp(glob) {          // fnmatch: * ? [seq]
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') re += '.*';
    else if (c === '?') re += '.';
    else if (c === '[') {
      const end = glob.indexOf(']', i + 2);
      if (end < 0) re += '\\['; else { re += '[' + glob.slice(i + 1, end).replace(/^!/, '^').replace(/\\/g, '\\\\') + ']'; i = end; }
    } else re += c.replace(/[.+^${}()|\\/]/g, '\\$&');
  }
  return new RegExp('^' + re + '$', 's');
}
function nameMatcher(filter) {          // the `sls` rule: substring, or a glob when *?[ is typed
  const f = filter.toLowerCase();
  if (!f) return () => true;
  if (/[*?[]/.test(f)) { let rx; try { rx = globToRegExp(f); } catch { return () => false; } return (n) => rx.test(n.toLowerCase()); }
  return (n) => n.toLowerCase().includes(f);
}

// ---------------------------------------------------------------- server link
const TOKEN_KEY = 'cl-session';
let token = sessionStorage.getItem(TOKEN_KEY);
// The event poll waits up to 20 s on the server for news. When the token changes (unlock, lock) the poll must switch to the
// other event list at once, not after the old wait ends: a touch or PIN prompt of the next unlock would arrive late.
let pollAbort = null;
function setToken(value) {
  token = value;
  if (pollAbort) pollAbort.abort();
  if (value) sessionStorage.setItem(TOKEN_KEY, value); else sessionStorage.removeItem(TOKEN_KEY);
}
let sessionLostShown = false;
// Zero the passkey secret bytes a flow holds (passkey.js hands them over as Uint8Arrays) once the request is done.
const wipePasskey = (payload) => { try { PasskeyUI.wipe(payload); } catch { /* nothing to wipe */ } };
// A request that carries passkey secrets (Uint8Arrays) does not put them in the JSON text: the body is 4 bytes (the length
// of the JSON part), the JSON part (its "_bin" says where each secret is) and the raw secrets. The server reads them
// straight into bytearrays and zeroes them when the request is done. The buffer built here is zeroed when the request
// ends; the Uint8Arrays of the payload belong to the caller (PasskeyUI.wipe). Narrower, not airtight: the browser, the
// kernel and the server's read buffer may still hold copies.
function framedBody(body) {
  const passkey = body && body.passkey;
  if (!passkey || typeof passkey !== 'object') return null;
  const names = ['prf', 'prf_check'].filter((n) => passkey[n] instanceof Uint8Array);
  if (!names.length) return null;
  const json = { ...body, passkey: { ...passkey }, _bin: {} };
  let size = 0;
  for (const n of names) { delete json.passkey[n]; json._bin['passkey.' + n] = [size, passkey[n].length]; size += passkey[n].length; }
  const head = new TextEncoder().encode(JSON.stringify(json));
  const out = new Uint8Array(4 + head.length + size);
  new DataView(out.buffer).setUint32(0, head.length);
  out.set(head, 4);
  let at = 4 + head.length;
  for (const n of names) { out.set(passkey[n], at); at += passkey[n].length; }
  return out;
}
async function http(method, path, body, signal) {
  const headers = {};
  const sentWith = token;
  if (token) headers.Authorization = 'Bearer ' + token;
  const framed = method === 'POST' ? framedBody(body) : null;
  if (method === 'POST') headers['Content-Type'] = framed ? 'application/vnd.cryptoluggage.framed' : 'application/json';
  let res;
  try {
    res = await fetch(path, {
      method, headers, body: method === 'POST' ? (framed || JSON.stringify(body || {})) : undefined,
      cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal,
    });
  } finally { if (framed) framed.fill(0); }
  let data;
  try { data = await res.json(); } catch { data = { ok: false, error: { code: 'bad_reply', message: 'Bad reply from the server.' } }; }
  if (!data.ok) {
    // (only the session this request was sent with: a late answer to an earlier one ends nothing)
    if (res.status === 401 && data.error && data.error.code === 'unauthorized' && token && token === sentWith && !sessionLostShown) {
      sessionLostShown = true; setToken(null); endSession('The session ended. Unlock again.');
    }
    throw Object.assign(new Error(data.error.message), data.error);
  }
  return data.result;
}

// Prompts (touch, PIN, passphrase) arrive as events by long-poll: session events with a token, the unlock
// attempt's events without.
function startPolling(callback) {
  const cursors = { session: 0, gate: 0 };
  const synced = { session: false, gate: false };
  (async function loop() {
    for (;;) {
      const which = token ? 'session' : 'gate';
      try {
        const route = token ? '/api/events' : '/api/gate/events';
        if (!synced[which]) {
          // The server keeps the events of earlier operations: after a reload they would be replayed (a stale "Touch your
          // security key now" pill, for one). Start from the newest one instead and only react to what happens now.
          cursors[which] = (await http('GET', `${route}?after=0&wait=0`)).last;
          synced[which] = true;
          continue;
        }
        pollAbort = new AbortController();
        const result = await http('GET', `${route}?after=${cursors[which]}&wait=20`, undefined, pollAbort.signal);
        cursors[which] = result.last;
        for (const event of result.events) callback(event);
      } catch (err) {
        if (!(err && err.name === 'AbortError')) await new Promise((r) => setTimeout(r, 2000));      // aborted: switch lists now
      }
    }
  })();
}

const api = {
  call: (method, params) => (method === 'luggage.provide' && !token)
    ? http('POST', '/api/gate/provide', params || {}) : http('POST', '/api/' + method, params || {}),
  onEvent: startPolling,
  chooseNewLuggage: () => promptText('Path of the new luggage (.lug)', (state.root || '.') + '/new.lug', { title: 'Create a Luggage' }),
  chooseImportFiles: async (ask = promptText) => { const p = await ask('Path of the file to import (on the machine running cl gui)', (state.root || '') + '/', { title: 'Import a file', browse: 'file', yes: 'Import' }); return p ? [p] : null; },
  chooseImportFolder: (ask = promptText) => ask('Path of the folder to import', (state.root || '') + '/', { title: 'Import a folder', browse: 'dir', yes: 'Import' }),
  chooseSaveFile: (name) => promptText('Save as (path)', (state.root || '.') + '/' + name, { title: 'Extract', browse: 'save', yes: 'Extract' }),
  chooseSaveFolder: () => promptText('Extract into (path of the folder)', (state.root || '.') + '/', { title: 'Extract', browse: 'dir', yes: 'Extract' }),
  chooseAnyFile: () => promptText('Path of the file', (state.root || '') + '/', { title: 'Choose a file', browse: 'file' }),
  saveTextFile: async (name, text) => {
    const path = await promptText('Save as (path)', (state.root || '.') + '/' + name, { title: 'Save' });
    if (!path) return null;
    return writeFollowingLink(path, async (target) => {
      try { await http('POST', '/api/disk.write_text', { path: target, text }); } catch (err) {
        if (err.code !== 'exists') throw err;
        if (!(await confirmDialog(`${err.message}\nOverwrite?`, { yes: 'Overwrite', danger: true }))) return false;
        await http('POST', '/api/disk.write_text', { path: target, text, overwrite: true });
      }
    });
  },
  loadTextFile: async () => {
    const path = await promptText('Path of the file to load', (state.root || '') + '/', { title: 'Load' });
    return path ? (await http('POST', '/api/disk.read_text', { path })).text : null;
  },
  copyWithExpiry: async (text, seconds) => {
    await navigator.clipboard.writeText(text);
    setTimeout(async () => {          // best effort: only clears what we put there, when the browser allows reading
      try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(''); } catch {
        try { await navigator.clipboard.writeText(''); } catch { /* the browser refused */ }
      }
    }, seconds * 1000);
  },
};

// ---------------------------------------------------------------- global state
// Several luggages can be open. Each has an id the server issued, and every request that acts on a luggage carries it.
// open: the session's open luggages, {id, name, path, notices}, in the order they were opened. view: the luggage on
// screen (see makeView), null on the other screens. recent: ids in the order they were last shown, the latest first.
// closing: ids whose lock has been asked for and not answered yet: for the page they are not open any more.
const state = { tab: 'secrets', locking: false, root: '', open: [], view: null, recent: [], closing: new Set() };
let tabCleanup = null;

// ---------------------------------------------------------------- screens
// Every change of screen gets a new number. Whatever waits for the server takes the number first and, when another screen
// has come meanwhile, draws and asks nothing. The number also makes the screen's tag, which labels its requests: the
// server copies it to the events they cause (touch, PIN), so a prompt only shows on the screen that asked for it.
let screenNumber = 0;
const TAB_ID = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');
const tagOf = (number) => `${TAB_ID}.${number}`;
// Leaving a screen: whatever it was asking is cancelled and what it showed is wiped. Nothing of it carries over.
function leaveScreen() {
  screenNumber += 1;
  if (state.view) state.view.alive = false;        // first: what the clean-up below resolves finds the view gone
  state.view = null;
  closeLuggageMenu();
  cancelFramePrompt();
  dismissRightPanel();
  closeModals();
  if (tabCleanup) { try { tabCleanup('force'); } catch { /* nothing to clean */ } tabCleanup = null; }
  for (const field of $app().querySelectorAll('input:not([type=checkbox]), textarea')) field.value = '';
  mainRight = null; noteSlot = null; clearTimeout(noteTimer);
  status('');
  return screenNumber;
}
// The unsaved-changes guard of the screen's tab; false: the user wants to stay.
async function mayLeave() {
  const cleanup = tabCleanup;
  if (!cleanup) return true;
  dismissRightPanel();                             // an open question gives way, so the guard can ask its own
  if ((await cleanup()) === false) return false;
  if (tabCleanup === cleanup) tabCleanup = null;
  return true;
}

// ---------------------------------------------------------------- the open luggages
const openById = (id) => state.open.find((l) => l.id === id);
let openChanges = 0;                               // a list asked for before a change must not undo it
function addOpen(summary) {
  let entry = openById(summary.luggage);
  if (!entry) { entry = { id: summary.luggage, name: summary.name, path: summary.path, notices: [] }; state.open.push(entry); openChanges += 1; }
  return entry;
}
function forgetOpen(id) {
  state.open = state.open.filter((l) => l.id !== id);
  state.recent = state.recent.filter((x) => x !== id);
  openChanges += 1;
}
function forgetAllOpen() { state.open = []; state.recent = []; openChanges += 1; }
async function refreshOpen() {
  const before = openChanges;
  const list = await api.call('luggage.list');
  if (before !== openChanges) return;
  state.open = list.filter((x) => !state.closing.has(x.luggage))
    .map((x) => openById(x.luggage) || { id: x.luggage, name: x.name, path: x.path, notices: [] });
  state.recent = state.recent.filter(openById);
}
const lastShown = () => state.recent.map(openById).find(Boolean) || state.open[state.open.length - 1];
// The file name; with its folder when another open luggage has the same one.
const displayName = (entry) => (state.open.filter((o) => o.name === entry.name).length > 1
  ? `${basename(dirname(entry.path))}/${entry.name}` : entry.name);

// ---------------------------------------------------------------- a luggage on screen
// Thrown at whatever a view that was left still wants to do: it ends there, quietly.
class ViewGone extends Error { constructor() { super('That view was left.'); this.viewGone = true; } }
window.addEventListener('unhandledrejection', (e) => { if (e.reason && e.reason.viewGone) e.preventDefault(); });
// What changes something: if it fails after the user has left the view, he is told when he is back in that luggage.
const CHANGES = { 'secrets.set': 'Saving a secret', 'secrets.rename': 'Renaming a secret', 'secrets.delete': 'Deleting a secret',
  'files.import_many': 'The import', 'files.mkdir': 'Creating a folder', 'files.move': 'Moving', 'files.delete': 'Deleting',
  'files.extract': 'The extraction', 'keys.add': 'Adding a keyslot', 'keys.remove': 'Removing a keyslot',
  'keys.change_passphrase': 'Changing the passphrase', 'luggage.compact': 'Compacting', 'sign.sign': 'Signing' };

// Everything the screen of ONE open luggage does goes through its view. The luggage's id is fixed when the view is made:
// no request of this view can name another one. Once the view is left (another luggage, another screen, a lock) it sends
// nothing more, receives nothing, asks nothing and writes no message: what was already sent finishes in its own luggage.
function makeView(entry) {
  const view = { id: entry.id, name: entry.name, path: entry.path, tag: tagOf(screenNumber), alive: true };
  const check = () => { if (!view.alive) throw new ViewGone(); };
  view.call = async (method, params) => {
    if (!view.alive) {                    // (for example a passkey ceremony that ended after the luggage was left)
      const kept = openById(view.id);
      if (kept && CHANGES[method]) kept.notices.push(`${CHANGES[method]} did not happen: this luggage was left before it was asked for.`);
      throw new ViewGone();
    }
    let result;
    try { result = await api.call(method, { ...(params || {}), luggage: view.id, tag: view.tag }); } catch (err) {
      if (!view.alive) {
        const kept = openById(view.id);
        if (kept && CHANGES[method] && err.code !== 'unknown_luggage') kept.notices.push(`${CHANGES[method]} did not happen: ${err.message}`);
        throw new ViewGone();
      }
      if (err.code === 'unknown_luggage') { luggageGone(view); throw new ViewGone(); }
      throw err;
    }
    check();
    return result;
  };
  // For what is not about the luggage (a file chooser, a generated password): the answer is dropped once the view is left.
  view.wait = async (promise) => { const result = await promise; check(); return result; };
  const whileAlive = (ask, otherwise) => (...args) => (view.alive ? ask(...args) : Promise.resolve(otherwise));
  const ui = {
    confirmDialog: whileAlive(confirmDialog, false), messageDialog: whileAlive(messageDialog, true),
    warningDialog: whileAlive(warningDialog, null), promptText: whileAlive(promptText, null),
    rightPanel: whileAlive(rightPanel, null),
    note: (...args) => { if (view.alive) note(...args); },
    guarded: async (action, { what = 'The operation' } = {}) => {
      try { return await action(); } catch (err) {
        if (err.viewGone || !view.alive) return undefined;
        status('');
        await ui.messageDialog(`${err.message || err}`, `${what} failed`);
        return undefined;
      }
    },
  };
  ui.writeFollowingLink = (path, attempt) => writeFollowingLink(path, attempt, ui.confirmDialog);
  view.ui = ui;
  return view;
}
// The server says the luggage on screen is not open (any more): its view and all it showed go.
function luggageGone(view) {
  if (!view.alive) return;
  forgetOpen(view.id);
  showFront(`${view.name} is not open any more.`);
}

// ---------------------------------------------------------------- the switcher (bottom left)
function triangleIcon(down) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 10 10'); svg.setAttribute('class', 'triangle ' + (down ? 'down' : 'up')); svg.setAttribute('aria-hidden', 'true');
  const shape = document.createElementNS(NS, 'path');
  shape.setAttribute('d', down ? 'M1 2.5h8L5 8.5z' : 'M5 1.5l4 6H1z');
  svg.append(shape);
  return svg;
}
// The closed padlock of the tray icon (trayicon/icons/padlock-closed.svg): rounded and solid, the keyhole cut out.
function padlockIcon() {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 64 64'); svg.setAttribute('class', 'padlockicon'); svg.setAttribute('aria-hidden', 'true');
  const add = (d, cls) => { const n = document.createElementNS(NS, 'path'); n.setAttribute('d', d); n.setAttribute('class', cls); svg.append(n); return n; };
  add('M20 30V19a12 12 0 0 1 24 0v11', 'shackle');
  add('M20 28H44A10 10 0 0 1 54 38V51A10 10 0 0 1 44 61H20A10 10 0 0 1 10 51V38A10 10 0 0 1 20 28Z'
    + 'M29 45.61A5.5 5.5 0 1 1 35 45.61V50A3 3 0 0 1 29 50Z', 'body').setAttribute('fill-rule', 'evenodd');
  return svg;
}
let luggageMenu = null;                            // the open popup: {close(refocus)}
function closeLuggageMenu(refocus = false) { if (luggageMenu) luggageMenu.close(refocus); }
// The control at the bottom left: the luggage on screen (on the front page, how many are open) and a triangle. It opens,
// upwards, the list of open luggages (a click switches; the padlock locks that one) and, from a luggage, the way back to
// the page that opens or creates one.
function luggageSwitch() {
  const label = el('span', { class: 'switchname' });
  const arrow = el('span', { class: 'switcharrow' });
  const toggle = el('button', { type: 'button', class: 'switchbtn', 'aria-haspopup': 'true', 'aria-expanded': 'false' }, label, arrow);
  const wrap = el('span', { class: 'switchwrap' }, toggle);
  let popup = null;
  const sync = () => {
    const entry = state.view ? openById(state.view.id) || state.view : null;
    label.textContent = entry ? displayName(entry) : `${state.open.length} open ${state.open.length === 1 ? 'luggage' : 'luggages'}`;
    toggle.title = entry ? `${tilde(entry.path)}: the open luggages` : 'The open luggages';
    arrow.replaceChildren(triangleIcon(!!popup));
    toggle.setAttribute('aria-expanded', popup ? 'true' : 'false');
    wrap.style.display = state.view || state.open.length ? '' : 'none';
  };
  function draw() {
    if (!popup) return;
    const rows = state.open.map((entry) => {
      const current = !!state.view && state.view.id === entry.id;
      const name = displayName(entry);
      const padlock = el('button', { type: 'button', class: 'lockone', title: `Lock ${name}`, 'aria-label': `Lock ${name}`,
        onclick: () => { padlock.disabled = true; lockLuggage(entry.id, redraw); } }, padlockIcon());
      return el('div', { class: 'menurow' + (current ? ' current' : '') },
        el('button', { type: 'button', class: 'menupick', 'aria-current': current ? 'true' : null, title: tilde(entry.path),
          onclick: () => { close(); switchTo(entry.id); } },
          el('span', { class: 'menumark', 'aria-hidden': 'true', text: current ? '●' : '' }),
          el('span', { class: 'menutext' }, el('span', { class: 'menuname', text: entry.name }),
            el('span', { class: 'menupath', text: tilde(dirname(entry.path)) }))),
        padlock);
    });
    popup.replaceChildren(el('div', { class: 'menutitle', text: 'Open luggages' }),
      el('div', { class: 'menulist' }, ...(rows.length ? rows : [el('div', { class: 'menupath', text: 'None.' })])),
      ...(state.view ? [el('button', { type: 'button', class: 'menuother', text: 'Open or create a luggage...',
        onclick: () => { close(); goToOpenOrCreate(); } })] : []));
  }
  const redraw = () => { if (!state.open.length && !state.view) close(); else draw(); sync(); };
  const away = (e) => { if (!wrap.contains(e.target)) close(); };
  const keys = (e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(true); } };
  function close(refocus = false) {
    if (!popup) return;
    popup.remove(); popup = null; luggageMenu = null;
    document.removeEventListener('mousedown', away, true); document.removeEventListener('keydown', keys, true);
    sync();
    if (refocus) toggle.focus();
  }
  function open() {
    closeLuggageMenu();
    popup = el('div', { class: 'luggagemenu', role: 'dialog', 'aria-label': 'Open luggages' });
    wrap.append(popup);
    luggageMenu = { close };
    document.addEventListener('mousedown', away, true); document.addEventListener('keydown', keys, true);
    redraw();
    (popup.querySelector('.menurow.current .menupick') || popup.querySelector('button'))?.focus();
    const here = screenNumber, mine = popup;
    refreshOpen().then(() => {                      // the server's list is the truth
      if (here !== screenNumber || popup !== mine) return;
      const focused = mine.contains(document.activeElement);
      redraw();
      if (focused && popup) (popup.querySelector('.menurow.current .menupick') || popup.querySelector('button'))?.focus();
    }).catch(() => {});
  }
  toggle.addEventListener('click', () => (popup ? close() : open()));
  sync();
  return { node: wrap, sync };
}
async function switchTo(id) {
  if (!openById(id) || (state.view && state.view.id === id)) return;
  const here = screenNumber;
  if (!(await mayLeave()) || here !== screenNumber) return;
  const entry = openById(id);
  if (entry) await showMain(entry);
}
async function goToOpenOrCreate() {
  const here = screenNumber;
  if (!(await mayLeave()) || here !== screenNumber) return;
  await showFront();
}
// Lock ONE luggage: the padlock of the popup. The others stay open. If it was the one on screen, the one shown before it
// takes its place, or the front page when none is left.
async function lockLuggage(id, redraw = () => {}) {
  const entry = openById(id);
  if (!entry) return;
  const name = displayName(entry);
  const current = !!state.view && state.view.id === id;
  let here = screenNumber;
  if (current) {
    closeLuggageMenu();                             // the guard's question must be in sight
    if (!(await mayLeave()) || here !== screenNumber) return;
    here = leaveScreen();
    render(el('div', { class: 'front' }, el('div', { class: 'muted', text: `Locking ${name}...` })));
  }
  const session = token;
  let closed = true, failure = null;
  // Gone from the list at once: while the server finishes (it may be a while), nothing can switch to it and show it.
  state.closing.add(id);
  forgetOpen(id);
  if (!current) redraw();
  try { closed = (await api.call('luggage.close', { luggage: id })).closed; } catch (err) {
    if (err.code !== 'unknown_luggage') failure = err;
  }
  state.closing.delete(id);
  if (!token || token !== session) return;          // the whole GUI was locked meanwhile
  if (failure) addOpen({ luggage: id, name: entry.name, path: entry.path });
  const said = failure ? `${name} was not locked: ${failure.message}`
    : closed ? `Locked ${name}.` : `${name} is still finishing an operation; it closes when that ends.`;
  if (current && here === screenNumber) {
    const next = failure ? openById(id) : lastShown();
    if (next) await showMain(next); else await showFront();
  } else redraw();
  status(said, failure || !closed ? 10000 : 4000);
}

// ---------------------------------------------------------------- events
// Prompts and touch announcements. In a session each carries the id of its luggage and the tag of the screen that asked:
// only that screen shows it. A prompt for a screen this tab has left is cancelled; another tab's are not ours.
function answerPrompt(event, kind, value) {
  const answer = value === null ? { kind: 'cancel' } : { kind, value };
  if (event.luggage) answer.luggage = event.luggage;
  if (event.prompt) answer.prompt = event.prompt;
  return api.call('luggage.provide', answer);
}
api.onEvent(async (event) => {
  if (event.luggage && event.tag !== tagOf(screenNumber)) {
    if (event.prompt && String(event.tag).startsWith(TAB_ID + '.')) answerPrompt(event, null, null).catch(() => {});
    return;
  }
  const here = screenNumber;
  // The answer goes to the very prompt that was asked, in its own luggage; if the screen has gone, it is a cancel.
  const reply = (kind, value) => answerPrompt(event, kind, here === screenNumber ? value : null)
    .catch((err) => { if (here === screenNumber) status(err.message, 6000); });
  switch (event.event) {
    case 'touch': if (!setTouch('now')) status(event.text, 0); break;
    case 'touch_done': if (!setTouch('done')) status(event.text, 1500); break;
    case 'info': status(event.text, 6000); break;
    case 'pin_required': {
      status('');
      let pin = await askSecret('Security key PIN', 'PIN needed', true);
      try { await reply('pin', pin); } finally { pin = null; }
      break;
    }
    case 'passphrase_required':
      await reply('passphrase', await askSecret(event.retry ? 'Wrong passphrase. Passphrase' : 'Passphrase', 'Unlock'));
      break;
    default: break;
  }
});

// ---------------------------------------------------------------- front page
// The art is drawn for a terminal that centres it, so some lines carry leading spaces; a <pre> that is centred as a
// whole would put the picture off to the right by half of that indent. Drop the common indent and trailing spaces.
let appVersion = '';       // from the server's gate state, shown between the two logos
function tidyArt(lines) {
  const indent = Math.min(...lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length));
  return lines.map((l) => l.slice(indent).trimEnd()).join('\n');
}
// The framed logo is the page's main control: `controls` (fat, full-row buttons) go inside the frame under the art.
// Controls marked data-footer (the small buttons: Lock GUI, Reset GUI, Cancel) go to the very bottom of the frame, below
// the status row, so a status message appears above them.
function logoBlock(...controls) {
  const isFooter = (c) => c && c.dataset && c.dataset.footer;
  const main = controls.filter((c) => !isFooter(c));
  const footer = controls.filter(isFooter);
  return el('div', { class: 'logoframe' },
    el('pre', { class: 'logo' }, tidyArt(window.LOGO_LINES)),
    el('div', { class: 'version', text: appVersion ? 'v' + appVersion : '\u00a0' }),
    el('pre', { class: 'logo pad' }, tidyArt(window.LOGO_PADLOCK_LOCKED)),
    main.length ? el('div', { class: 'blocks' }, ...main) : null,
    el('div', { id: 'frameprompt', class: 'frameprompt' }),
    el('div', { id: 'framestatus', class: 'framestatus', role: 'status' }),
    footer.length ? el('div', { class: 'framefooter' }, ...footer) : null);
}
// A question asked inside the framed logo (a PIN, a passphrase, a warning to confirm) instead of in a pop-up. `input` adds
// a secret field; resolves to the typed text, `value` for a plain confirmation, or null when cancelled. Returns undefined
// when the page has no frame, so the caller can fall back to a dialog.
let framePromptCancel = null;                    // cancels the question asked inside the framed logo, if any
const cancelFramePrompt = () => { if (framePromptCancel) framePromptCancel(); };
function frameAsk({ text, input = false, password = true, confirmText = 'OK', cancelText = 'Cancel', value = true, touch = false }) {
  const slot = document.getElementById('frameprompt');
  if (!slot) return undefined;
  cancelFramePrompt();
  return new Promise((resolve) => {
    const field = input ? el('input', { type: password ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false' }) : null;
    const done = (v) => { framePromptCancel = null; if (field) field.value = ''; slot.replaceChildren(); resolve(v); };
    framePromptCancel = () => done(null);
    const ok = el('button', { class: 'block', text: confirmText, onclick: () => done(field ? field.value : value) });
    const cancel = el('button', { class: 'block back', text: cancelText, onclick: () => done(null) });
    if (field) field.addEventListener('keydown', (e) => { if (e.key === 'Enter') ok.click(); if (e.key === 'Escape') cancel.click(); });
    const inputs = field ? [touch ? el('div', { class: 'pinrow' }, field, touchLabel()) : field] : [];
    slot.replaceChildren(el('div', { class: 'frameprompt-text' }, marked(text)), ...inputs,
      el('div', { class: 'actionrow' }, cancel, ok));
    if (field) field.focus();
  });
}
async function askSecret(text, title, touch = false) {
  const inFrame = frameAsk({ text, input: true, touch });
  return inFrame === undefined ? promptText(text, '', { password: true, title }) : inFrame;
}
async function askConfirm(warning, word, title = 'Warning') {
  if (word === BOOT_DRIVE_WORD) return typedDialog(warning, word, title);
  const inFrame = frameAsk({ text: warning, confirmText: 'Confirm', value: word });
  return inFrame === undefined ? warningDialog(warning, word, title) : inFrame;
}

// The touch hint next to a key's input: "Don't touch the key yet" while the server prepares (PIN check, looking for the key),
// then "Touch the key now" in green when the key is waiting for the touch.
function touchLabel() { return el('span', { id: 'touchlabel', class: 'touchlabel wait', text: "Don't touch the key yet" }); }
function setTouch(state) {
  const label = document.getElementById('touchlabel');
  if (!label) return false;
  label.className = 'touchlabel ' + (state === 'idle' ? 'wait' : state);
  label.textContent = { wait: "Don't touch the key yet", now: 'Touch the key now', done: 'Touch received', idle: "Don't touch the key yet" }[state];
  return true;
}

// Keep the framed page inside the window, so there is no vertical scrollbar: the padlock, the tallest and least important
// part, shrinks (down to 4 px) when the content is taller than the window, and grows back to its normal size otherwise.
function fitFrame() {
  const pad = document.querySelector('.logoframe pre.logo.pad');
  if (!pad) return;
  const root = document.documentElement;
  pad.style.fontSize = '12px';
  const over = root.scrollHeight - window.innerHeight;
  if (over > 0) {
    const full = pad.getBoundingClientRect().height;                                  // its height at 12 px
    pad.style.fontSize = Math.max(4, 12 * Math.max(0, full - over) / full) + 'px';    // its height is proportional to its font size
  }
}
let fitTimer = null;
function fitSoon() { clearTimeout(fitTimer); fitTimer = setTimeout(fitFrame, 30); }
window.addEventListener('resize', fitSoon);
new MutationObserver((records) => {
  if (records.every((r) => r.target.classList && r.target.classList.contains('pad'))) return;      // our own font change
  fitSoon();
}).observe(document.getElementById('app'), { childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'class'] });

function endSession(message) {
  forgetAllOpen();
  leaveScreen();
  sessionLostShown = false;
  showGate(message);
}

// Reset GUI, from the unlocked view: what it costs, and one confirmation that does it (the GUI's own setup is deleted,
// then set up again). The server does this only for the session's own token, and ends the session.
async function resetGui() {
  const text = "Reset GUI\n• Deletes the GUI's setup: your list of recent luggages, pins and settings are lost.\n" +
    "• Your luggages and their keys are not affected.\n• The GUI is then set up again from a terminal."
    + (state.open.length ? '\n• Every open luggage is locked.' : '');
  const here = screenNumber;
  const inFrame = frameAsk({ text, confirmText: 'Confirm' });
  const ok = inFrame === undefined ? await confirmDialog(text, { yes: 'Confirm', danger: true, title: 'Reset GUI' }) : await inFrame;
  if (!ok || here !== screenNumber) return;
  await guarded(async () => {
    await http('POST', '/api/gate/reset', { confirm: true });
    setToken(null);
    forgetAllOpen();
    showGate();
  }, { what: 'Resetting the GUI' });
}

// This page cannot set up the GUI, and resets it only when unlocked: that takes a terminal, because who can write to the
// disk is the owner. It shows the short command to be TYPED there and puts nothing on the clipboard: whatever served this
// page (another program on this port could) must not get to put a command into a terminal. The commands are written here,
// not taken from the server; they find the GUI's files by themselves. `gate.program` is what to type in place of "cl"
// when the server thinks plain "cl" is not found (a virtual environment).
const RESET_COMMAND = 'cl gui reset';
const SETUP_COMMAND = 'cl gui setup';
const TYPE_THEN_RELOAD = 'Type this in a terminal on this machine, then reload this page:';
function commandToType(command, gate, after) {
  const shown = (text) => el('code', { class: 'cmdtext', text });
  return [el('div', { text: TYPE_THEN_RELOAD }), shown(command),
    ...(gate.program ? [el('div', { text: 'If your terminal does not find "cl", type this instead:' }),
      shown(gate.program + command.slice('cl'.length))] : []),
    el('div', { text: after })];
}

// "Reset GUI" on the locked screen: shows (and hides again) the command that removes the GUI's setup and sets up a new one.
function resetByCommand(gate) {
  const note = el('div', { class: 'cmdnote', role: 'status' });
  const toggle = () => note.replaceChildren(...(note.childNodes.length ? [] : commandToType(RESET_COMMAND, gate,
    "It removes the GUI's setup only (recent luggages, pins, settings): your luggages and their keys are not affected. It asks before it removes anything.")));
  return { toggle, note };
}

// There is no GUI luggage: the page can only say how to make one in a terminal. It stays locked.
function showNoGui(gate, message) {
  const note = el('div', { class: 'cmdnote', role: 'status' },
    ...commandToType(SETUP_COMMAND, gate, 'It asks how the GUI is to be unlocked.'));
  render(el('div', { class: 'front' }, logoBlock(
    el('div', { class: 'frametitle', text: 'The GUI is not set up' }),
    el('div', { class: 'framehint', text: 'It is set up from a terminal on this machine; this page cannot do it.' }),
    el('div', { class: 'error' }, message || ''), note)));
}

// The gate: unlocking the web UI luggage (the server's own config), or saying how to set it up when there is none.
async function showGate(message) {
  const here = leaveScreen();
  let gate;
  try { gate = await http('GET', '/api/gate/state'); } catch (err) {
    if (here !== screenNumber) return undefined;
    return render(el('div', { class: 'panel' }, el('h2', { text: 'Cannot reach the server' }), el('div', { class: 'box error', text: err.message })));
  }
  PLATFORM.tpm = gate.tpm_supported !== false;
  if (here !== screenNumber) return undefined;
  appVersion = gate.version || appVersion;
  if (gate.state === 'no_gui') return showNoGui(gate, message);
  let mgr = gate.webui || {};
  // The unlock view lives in the framed logo. First the automatic ways (the TPM keyslot, an empty passphrase) are
  // tried, with a spinner; if one works we go straight in. Not right after a deliberate Lock (unless the GUI has no
  // passphrase, where there is nothing to type anyway), and not while another session holds the GUI.
  let autoMessage = '';
  if ((!message || mgr.empty_passphrase) && !gate.session_active && (mgr.has_tpm || mgr.has_passphrase)) {
    render(el('div', { class: 'front' }, logoBlock(el('div', { class: 'frametitle', text: 'Unlocking GUI' }))));
    status('Trying the automatic ways to unlock...', 0, true);
    try {
      const auto = await http('POST', '/api/gate/auto', {});
      if (auto.opened) { status(''); setToken(auto.token); return enterSession(); }
      autoMessage = auto.tpm_error || '';
    } catch { /* the buttons below still work */ }
    if (here !== screenNumber) return undefined;
    status('');
    try { mgr = (await http('GET', '/api/gate/state')).webui || mgr; } catch { /* keep what we know */ }
  }
  if (here !== screenNumber) return undefined;
  showUnlockChoices(gate, mgr, message || autoMessage);
}

// The GUI's unlock screen (see unlockMethodsView): its ways come from the GUI luggage, "Reset GUI" (a link: see
// resetByCommand) sits at the bottom, whatever those ways are, none included.
function showUnlockChoices(gate, mgr, message) {
  const reset = resetByCommand(gate);
  unlockMethodsView({
    title: 'Unlock GUI', info: mgr, message,
    notice: gate.session_active ? 'A session is already active; it must be locked or expire first.' : '',
    send: (params) => http('POST', '/api/gate/unlock', params),
    done: async (result) => { setToken(result.token); await enterSession(); },
    onError: async (err) => {                       // the GUI's setup was removed or replaced since this page was drawn
      if (err.code !== 'no_gui' && err.code !== 'gui_changed') return false;
      await showGate(err.message);
      return true;
    },
    bottom: { text: 'Reset GUI', title: 'Show the command that resets the GUI', onclick: reset.toggle, link: true, note: reset.note },
  });
}

// One button per way of unlocking that `cfg.info` says there is (a group), and a small button below it. A single way
// goes straight to its controls; with several, Back returns to the buttons. Each way shows only what it needs. The GUI
// and every regular luggage share this; `cfg` says what differs: title, the call, what follows, the bottom button.
function unlockMethodsView(cfg) {
  const mgr = cfg.info;
  const message = cfg.message;
  const input = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
  const errorLine = el('div', { class: 'error' }, marked(message));
  const detail = el('div', { class: 'firstdetail' });
  const go = el('button', { class: 'block', text: 'Unlock' });
  const actions = el('div', { class: 'actionrow', style: 'display:none' }, go);
  const choices = el('div', { class: 'blocks groups' });
  const bottom = el('button', { class: cfg.bottom.link ? 'linkbtn resetlink' : 'block kind reset' + (cfg.bottom.back ? ' backbtn' : ''), 'data-footer': '1', title: cfg.bottom.title, onclick: cfg.bottom.onclick }, cfg.bottom.text);
  const bottomNote = cfg.bottom.note || null;          // what the bottom link has to say, above the status row
  // With several ways, a small Back (bottom left) returns from a chosen way to the list; the bottom button stays as it is.
  const backToWays = el('button', { class: 'block kind reset backbtn', 'data-footer': '1', text: 'Back', style: 'display:none', onclick: () => showChoices() });
  // The input (passphrase / PIN) and the Unlock button form one tight group; the rest sits further apart around it.
  const group = el('div', { class: 'inputgroup' }, detail, actions);
  const box = logoBlock(el('div', { class: 'frametitle', text: cfg.title }), choices, group, errorLine, bottomNote, backToWays, bottom);

  async function attempt(params, pending) {
    const here = screenNumber;
    errorLine.textContent = '';
    go.disabled = true;
    status(pending, 0, true);
    if (params.method === 'fido2') setTouch('wait');
    try {
      // A key that is never touched must not leave the page waiting: the server gives up after its own deadline (30 s),
      // this is only a safety net in case no answer comes back at all.
      const reply = cfg.send(params);
      const result = params.method === 'fido2'
        ? await Promise.race([reply, new Promise((_, reject) => setTimeout(() => reject(Object.assign(
            new Error('No answer from the server. Try again.'), { code: 'no_answer' })), 75000))])
        : await reply;
      if (here === screenNumber) status('');
      await cfg.done(result);                           // (it looks for itself whether its screen is still there)
    } catch (err) {
      if (here !== screenNumber) return;
      status('');
      setTouch('idle');                                  // back to "Don't touch the key yet"
      go.disabled = false;
      if (cfg.onError && await cfg.onError(err, () => attempt(params, pending))) return;
      errorLine.replaceChildren(...marked(err.retry_after ? `${err.message} Wait ${err.retry_after} s.` : err.message));
    } finally { wipePasskey(params.passkey); }
  }
  // Each way: its button text, a tooltip, the controls it needs (a secret input or not), and what Unlock does.
  const methods = [];
  if (mgr.has_passphrase) {
    if (mgr.empty_passphrase) methods.push({ name: 'No passphrase', tip: 'This one is set up without a passphrase.', action: 'Open',
      run: () => attempt({ passphrase: '', method: 'passphrase' }, 'Opening...') });
    else methods.push({ name: 'Passphrase', tip: 'Type the passphrase.', action: 'Unlock', field: 'Passphrase',
      run: (value) => value ? attempt({ passphrase: value, method: 'passphrase' }, 'Unlocking...') : (errorLine.textContent = 'Type the passphrase.') });
  }
  if (mgr.has_fido2) methods.push(mgr.pin_likely
    ? { name: 'FIDO2 key (touch + PIN)', tip: "Type the key's PIN, then touch the key.", action: 'Unlock', field: 'PIN',
        touch: true, run: (value) => value ? attempt({ method: 'fido2', pin: value }, 'Unlocking...') : (errorLine.textContent = "Type the key's PIN.") }
    : { name: 'FIDO2 key (touch)', tip: 'Plug in the FIDO2 key and touch it.', action: 'Unlock', touch: true,
        run: () => attempt({ method: 'fido2' }, 'Unlocking...') });
  if (mgr.has_passkey) methods.push({ name: 'Passkey', tip: 'Use a passkey: the browser asks for it.', action: 'Use passkey', auto: true,
    run: async () => {
      errorLine.textContent = '';
      status('Use your passkey when the browser asks...', 0);
      let passkey;
      const here = screenNumber;
      try { passkey = await PasskeyUI.getSecret(mgr.passkeys); } catch (err) {
        if (here === screenNumber) { status(''); errorLine.replaceChildren(...marked(err.message)); }
        return;
      }
      if (here !== screenNumber) { wipePasskey(passkey); return; }
      attempt({ method: 'passkey', passkey }, 'Unlocking...');
    } });
  if (mgr.has_tpm) methods.push({ name: 'TPM', tip: "Try this machine's TPM again.", action: 'Try the TPM again',
    run: () => attempt({ method: 'tpm' }, 'Asking the TPM...') });

  function showMethod(method) {
    choices.style.display = 'none'; errorLine.textContent = message && methods.length === 1 ? message : '';
    actions.style.display = 'flex';
    backToWays.style.display = methods.length > 1 ? '' : 'none';     // Back only if there is somewhere to go back to
    bottom.style.display = methods.length > 1 && (cfg.bottom.back || cfg.bottom.link) ? 'none' : '';       // (two buttons on the left edge would be confusing)
    if (bottomNote) bottomNote.replaceChildren();
    go.textContent = method.action; go.disabled = false;
    go.onclick = () => { const value = input.value; input.value = ''; method.run(value); };
    input.onkeydown = (e) => { if (e.key === 'Enter') go.click(); };
    input.placeholder = method.field || '';
    const hint = method.touch ? touchLabel() : null;
    detail.replaceChildren(...(method.field && hint ? [el('div', { class: 'pinrow' }, input, hint)] : method.field ? [input] : hint ? [hint] : []));
    if (method.field) input.focus();
  }
  function showChoices() {
    input.value = '';
    detail.replaceChildren(); actions.style.display = 'none'; choices.style.display = ''; errorLine.textContent = '';
    backToWays.style.display = 'none'; bottom.style.display = '';
  }
  choices.append(el('div', { class: 'groupname', text: 'Unlock with' }),
    ...methods.map((method) => el('button', { class: 'block kind', text: method.name, title: method.tip, onclick: () => showMethod(method) })));
  if (!methods.length) choices.append(el('div', { class: 'framehint', text: 'There is no usable way to unlock this.' }));
  if (cfg.notice) errorLine.textContent = cfg.notice;
  render(el('div', { class: 'front' }, box));
  if (methods.length === 1) {                                      // one way only: straight to its controls
    showMethod(methods[0]);
    // A passkey needs no typing: its ceremony starts by itself (the button stays for a retry after a cancel or an error).
    // Passphrase, FIDO2 and TPM behave as before (a field, or the touch / TPM attempt the page already makes by itself).
    const here = screenNumber;
    if (methods[0].auto && !message && !cfg.notice) setTimeout(() => { if (here === screenNumber) methods[0].run(); }, 0);
  }
}

const WAYS = {
  label: { 'password': 'Passphrase', 'fido2-nopin': 'FIDO2 key (touch)', 'fido2-pin': 'FIDO2 key (touch + PIN)',
    'tpm-machine': 'TPM (machine)', 'tpm-os': 'TPM (OS)', 'tpm-session': 'TPM (session)', 'none': 'No passphrase', 'passkey': 'Passkey' },
  tip: {
    'password': 'Type a passphrase each time.',
    'fido2-nopin': 'A FIDO2 hardware key (YubiKey and similar): plug it in and touch it.',
    'fido2-pin': "A FIDO2 hardware key: touch it and enter the key's own PIN (the key must already have one).",
    'tpm-machine': "Opens by itself with this computer's TPM. Stops working after a firmware/UEFI update or setting change.",
    'tpm-os': "Opens by itself with this computer's TPM. Stops working after a bootloader or Secure Boot certificate update.",
    'tpm-session': "Opens by itself with this computer's TPM until the next reboot.",
    'none': 'Opens by itself; nothing to type.',
    'passkey': 'A passkey (security key, phone, password manager) used through this page. A PIN or fingerprint it asks for is needed each time. Its secret passes through the browser and the local server (an extra copy in memory).',
  },
};

// The way a new luggage is first made to unlock, inside the framed logo: one button per way (Interactive / Automatic),
// the chosen way's description and only its inputs, then Back / the action button. "Creating new luggage" uses this;
// `cfg` says: title, texts, groups, the call that creates, what follows.
function unlockSetupView(cfg) {
  let kind = null;
  const label = (value) => WAYS.label[value] || value;
  const detail = el('div', { class: 'firstdetail' });
  const errorLine = el('div', { class: 'error' });
  const create = el('button', { class: 'block', text: cfg.actionText, style: 'display:none' });
  const actions = el('div', { class: 'actionrow', style: 'display:none' }, create);
  const chooseHint = el('div', { class: cfg.pathField ? 'subtitle' : 'framehint', text: cfg.hint });
  let pass1 = null, pass2 = null, pin1 = null, kinds = null, acceptEmptyBox = null;
  const kindButtons = new Map();
  // Where the new luggage goes (only when making a luggage): a folder (typed or picked with the system chooser) and a name.
  // The server checks that the folder exists and the name is free: an existing luggage is never overwritten.
  let folderInput = null, nameInput = null, pathRow = null;
  let pathOk = false, pathValue = '';
  if (cfg.pathField) {
    folderInput = el('input', { class: 'mono', autocomplete: 'off', spellcheck: 'false', title: 'Folder' });
    nameInput = el('input', { class: 'mono', autocomplete: 'off', spellcheck: 'false', title: 'File name' });
    const pathNote = el('div', { class: 'error pathnote' });
    const extNote = el('div', { class: 'faintnote' });
    let timer = null, seq = 0;
    const checkPath = () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const mine = ++seq;
        let result;
        try { result = await http('POST', '/api/disk.check_new', { folder: folderInput.value, name: nameInput.value }); }
        catch (err) { result = { ok: false, reason: err.message }; }
        if (mine !== seq) return;                       // a newer check is on its way
        pathOk = !!result.ok; pathValue = result.ok ? result.path : '';
        pathNote.textContent = result.reason || '';
        extNote.replaceChildren(...(result.suggest_extension ? ['Luggages typically use the ', el('code', { text: '.lug' }), ' extension ',
          el('button', { class: 'linkbtn', text: 'Add', onclick: () => { nameInput.value = nameInput.value.trim() + '.lug'; checkPath(); } })] : []));
        refresh();
      }, 120);
    };
    folderInput.addEventListener('input', checkPath);
    nameInput.addEventListener('input', checkPath);
    const browseFolder = el('button', { text: 'Browse...', title: 'Choose the folder', onclick: () => guarded(async () => {
      const r = await http('POST', '/api/disk.choose_folder', { start: folderInput.value.trim() || state.root });
      if (r.path) { folderInput.value = tilde(r.path); checkPath(); nameInput.focus(); }
    }) });
    pathRow = el('div', { class: 'pathrow' }, el('div', { class: 'subtitle', text: 'New luggage path' }),
      el('div', { class: 'framehint leftnote', text: 'Folder' }), el('div', { class: 'comborow' }, folderInput, browseFolder),
      el('div', { class: 'framehint leftnote', text: 'Name' }), nameInput, extNote, pathNote);
  }

  function ready() {
    if (kind === null) return false;
    if (cfg.pathField && !pathOk) return false;
    if (kind === 'fido2-pin') return !!pin1.value;
    if (kind === 'password') return pass1.value === pass2.value && (!!pass1.value || (cfg.allowEmpty && !!acceptEmptyBox && acceptEmptyBox.checked));
    return true;
  }
  function refresh() {
    create.style.display = ready() ? 'block' : 'none';
    actions.style.display = kind === null ? 'none' : 'flex';
    kinds.style.display = kind === null ? '' : 'none';
    chooseHint.style.display = kind === null ? '' : 'none';
    // The small Back at the very bottom: from a chosen way to the list of ways, from the list back out (when there is a way out).
    back.style.display = kind !== null || cfg.cancel ? '' : 'none';
    // The ways to unlock (and their subtitle) appear once there is a destination to choose them for; until then their
    // room is kept, so nothing moves when they show up.
    if (cfg.pathField) {
      const visible = pathOk ? 'visible' : 'hidden';
      kinds.style.visibility = chooseHint.style.visibility = visible;
    }
  }

  function drawKind() {
    pass1 = pass2 = pin1 = acceptEmptyBox = null;
    for (const [value, button] of kindButtons) button.classList.toggle('sel', value === kind);
    if (kind === null) { detail.replaceChildren(); errorLine.textContent = ''; refresh(); return; }
    const nodes = [el('div', { class: 'framechosen', text: label(kind) }), el('ul', { class: 'framelist' }, ...cfg.texts[kind].map((line) => el('li', { text: line })))];
    if (kind === 'password') {
      pass1 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: 'Passphrase' });
      pass2 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: 'Repeat the passphrase' });
      const meter = el('div', { class: 'meter' });
      const emptyText = cfg.allowEmpty ? 'Empty: no passphrase (tick the box to accept that).' : '';
      const meterText = el('div', { class: 'framehint', text: emptyText });
      let timer = null;
      pass1.addEventListener('input', () => {          // the meter follows every keystroke (a short pause first)
        clearTimeout(timer);
        timer = setTimeout(async () => {
          let strength;
          try { strength = await cfg.strength(pass1.value); } catch { return; }
          const pct = Math.min(100, (strength.bits / 80) * 100);
          meter.replaceChildren(el('div', { style: `width:${pct}%;background:${strength.bits < 40 ? 'var(--bad)' : strength.bits < 60 ? 'var(--warn)' : 'var(--ok)'}` }));
          meterText.textContent = !pass1.value ? emptyText
            : `${Math.round(strength.bits)} bits · ${strength.crack_time}` + (strength.short ? ' · short' : '');
        }, 120);
        refresh();
      });
      pass2.addEventListener('input', refresh);
      pass2.addEventListener('keydown', (e) => { if (e.key === 'Enter' && ready()) submit(); });
      nodes.push(pass1, meter, meterText, pass2);
      if (cfg.allowEmpty) { const empty = emptyBox(refresh); acceptEmptyBox = empty.box; nodes.push(empty.row); }
    } else if (kind === 'fido2-pin') {
      pin1 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: "The key's PIN" });
      pin1.addEventListener('input', refresh);
      pin1.addEventListener('keydown', (e) => { if (e.key === 'Enter' && ready()) submit(); });
      nodes.push(el('div', { class: 'pinrow' }, pin1, touchLabel()));
    } else if (kind === 'fido2-nopin') {
      nodes.push(touchLabel());
    }
    detail.replaceChildren(...nodes);
    errorLine.textContent = '';
    refresh();
    if (pass1) pass1.focus();
  }

  async function submit() {
    const here = screenNumber;
    errorLine.textContent = '';
    const params = { kind };
    if (cfg.pathField) params.path = pathValue;
    if (kind === 'password') {
      if (pass1.value !== pass2.value) { errorLine.textContent = 'The passphrases do not match.'; return; }
      if (pass1.value) params.passphrase = pass1.value;
      else params.kind = 'none';                                  // an empty passphrase is the "no passphrase" set-up
      pass1.value = ''; pass2.value = '';
    } else if (kind === 'fido2-pin') {
      params.pin = pin1.value; pin1.value = '';
    } else if (kind === 'passkey') {                              // the browser creates the passkey (PASSKEY HOOK, passkey.js)
      try {
        status('Create the passkey when the browser asks', 0);
        params.passkey = await PasskeyUI.enrol({ label: 'Cryptoluggage', onStep: (n, total, text) => status(`Step ${n} of ${total}: ${text}`, 0) });
        if (here !== screenNumber) { wipePasskey(params.passkey); return; }
        status('');
      } catch (err) { if (here === screenNumber) { status(''); errorLine.replaceChildren(...marked(err.message)); } return; }
    }
    create.disabled = true;
    // A passkey that verified the user (PIN or fingerprint) needs no warning; the server asks for the typed word only when it did not.
    status(kind === 'passkey' && params.passkey && params.passkey.uv ? 'Creating (passkey + PIN or fingerprint)...' : 'Creating...', 0, true);
    if (kind.startsWith('fido2')) setTouch('wait');
    try {
      let result;
      try { result = await cfg.send(params); } catch (err) {
        if (err.code !== 'confirmation_required' || here !== screenNumber) throw err;
        status('');
        const typed = await askConfirm(err.warning, err.word);
        if (here !== screenNumber) return;
        if (typed !== err.word) { create.disabled = false; return; }
        status('Creating...', 0, true);
        result = await cfg.send({ ...params, confirm: typed });
      }
      if (here === screenNumber) status('');
      await cfg.done(result, params);
    } catch (err) {
      if (here !== screenNumber) return;
      status(''); setTouch('idle'); create.disabled = false;
      errorLine.textContent = `${err.message.replace(/\.?\s*$/, '.')} ${cfg.failText}`;      // a failed attempt leaves nothing behind
    } finally { wipePasskey(params.passkey); }
  }
  create.addEventListener('click', submit);
  kinds = el('div', { class: 'blocks groups' }, ...cfg.groups.flatMap(([title, values]) => [
    el('div', { class: 'groupname', text: title }),
    ...values.map((value) => {
      const button = el('button', { class: 'block kind', text: label(value), title: WAYS.tip[value], onclick: () => { kind = value; drawKind(); } });
      kindButtons.set(value, button);
      return button;
    }),
  ]).concat(cfg.note ? [el('div', { class: 'framehint leftnote', text: cfg.note })] : []));
  const back = el('button', { class: 'block kind reset backbtn', 'data-footer': '1', text: 'Back',
    onclick: () => { if (kind !== null) { kind = null; drawKind(); } else if (cfg.cancel) cfg.cancel(); } });
  render(el('div', { class: 'front' }, logoBlock(
    el('div', { class: 'frametitle', text: cfg.title }), ...(pathRow ? [pathRow] : []),
    chooseHint, kinds, detail, errorLine, actions, back)));
  refresh();
}

async function enterSession() {
  sessionLostShown = false;
  const info = await http('GET', '/api/session.state');
  state.root = info.root;
  appVersion = info.version || appVersion;
  forgetAllOpen();
  const front = showFront();
  const here = screenNumber;
  await front;
  if (info.initial_path && here === screenNumber) showUnlock(info.initial_path);
}

// The front page, in the framed logo. First group: a button "Open <the most recently used luggage>", and below it a combo
// box of the recent luggages (most recently used first, the first one selected) with a Browse button that picks any
// luggage on this machine. Second group: Create luggage. The recent list is kept in the GUI's own luggage.
async function showFront(message, selectPath, asNote) {
  const here = leaveScreen();
  let listing = { recents: [], root: state.root };
  try { listing = await http('GET', '/api/browser.list'); } catch (err) { message = message || err.message; }
  try { await refreshOpen(); } catch { /* keep what we know */ }
  if (here !== screenNumber) return;
  state.root = listing.root; state.home = listing.home || '';
  const recents = [...listing.recents].sort((x, y) => y.last_used - x.last_used);      // the server leaves out vanished files
  const home = tilde;
  const errorLine = el('div', { class: asNote ? 'okmsg' : 'error' }, message || '');

  const combo = el('select', { class: 'mono', title: 'Recent luggages, most recently used first', disabled: !recents.length },
    ...(recents.length ? recents.map((r) => el('option', { value: r.path, text: home(r.path) }))
      : [el('option', { value: '', text: 'No recent luggages' })]));
  if (selectPath && recents.some((r) => r.path === selectPath)) combo.value = selectPath;      // e.g. the luggage just created
  // Always there; it can be pressed once a valid recent luggage is selected.
  const openButton = el('button', { class: 'block', onclick: () => { if (combo.value) showUnlock(combo.value); } });
  const syncOpen = () => {
    openButton.textContent = combo.value ? `Open ${basename(combo.value)}` : 'Open';
    openButton.title = combo.value ? tilde(combo.value) : 'Choose a luggage first';
    openButton.disabled = !combo.value;
  };
  combo.addEventListener('change', syncOpen);
  syncOpen();
  const browse = el('button', { text: 'Browse...', title: 'Choose a luggage on this machine', onclick: () => guarded(async () => {
    const r = await http('POST', '/api/disk.choose_file', { start: combo.value ? dirname(combo.value) : state.root });
    if (r.path && here === screenNumber) {              // a browsed luggage joins the recent list at once
      try { await http('POST', '/api/recents.add', { path: r.path }); } catch { /* it is still opened below */ }
      if (here === screenNumber) showUnlock(r.path);
    }
  }) });
  // Forgets the selected entry of the list (the file itself is not touched).
  const forget = el('button', { class: 'forgetbtn', text: '\u2715', title: 'Forget this luggage (the file is not touched)', disabled: !recents.length,
    onclick: () => guarded(async () => {
      if (!combo.value) return;
      const gone = combo.value;
      await http('POST', '/api/recents.delete', { path: gone });
      if (here === screenNumber) showFront(`Forgot ${basename(gone)}.`, undefined, true);
    }, { what: 'Forgetting the luggage' }) });
  const lock = el('button', { class: 'block kind reset lockbtn', text: 'Lock GUI', title: 'Lock the GUI', onclick: () => lockGui() });
  const reset = el('button', { class: 'block kind reset', title: 'Set the GUI up again', onclick: () => resetGui() },
    el('span', { class: 'xicon', text: '\u2715' }), 'Reset GUI');
  render(el('div', { class: 'front' }, logoBlock(
    el('div', { class: 'blocks groups frontgroup first' }, el('div', { class: 'comborow' }, forget, combo, browse), openButton),
    el('div', { class: 'blocks groups frontgroup' }, el('button', { class: 'block', text: 'Create luggage', onclick: createFlow })),
    errorLine, el('div', { class: 'frontfooter', 'data-footer': '1' },
      // With luggages open, the same control as in a luggage, to go back to one (or to lock it).
      state.open.length ? el('div', { class: 'frontswitch' }, luggageSwitch().node) : null,
      el('div', { class: 'bottomrow' },
        el('span', { class: 'luggagebar' }, reset, idleBar(() => lockGui('Idle for 5 minutes'), 'Time left before the GUI locks itself')), lock)))));
}

async function lockGui(reason) {
  leaveScreen();                                   // nothing on screen stays usable, or in sight, while it locks
  render(el('div', { class: 'front' }, el('div', { class: 'muted', text: 'Locking...' })));
  try { await http('POST', '/api/session.lock', {}); } catch { /* already gone */ }
  setToken(null);
  endSession(reason ? `Locked (${reason.toLowerCase()}).` : 'Locked.');
}

// ---------------------------------------------------------------- unlock
async function showUnlock(path) {
  const here = leaveScreen();
  const tag = tagOf(here);
  let info;
  try { info = await api.call('luggage.info', { path }); } catch (err) {
    return here === screenNumber ? showFront(`Cannot read ${path}: ${err.message}`) : undefined;
  }
  if (here !== screenNumber) return undefined;
  if (info.open_luggage) {                         // that very file is open: show it, nothing to unlock
    try { await refreshOpen(); } catch { /* keep what we know */ }
    if (here !== screenNumber) return undefined;
    const entry = openById(info.open_luggage);
    return entry ? showMain(entry) : showUnlock(path);      // (locked just now: ask again, it is not open any more)
  }
  if (info.error || info.params_error) return showFront(`${basename(path)} is not a Luggage: ${info.error || info.params_error}`);
  const open = (extra) => api.call('luggage.open', { path, tag, ...extra });
  // The same idea as the GUI's unlock: the TPM (an automatic way) is tried first, with a spinner; if it does not open the
  // luggage, one button per way it has.
  let message = '';
  if (info.has_tpm || info.empty_passphrase) {
    render(el('div', { class: 'front' }, logoBlock(el('div', { class: 'frametitle', text: `Unlocking ${basename(path)}` }))));
    if (info.has_tpm) {
      status('Trying the TPM...', 0, true);
      try { return await opened(await open({ only: 'tpm' }), here); } catch (err) { message = err.message; }
      if (here !== screenNumber) return undefined;
    }
    if (info.empty_passphrase) {                       // made here without a passphrase: just open it
      status('Opening...', 0, true);
      try { return await opened(await open({ passphrase: '' }), here); } catch (err) { if (err.code !== 'wrong_passphrase') message = err.message; }
      if (here !== screenNumber) return undefined;
    }
    status('');
  }
  let acceptWord = false;
  return unlockMethodsView({
    title: `Unlock ${basename(path)}`, info, message,
    send: (params) => {
      const call = {};
      if (acceptWord) call.accept_rollback = 'ACCEPT';
      if (params.method === 'passphrase') call.passphrase = params.passphrase;
      else if (params.method === 'passkey') call.passkey = params.passkey;
      else { call.only = params.method; if (params.pin) call.pin = params.pin; }
      return open(call);
    },
    done: (summary) => opened(summary, here),
    onError: async (err, retry) => {
      if (err.code === 'wrong_passphrase') { return false; }
      if (err.code === 'rollback_detected') {
        const word = await typedDialog(err.message + '\n\nIf this is intentional (for example you restored an old backup on purpose), this becomes the new locally-trusted baseline.', 'ACCEPT', 'Possible rollback');
        if (here !== screenNumber) return true;
        if (word === 'ACCEPT') { acceptWord = true; retry(); return true; }
      }
      return false;
    },
    bottom: { text: 'Back', title: 'Back to the list', back: true, onclick: () => showFront() },
  });
}
// An open or a create succeeded, asked for by the screen number `here`. If the user has gone elsewhere meanwhile, the
// luggage is not left open behind his back, and his screen is not taken from him.
async function opened(summary, here) {
  if (here !== screenNumber) {
    if (!summary.already_open) {
      try { await api.call('luggage.close', { luggage: summary.luggage }); } catch { /* the session ended */ }
      status(`${summary.name} was not left open: you left its screen while it was opening.`, 8000);
    }
    return undefined;
  }
  return showMain(addOpen(summary));
}

// ---------------------------------------------------------------- create
// "Creating new luggage": with the privacy and data-loss warnings a real luggage needs, and a place to save it.
function createFlow() {
  const here = leaveScreen();
  unlockSetupView({
    title: 'Creating new luggage', hint: 'Unlock method', note: '(More unlock methods can be added after creation)', actionText: 'Create luggage',
    failText: 'Nothing was created.', allowEmpty: true, pathField: true,
    groups: usableGroups([['Interactive', ['password', 'fido2-nopin', 'fido2-pin']], ['Automatic', ['tpm-machine', 'tpm-os', 'none']], ['Remote', ['passkey']]]),
    texts: {
      'none': ['The luggage opens by itself; nothing to type.', 'Anyone who can read the file can open it and see everything in it.'],
      'password': ['Type a passphrase to open the luggage.', 'If you forget it, the data cannot be recovered. Leave it empty for no passphrase.'],
      'fido2-nopin': ['Plug in a FIDO2 key and touch it to open the luggage.', 'Anyone holding the key can open it (no PIN).',
        'If the key is lost or reset, the data is gone for good. Add a passphrase afterwards as a way back in.'],
      'fido2-pin': ['Touch a FIDO2 key and enter its PIN to open the luggage.', 'The key must already have a PIN.',
        'If the key is lost or reset, the data is gone for good. Add a passphrase afterwards as a way back in.'],
      'passkey': ['Use a passkey (security key, phone or password manager) to open the luggage. It works only in this page.',
        'If the passkey asks for a PIN or fingerprint, that is needed each time; otherwise anyone who can use it can open it.',
        'If the passkey is lost or deleted, the data is gone for good. Add a passphrase afterwards as a way back in.',
        'EXTRA COPY OF THE SECRET: it passes through your browser and this local web server\'s memory, and the OS network stack and the browser may also keep copies this program cannot erase.'],
      'tpm-machine': ["Opens with this machine's TPM only; nothing to type.", 'Anyone who can run commands as you on this machine can open it.',
        'A TPM reset or a firmware change makes the data gone for good.'],
      'tpm-os': ["Opens with this machine's TPM only; nothing to type.", 'Anyone who can run commands as you on this machine can open it.',
        'A TPM reset or a bootloader / Secure Boot change makes the data gone for good.'],
    },
    strength: (passphrase) => api.call('luggage.strength', { passphrase }),
    send: (params) => api.call('luggage.create', { ...params, tag: tagOf(here) }),
    done: async (summary, params) => {
      if (params.kind === 'none') return opened(summary, here);  // it opens by itself: nothing to confirm
      // Do not stay in the new luggage: close it and have the user open it with the method just chosen, before any secret is
      // stored in it. A way in that cannot be reproduced is discovered now, not after the secrets are in. (The server has
      // already checked the new slot when it was created; this checks that the USER can use it.)
      try { await api.call('luggage.close', { luggage: summary.luggage }); } catch { /* the GUI session stays either way */ }
      if (here !== screenNumber) return undefined;
      return showFront(`Created ${summary.name}. Open it now with the method you chose, to confirm it works - nothing is stored yet.`, params.path, true);
    },
    cancel: () => showFront(),
  });
}

// ---------------------------------------------------------------- lock + idle
// Lock every open luggage and go back to the front page; the GUI stays unlocked.
async function lockAllLuggages(reason) {
  if (state.locking) return;
  state.locking = true;
  const here = leaveScreen();
  render(el('div', { class: 'front' }, el('div', { class: 'muted', text: 'Locking...' })));
  try { await http('POST', '/api/session.fresh', {}); forgetAllOpen(); } catch { /* the front page lists what is still open */ }
  state.locking = false;
  if (here === screenNumber && token) showFront(reason ? `Locked (${reason.toLowerCase()}).` : undefined);
}

// The idle lock: after IDLE_LOCK_MS without activity every open luggage locks. The bar at the bottom of the main view shows what
// is left; the checkbox next to it pauses the countdown (a general setting, kept in the web UI luggage and shared).
let idleTimer = null;
let lastPing = 0;
let idleDeadline = 0;
let idlePaused = false;

// The GUI's own settings (kept in the web UI luggage, see web.py SETTINGS_KEYS): loaded when the main view opens, saved on change.
let uiSettings = {};
function saveSetting(key, value) {
  uiSettings[key] = value;
  api.call('settings.set', { key, value }).catch(() => { /* the setting is just not saved */ });
}

// Small line icons (inline SVG built with the DOM, drawn with the accent colour by CSS classes).
function svgIcon(name, cls = '') {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('class', 'icon ' + cls); svg.setAttribute('aria-hidden', 'true');
  const add = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); svg.append(n); return n; };
  const FILE = 'M6 3h8l5 5v13H6z';
  switch (name) {
    case 'folder': add('path', { d: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z' }); break;
    case 'file': add('path', { d: FILE }); add('path', { d: 'M14 3v5h5' }); break;
    case 'pdf': add('path', { d: FILE }); add('path', { d: 'M14 3v5h5' }); { const t = add('text', { x: '12.5', y: '17', 'text-anchor': 'middle', class: 'icontext' }); t.textContent = 'PDF'; } break;
    case 'image': add('path', { d: FILE }); add('path', { d: 'M14 3v5h5' }); add('path', { d: 'M7.5 18l3-3.5 2 2 2-2.5 2.5 4' }); add('circle', { cx: '10', cy: '11.5', r: '1.2' }); break;
    case 'up': add('path', { d: 'M12 19V6 M6 11l6-6 6 6' }); break;
    case 'download': add('path', { d: 'M12 4v11 M7 10.5l5 5 5-5 M5 20h14' }); break;
    case 'tree': add('path', { d: 'M3 3h8v4H3z M11 9h9v4h-9z M11 17h9v4h-9z M7 7v12 M7 11h4 M7 19h4' }); break;
    case 'rows': add('path', { d: 'M4 6h16 M4 12h16 M4 18h16' }); break;
    case 'grid': add('path', { d: 'M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z' }); break;
    case 'expand': add('path', { d: 'M14 4h6v6 M20 4l-7 7 M10 20H4v-6 M4 20l7-7' }); break;
    case 'shrink': add('path', { d: 'M20 10h-6V4 M14 10l7-7 M4 14h6v6 M10 14l-7 7' }); break;
    default: break;
  }
  return svg;
}
let idleBarEl = null;
let idleAction = null;
const idleBarLive = () => idleBarEl !== null && document.body.contains(idleBarEl);
function bumpIdle() {
  if (token && Date.now() - lastPing > 60000) { lastPing = Date.now(); http('GET', '/api/session.state').catch(() => {}); }
  clearTimeout(idleTimer);
  idleDeadline = Date.now() + IDLE_LOCK_MS;
  if (idleBarLive() && idleAction && !idlePaused) idleTimer = setTimeout(() => idleAction(), IDLE_LOCK_MS);
}
for (const type of ['mousemove', 'mousedown', 'keydown', 'wheel', 'touchstart']) document.addEventListener(type, bumpIdle, true);
setInterval(() => {
  if (idleBarEl && !document.body.contains(idleBarEl)) idleBarEl = null;
  if (idleBarEl) idleBarEl.style.width = idlePaused ? '100%' : Math.max(0, Math.min(100, (idleDeadline - Date.now()) / IDLE_LOCK_MS * 100)) + '%';
  if (idlePaused && token && idleBarLive() && Date.now() - lastPing > 60000) { lastPing = Date.now(); http('GET', '/api/session.state').catch(() => {}); }
}, 500);
function idleBar(action = () => lockAllLuggages('Idle for 5 minutes'), title = 'Time left before the open luggages lock themselves') {
  const fill = el('div', { class: 'idlefill' });
  idleBarEl = fill; idleAction = action;
  const box = el('input', { type: 'checkbox', class: 'pausebox', title: 'Enable/disable automatic lock timer' });
  box.checked = idlePaused;
  box.addEventListener('change', () => { idlePaused = box.checked; bumpIdle(); saveSetting('idle_pause', idlePaused); });
  api.call('settings.get').then((c) => { uiSettings = { ...uiSettings, ...c }; idlePaused = !!c.idle_pause; box.checked = idlePaused; bumpIdle(); }).catch(() => {});
  return el('span', { class: 'idlebar', title },
    el('div', { class: 'idletrack' }, fill), el('label', { class: 'pauselabel', title: 'Enable/disable automatic lock timer' }, box, el('span', { class: 'pauseicon' })));
}

// ---------------------------------------------------------------- main
const TABS = [['secrets', 'Secrets'], ['files', 'Files'], ['signatures', 'Signatures'], ['keys', 'Keyslots']];

// The open luggage, in the same framed block as everything else but twice as wide: the left half has the two tabs (Secrets,
// Files), a search bar, the tree and the buttons that add elements; the right half shows the selected element: what we know
// about it, centred groups of buttons (look at it / change it) and, only on request, its content.
function logoBlockWide(...controls) {
  const frame = logoBlock(...controls);
  frame.classList.add('wide');
  const wrapper = frame.querySelector(':scope > .blocks');
  if (wrapper) wrapper.classList.add('fill');
  // The name on one line, centred, with the version label at its right.
  const rows = window.LOGO_LINES;
  const half = rows.length / 2;
  const trim = (part) => tidyArt(part).split('\n');            // each word without its own indent
  const first = trim(rows.slice(0, half)), second = trim(rows.slice(half));
  const width = Math.max(...first.map((l) => l.length));
  const one = first.map((l, n) => l.padEnd(width) + ' ' + second[n]);   // one space: the gap between letters
  const logo = frame.querySelector(':scope > pre.logo:not(.pad)');
  const version = frame.querySelector(':scope > .version');
  const head = el('div', { class: 'headrow' }, el('span'), el('pre', { class: 'logo' }, tidyArt(one)), version);
  logo.replaceWith(head);
  return frame;
}

// Two columns with a thin divider that can be dragged: each column stays between 1/3 and 2/3 of the width. The position
// (the left column's share) is a setting of the web UI luggage; the default is 1/3 - 2/3.
function mainBody(left, right) {
  const body = el('div', { class: 'mainbody' });
  const bar = el('div', { class: 'divider', title: 'Drag to resize the columns' });
  const clamp = (r) => Math.min(2 / 3, Math.max(1 / 3, r));
  const place = (r) => { left.style.flex = `0 0 calc(${(r * 100).toFixed(2)}% - 7px)`; };
  let share = typeof uiSettings.column_split === 'number' ? clamp(uiSettings.column_split) : 1 / 3;
  place(share);
  bar.addEventListener('mousedown', (e) => {
    e.preventDefault();
    const move = (ev) => {
      const box = body.getBoundingClientRect();
      share = clamp((ev.clientX - box.left) / box.width);
      place(share);
    };
    const up = () => {
      document.removeEventListener('mousemove', move); document.removeEventListener('mouseup', up); document.body.classList.remove('resizing');
      saveSetting('column_split', Math.round(share * 10000) / 10000);
    };
    document.body.classList.add('resizing');
    document.addEventListener('mousemove', move); document.addEventListener('mouseup', up);
  });
  body.append(left, bar, right);
  return body;
}

async function showMain(entry) {
  const here = leaveScreen();
  let settings = {};
  try { settings = await api.call('settings.get'); } catch { /* the defaults */ }
  if (here !== screenNumber) return;
  if (!openById(entry.id)) { await showFront(); return; }        // locked meanwhile
  uiSettings = settings;
  idlePaused = !!uiSettings.idle_pause;
  state.tab = 'keys';                 // a luggage opens on its information (the Keyslots tab, nothing selected)
  const view = state.view = makeView(entry);
  state.recent = [entry.id, ...state.recent.filter((x) => x !== entry.id)];
  const left = el('div', { class: 'maincol' });
  const right = el('div', { class: 'maincol detail' });
  mainRight = right;
  const leftBody = el('div', { class: 'maincolbody' });
  const tabs = el('div', { class: 'tabs' });
  async function go(tab) {
    if (!view.alive) return;
    if (tabCleanup) {
      const ok = await tabCleanup();
      if (ok === false || !view.alive) return;
      tabCleanup = null;
    }
    state.tab = tab;
    for (const b of tabs.children) b.classList.toggle('active', b.dataset.tab === tab);
    leftBody.replaceChildren(); right.replaceChildren();
    ({ secrets: secretsTab, files: filesTab, signatures: signaturesTab, keys: keysTab })[tab](view, leftBody, right);
  }
  for (const [id, label] of TABS) tabs.append(el('button', { 'data-tab': id, text: label, onclick: () => go(id) }));
  left.append(leftBody);
  const footer = el('div', { class: 'bottomrow', 'data-footer': '1' },
    el('span', { class: 'luggagebar' }, luggageSwitch().node, idleBar()),
    el('span', { class: 'rightpair' },
      el('button', { class: 'block kind reset', text: 'Lock GUI', title: 'Lock every open luggage and the GUI', onclick: () => guardedLockGui() })));
  const page = el('div', { class: 'front' });
  const frame = logoBlockWide(tabs, mainBody(left, right), footer);
  // Maximize / restore, at the top right corner of the main box: kept in the web UI luggage like the other layout settings.
  const maxBtn = el('button', { class: 'maxbtn' });
  const applyMax = () => {
    const on = !!uiSettings.maximized;
    page.classList.toggle('maxed', on); frame.classList.toggle('maxed', on);
    maxBtn.replaceChildren(svgIcon(on ? 'shrink' : 'expand'));
    maxBtn.title = on ? 'Back to the normal size' : 'Use the whole window';
  };
  maxBtn.addEventListener('click', () => { saveSetting('maximized', !uiSettings.maximized); applyMax(); });
  applyMax();
  frame.append(maxBtn);
  page.append(frame);
  render(page);
  go('keys');
  bumpIdle();
  if (entry.notices.length) view.ui.messageDialog(entry.notices.splice(0).join('\n'), 'While you were away from this luggage');
}
async function guardedLockGui() {
  const here = screenNumber;
  if (!(await mayLeave()) || here !== screenNumber) return;
  lockGui();
}

// ---------------------------------------------------------------- Secrets tab
// Left: search, the tree of secrets (on "/" in their names), "New secret". Right: the selected secret's meta information,
// then Show / Copy... / QR code..., then Edit / Rename / Delete; its text appears only after Show or Edit.
function secretsTab(view, leftRoot, rightRoot) {
  const { confirmDialog, promptText, note, guarded, writeFollowingLink } = view.ui;
  const s = { names: [], filter: '', current: null, original: '', open: new Set(), mode: 'hidden', view: uiSettings.secrets_view === 'flat' ? 'flat' : 'tree' };
  const search = el('input', { placeholder: 'Search by name (* ? [ for a glob)', spellcheck: 'false' });
  const list = el('div', { class: 'list' });
  const meta = el('div', { class: 'meta' });
  const editor = el('textarea', { class: 'reservebox', spellcheck: 'false', autocomplete: 'off' });
  const viewer = el('div', { class: 'reservebox secretview' });     // read-only display: "key:" parts are click-to-copy
  // "name: value" lines (the first colon splits; a "://" right after it is part of a link, not a field): the name is
  // accented and copies the value to the clipboard (cleared after CLIPBOARD_SECONDS, like Copy...).
  function drawViewer(text) {
    const lines = text.split('\n').map((line) => {
      const m = /^(\s*)([^:\s][^:]*?:)(?!\/\/)(.*)$/.exec(line);
      const row = el('div', { class: 'svline' });
      if (!m) { row.textContent = line === '' ? '\u200b' : line; return row; }
      const value = m[3].replace(/^\s+/, '').trimEnd();
      const key = el('span', { class: 'svkey', text: m[2], title: value ? 'Click to copy the value' : '' });
      if (value) key.addEventListener('click', async () => {
        try {
          await api.copyWithExpiry(value, CLIPBOARD_SECONDS);
          note(`"${m[2].slice(0, -1)}" is copied. The clipboard is cleared in ${CLIPBOARD_SECONDS} s.`);
        } catch { note('The browser refused to copy.'); }
      });
      row.append(m[1], key, line.slice(m[1].length + m[2].length));
      return row;
    });
    viewer.replaceChildren(...lines);
  }
  const dirty = () => s.current !== null && s.mode === 'edit' && editor.value !== s.original;
  const b = {};
  const qrBox = el('div', { class: 'qrbox' });       // QR codes of fields of the shown secret (on request; dropped with the selection)
  let qrFor = null;
  const panel = el('div', { class: 'sigform secretspanel' });       // Export / Import: they take over the right column
  const body = el('div', { class: 'detailbody' });
  // The "key:" fields of a secret, like the viewer reads them (the first colon splits; "://" is part of a link).
  const fieldKeys = (text) => {
    const keys = [];
    for (const line of (text || '').split('\n')) {
      const m = /^\s*([^:\s][^:]*?:)(?!\/\/)\s*(\S.*)$/.exec(line);
      if (m && !keys.includes(m[1])) keys.push(m[1]);
    }
    return keys;
  };
  // The value of the first "key:" line of the shown secret (what Copy... copies).
  const fieldValue = (key) => {
    for (const line of (s.original || '').split('\n')) {
      const m = /^\s*([^:\s][^:]*?:)(?!\/\/)\s*(\S.*)$/.exec(line);
      if (m && m[1] === key) return m[2].trimEnd();
    }
    return '';
  };

  function refreshDetail() {
    const on = s.current !== null;
    const edit = s.mode === 'edit';
    meta.replaceChildren(...(on ? [
      el('div', { class: 'fname', text: s.current + (dirty() ? '  (unsaved)' : '') }),
      kvTable([['Index', String(s.names.indexOf(s.current))], ['Lines', String(s.original.split('\n').length)],
        ['Size', `${new TextEncoder().encode(s.original).length} bytes`]]),
    ] : [el('div', { class: 'muted', text: 'Select a secret, or create a new one.' })]));
    b.groupShow.style.display = on ? 'flex' : 'none';
    b.groupCrud.style.display = on ? 'flex' : 'none';
    b.show.textContent = s.mode === 'show' ? 'Hide' : 'Show';
    b.show.disabled = edit && dirty();
    b.copy.disabled = !fieldKeys(s.original).length;
    b.qr.disabled = !fieldKeys(s.original).length;
    if (qrFor !== s.current) clearQr();
    // The box below the buttons is always there (the rest of the column is reserved for it): the view does not change size
    // as secrets are selected, shown or hidden. While hidden it is empty and disabled.
    editor.disabled = !on || s.mode === 'hidden';
    editor.placeholder = !on ? 'No secret selected.' : s.mode === 'hidden' ? 'The secret is hidden. Press Show to display it.' : '';
    editor.style.visibility = on && s.mode === 'hidden' ? 'hidden' : '';       // hidden secret: no box at all (its room stays reserved)
    editor.readOnly = s.mode !== 'edit';
    const viewing = on && s.mode === 'show';
    if (viewing) drawViewer(s.original); else viewer.replaceChildren();
    viewer.style.display = viewing ? '' : 'none';
    editor.style.display = viewing ? 'none' : '';
    b.editBar.style.display = on && edit ? 'flex' : 'none';
    b.save.disabled = !dirty(); b.revert.disabled = !dirty();
  }
  // The secrets as a tree on "/" in their names, like the Files tab: "mail/work/bank" is a secret "bank" in
  // the folder "work" of the folder "mail". A name can be both a secret and a folder ("a" and "a/b").
  function buildTree(names) {
    const top = { path: null, children: new Map(), secret: null, index: -1 };
    names.forEach((name, i) => {
      let node = top;
      for (const part of name.split('/')) {
        if (!node.children.has(part)) node.children.set(part, { path: node.path === null ? part : node.path + '/' + part, children: new Map(), secret: null, index: -1 });
        node = node.children.get(part);
      }
      node.secret = name; node.index = i;
    });
    return top;
  }
  function drawFlat() {
    const match = nameMatcher(s.filter);
    const names = s.names.filter((n) => match(n)).sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
    list.replaceChildren(...names.map((name) => el('div', { class: 'item' + (name === s.current ? ' sel' : ''), title: name, onclick: () => select(name) }, name)));
    if (!names.length) list.append(el('div', { class: 'item muted', text: s.filter ? 'No secrets match.' : 'No secrets stored.' }));
  }
  function drawList() {
    if (s.view === 'flat') return drawFlat();
    const match = nameMatcher(s.filter);
    const top = buildTree(s.names);
    const hit = (node) => (node.hit = (node.secret !== null && match(node.secret)) || [...node.children.values()].map(hit).some(Boolean));
    hit(top);
    const rows = [];
    (function walk(node, depth) {
      const kids = [...node.children.entries()].sort(([a, x], [c, y]) =>
        (x.children.size > 0) === (y.children.size > 0) ? a.toLowerCase().localeCompare(c.toLowerCase()) : x.children.size > 0 ? -1 : 1);
      for (const [part, child] of kids) {
        if (s.filter && !child.hit) continue;
        const folder = child.children.size > 0;
        const open = folder && (s.filter || s.open.has(child.path));
        const toggle = () => { s.open.has(child.path) ? s.open.delete(child.path) : s.open.add(child.path); drawList(); };
        const caret = el('span', { class: 'caret', text: folder ? (open ? '▾ ' : '▸ ') : '  ',
          onclick: folder && !s.filter ? (e) => { e.stopPropagation(); toggle(); } : null });
        rows.push(el('div', {
          class: 'item' + (child.secret !== null && child.secret === s.current ? ' sel' : ''),
          onclick: () => { if (child.secret !== null) select(child.secret); else if (folder && !s.filter) toggle(); },
        }, '  '.repeat(depth), caret,
          part || '/'));
        if (open) walk(child, depth + 1);
      }
    })(top, 0);
    list.replaceChildren(...rows);
    if (!rows.length) list.append(el('div', { class: 'item muted', text: s.filter ? 'No secrets match.' : 'No secrets stored.' }));
  }
  async function reload() {
    s.names = (await view.call('secrets.list')).map((x) => x.name);
    drawList(); refreshDetail();
  }
  async function leave() {          // false: the user wants to stay
    if (!dirty()) return true;
    return confirmDialog(`Discard the unsaved changes to ${s.current}?`, { yes: 'Discard', danger: true });
  }
  function clearSelection() { editor.value = ''; s.current = null; s.original = ''; s.mode = 'hidden'; }
  async function select(name) {
    dismissRightPanel();
    closePanel();
    if (name === s.current) return;
    if (!(await leave())) return;
    await guarded(async () => {
      const text = await view.call('secrets.get', { name });   // read for the meta information; shown only on request
      s.current = name; s.original = text; s.mode = 'hidden'; editor.value = '';
      const parts = name.split('/'); for (let k = 1; k < parts.length; k++) s.open.add(parts.slice(0, k).join('/'));   // show it in the tree
      drawList(); refreshDetail();
    }, { what: 'Opening the secret' });
  }
  function showOrHide() {
    clearQr();
    if (s.mode === 'show' || s.mode === 'edit') { s.mode = 'hidden'; editor.value = ''; }
    else { s.mode = 'show'; editor.value = s.original; }
    refreshDetail();
  }
  function startEdit() { s.mode = 'edit'; editor.value = s.original; refreshDetail(); editor.focus(); }
  async function save() {
    await guarded(async () => {
      await view.call('secrets.set', { name: s.current, text: editor.value });
      s.original = editor.value; s.mode = 'hidden'; editor.value = ''; refreshDetail(); note('Saved.');
    }, { what: 'Saving' });
  }
  async function newSecret() {
    if (!(await leave())) return;
    const name = await promptText('Name of the new secret', '', { title: 'New secret', yes: 'Create', note: 'Use a/b to put the secret b in the group a.' });
    if (!name || !name.trim()) return;
    await guarded(async () => {
      if (s.names.includes(name)) throw new Error(`A secret named ${name} already exists.`);
      await view.call('secrets.set', { name, text: '' });
      await reload(); s.current = null; await select(name); startEdit();
    }, { what: 'Creating the secret' });
  }
  async function rename() {
    if (!(await leave())) return;
    const next = await promptText('New name', s.current, { title: 'Rename', yes: 'Rename', note: 'Use a/b to put the secret b in the group a.' });
    if (!next || next === s.current) return;
    await guarded(async () => {
      await view.call('secrets.rename', { name: s.current, new_name: next });
      s.current = next; await reload();
    }, { what: 'Renaming' });
  }
  async function del() {
    if (!(await confirmDialog(`Delete the secret ${s.current}? This cannot be undone.`, { yes: 'Delete', danger: true }))) return;
    await guarded(async () => {
      await view.call('secrets.delete', { name: s.current });
      clearSelection(); await reload();
    }, { what: 'Deleting' });
  }
  async function copyField(key) {
    const value = fieldValue(key);
    if (!value) return;
    try {
      await api.copyWithExpiry(value, CLIPBOARD_SECONDS);
      note(`"${key.slice(0, -1)}" is copied. The clipboard is cleared in ${CLIPBOARD_SECONDS} s.`);
    } catch { note('The browser refused to copy.'); }
  }
  function clearQr() { qrBox.replaceChildren(); qrFor = null; body.classList.remove('qrshown'); }
  function closePanel() { panel.replaceChildren(); body.classList.remove('paneled'); }
  function openPanel(...nodes) { panel.replaceChildren(...nodes); body.classList.add('paneled'); }
  const pathInput = (placeholder) => el('input', { class: 'mono', placeholder, spellcheck: 'false', autocomplete: 'off' });
  const pathRow = (label, input, browse) => el('div', { class: 'sigfield' }, el('div', { class: 'siglabel', text: label }),
    el('div', { class: 'sigrow' }, input, browse));
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  async function startPanel() {                      // the user may be editing: ask first; nothing stays shown
    if (!(await leave())) return false;
    clearSelection(); clearQr(); drawList(); refreshDetail();
    return true;
  }
  // Export: an UNENCRYPTED csv of the secrets, where the user says (the right column asks for it, as for the files).
  async function openExport() {
    const current = s.current;
    if (!(await startPanel())) return;
    const path = pathInput('Path of the csv file to write');
    path.value = (state.root || '.').replace(/\/$/, '') + '/secrets.csv';
    const scope = el('select', { class: 'importdest', title: 'Which secrets go into the file' },
      el('option', { value: '', text: `All the secrets (${s.names.length})` }),
      ...(current ? [el('option', { value: current, text: `Only ${current}` })] : []));
    const out = el('div', { class: 'sigresult' });
    const browse = el('button', { text: 'Browse...', title: 'Choose the folder; the file name stays', onclick: () => guarded(async () => {
      const r = await view.wait(http('POST', '/api/disk.choose_folder', { start: path.value ? dirname(path.value) : state.root }));
      if (r.path) path.value = r.path.replace(/\/$/, '') + '/' + (basename(path.value) || 'secrets.csv');
    }, { what: 'Opening the folder chooser' }) });
    const go = el('button', { class: 'block danger', text: 'Export, UNENCRYPTED', onclick: () => guarded(async () => {
      const target0 = path.value.trim();
      if (!target0) throw new Error('Give the path of the csv file to write.');
      let result = null;
      const call = (target, overwrite) => view.call('secrets.export_csv', { disk_path: target, name: scope.value || null, overwrite });
      const written = await writeFollowingLink(target0, async (target) => {
        try { result = await call(target, false); } catch (err) {
          if (err.code !== 'exists') throw err;
          if (!(await confirmDialog(`${err.message}\nOverwrite?`, { yes: 'Overwrite', danger: true }))) return false;
          result = await call(target, true);
        }
      });
      if (written === null) return;
      out.className = 'sigresult warn';
      out.textContent = `${plural(result.count, 'secret')} written, UNENCRYPTED, to ${written}. Delete the file when you are done with it.`;
    }, { what: 'Exporting' }) });
    openPanel(el('div', { class: 'fname', text: 'Export secrets' }),
      el('div', { class: 'box unenc' }, el('b', { text: 'The file is NOT encrypted. ' }),
        'It holds the names and the full text of the secrets, passwords included, readable by anyone who can read the file. It is made for your user only; delete it as soon as you no longer need it.'),
      el('div', { class: 'sigfield' }, el('div', { class: 'siglabel', text: 'Secrets to export' }), scope),
      pathRow('Destination file (csv: name, text)', path, browse),
      el('div', { class: 'rgroup' }, go, el('button', { class: 'block', text: 'Close', onclick: closePanel })), out);
  }
  // Import: a csv (two columns per row, name and text); what already exists is overwritten only after asking.
  async function openImport() {
    if (!(await startPanel())) return;
    const path = pathInput('Path of the csv file to read');
    const out = el('div', { class: 'sigresult' });
    const browse = el('button', { text: 'Browse...', onclick: () => guarded(async () => {
      const r = await view.wait(http('POST', '/api/disk.choose_file', { any: true, start: path.value ? dirname(path.value) : state.root }));
      if (r.path) path.value = r.path;
    }, { what: 'Opening the file chooser' }) });
    const go = el('button', { class: 'block', text: 'Import', onclick: () => guarded(async () => {
      const file = path.value.trim();
      if (!file) throw new Error('Give the path of the csv file to read.');
      const info = await view.call('secrets.import_csv', { disk_path: file, dry_run: true });
      if (!info.count) throw new Error('The file holds no secrets (two columns per row: name and text). Nothing was imported.');
      if (info.overwrite) {
        const names = info.overwrite_names.join(', ') + (info.overwrite > info.overwrite_names.length ? ', ...' : '');
        if (!(await confirmDialog(`${info.overwrite} of the ${info.count} secrets in the file already exist and would be OVERWRITTEN:\n${names}`,
          { yes: 'Overwrite and import', danger: true }))) return;
      }
      const r = await view.call('secrets.import_csv', { disk_path: file, replace: info.overwrite > 0 });
      await reload();
      out.className = 'sigresult okmsg';
      out.textContent = `Imported ${plural(r.imported, 'secret')}` + (r.skipped_count ? `; ${plural(r.skipped_count, 'row')} skipped (fewer than two columns, or no name)` : '') + '.';
    }, { what: 'Importing' }) });
    openPanel(el('div', { class: 'fname', text: 'Import secrets' }),
      el('div', { class: 'muted', text: 'A csv file with two columns per row: the name and the text of each secret (what Export secrets writes).' }),
      pathRow('Source file', path, browse),
      el('div', { class: 'rgroup' }, go, el('button', { class: 'block', text: 'Close', onclick: closePanel })), out);
  }
  // QR code of one field of the shown secret (pass: by default): drawn here from the server's matrix, never written anywhere.
  function drawQr(codes, key) {
    qrBox.replaceChildren(...codes.map((c, i) => {
      const n = c.rows.length, cell = Math.max(3, Math.floor(210 / n));
      const canvas = el('canvas', { class: 'qrcanvas', width: n * cell, height: n * cell, title: `QR code of ${key}` });
      const g = canvas.getContext('2d');
      g.fillStyle = '#fff'; g.fillRect(0, 0, n * cell, n * cell); g.fillStyle = '#000';
      c.rows.forEach((row, y) => { for (let x = 0; x < n; x++) if (row[x] === '1') g.fillRect(x * cell, y * cell, cell, cell); });
      return el('div', { class: 'qrone' }, el('div', { class: 'muted', text: codes.length > 1 ? `${key} (${i + 1} of ${codes.length})` : key }), canvas);
    }), el('button', { text: 'Hide QR', onclick: clearQr }));
    qrFor = s.current; body.classList.add('qrshown');
  }
  async function showQr(key) {
    await guarded(async () => {
      const r = await view.call('secrets.qr', { name: s.current, prefix: key });
      if (!r.codes.length) { note(`No ${key} line to make a QR code from.`); return; }
      drawQr(r.codes, key);
    }, { what: 'Making the QR code' });
  }
  function popMenu(anchor, items) {
    const pop = el('div', { class: 'pop' }, ...items.map((it) => el('div', { onclick: () => { pop.remove(); it.run(); } }, it.label)));
    pop.style.position = 'fixed'; pop.style.visibility = 'hidden';
    document.body.append(pop);   // not inside the button group: it would be laid out as one more row of it
    const r = anchor.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight, m = 8;
    const left = Math.max(m, Math.min(r.left, window.innerWidth - w - m));
    const top = r.bottom + 2 + h <= window.innerHeight - m ? r.bottom + 2 : Math.max(m, r.top - h - 2);
    pop.style.left = `${left}px`; pop.style.top = `${top}px`; pop.style.bottom = 'auto'; pop.style.visibility = '';
    const away = (e) => { if (!pop.contains(e.target)) { pop.remove(); document.removeEventListener('mousedown', away, true); } };
    setTimeout(() => document.addEventListener('mousedown', away, true), 0);
  }
  function copyMenu() {                               // like qrMenu: the lines of the secret, or the one line it has
    const keys = fieldKeys(s.original);
    if (!keys.length) return;
    if (keys.length === 1) return copyField(keys[0]);
    popMenu(b.copy, keys.map((key) => ({ label: key, run: () => copyField(key) })));
  }
  function qrMenu() {
    const keys = fieldKeys(s.original);
    if (!keys.length) return;
    if (keys.length === 1) return showQr(keys[0]);
    popMenu(b.qr, keys.map((key) => ({ label: key, run: () => showQr(key) })));
  }
  function genMenu() {
    const pop = el('div', { class: 'pop' }, ...GENERATE_KINDS.map(([kind, label], i) =>
      el('div', { onclick: async () => {
        pop.remove();
        await guarded(async () => {
          const pw = await view.wait(api.call('secrets.generate', { kind }));  // (needs no luggage)
          editor.setRangeText(pw, editor.selectionStart, editor.selectionEnd, 'end');
          editor.focus(); refreshDetail();
        }, { what: 'Generating' });
      } }, `${i + 1}  ${label}`)));
    // Fixed to the viewport and clamped inside it, so it never widens or lengthens the column (no extra scrollbar).
    pop.style.position = 'fixed'; pop.style.visibility = 'hidden';
    b.gen.parentNode.append(pop);
    const r = b.gen.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight, m = 8;
    const left = Math.max(m, Math.min(r.left, window.innerWidth - w - m));
    const top = r.top - h - 2 >= m ? r.top - h - 2 : Math.min(r.bottom + 2, Math.max(m, window.innerHeight - h - m));
    pop.style.left = `${left}px`; pop.style.top = `${top}px`; pop.style.bottom = 'auto'; pop.style.visibility = '';
    const away = (e) => { if (!pop.contains(e.target)) { pop.remove(); document.removeEventListener('mousedown', away, true); } };
    setTimeout(() => document.addEventListener('mousedown', away, true), 0);
  }

  b.show = el('button', { class: 'block', text: 'Show', onclick: showOrHide });
  b.copy = el('button', { class: 'block', text: 'Copy...', title: 'Copy the value of a "name: value" line (user:, pass:, ...) to the clipboard', onclick: copyMenu });
  b.qr = el('button', { class: 'block', text: 'QR code...', title: 'Show a QR code of a "name: value" line, to scan it with a phone', onclick: qrMenu });
  b.edit = el('button', { class: 'block', text: 'Edit', onclick: startEdit });
  b.rename = el('button', { class: 'block', text: 'Rename', onclick: rename });
  b.del = el('button', { class: 'block danger', text: 'Delete', onclick: del });
  b.save = el('button', { text: 'Save', onclick: save });
  b.revert = el('button', { text: 'Revert', title: 'Discard the changes and leave the edit mode', onclick: () => { editor.value = s.original; s.mode = 'show'; refreshDetail(); } });
  b.gen = el('button', { text: 'Generate...', onclick: genMenu });
  b.groupShow = el('div', { class: 'rgroup' }, b.show, b.copy, b.qr);
  b.groupCrud = el('div', { class: 'rgroup crudgroup' }, b.edit, b.rename, b.del);
  b.editBar = el('div', { class: 'btngroup' }, b.save, b.revert, el('span', { class: 'menu' }, b.gen));
  editor.addEventListener('input', refreshDetail);
  editor.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 's' && s.mode === 'edit') { e.preventDefault(); if (dirty()) save(); } });
  search.addEventListener('input', () => { s.filter = search.value; drawList(); });

  const viewBtn = el('button', { class: 'squarebtn' });
  const drawViewBtn = () => {
    viewBtn.replaceChildren(svgIcon(s.view === 'tree' ? 'tree' : 'rows'));
    viewBtn.title = s.view === 'tree' ? 'Tree view (click for plain names)' : 'Plain names (click for the tree view)';
  };
  viewBtn.addEventListener('click', () => { s.view = s.view === 'tree' ? 'flat' : 'tree'; saveSetting('secrets_view', s.view); drawViewBtn(); drawList(); });
  drawViewBtn();
  leftRoot.append(el('div', { class: 'head' }, search, viewBtn), list,
    el('div', { class: 'head addbar' }, el('button', { text: 'New secret', onclick: newSecret }),
      el('button', { text: 'Import secrets', title: 'Read secrets from a csv file', onclick: openImport }),
      el('button', { text: 'Export secrets', title: 'Write the secrets to an UNENCRYPTED csv file', onclick: openExport })));
  body.append(meta, b.groupShow, b.groupCrud, newNoteSlot(), qrBox, editor, viewer, b.editBar, panel);
  rightRoot.append(body);
  const wipe = () => {                      // the text is dropped when leaving the tab, the luggage, or locking
    clearSelection(); clearQr(); closePanel();
    viewer.replaceChildren(); meta.replaceChildren(); list.replaceChildren(); s.names = [];
    return true;
  };
  tabCleanup = (mode) => (mode === 'force' ? wipe() : leave().then((ok) => (ok ? wipe() : false)));
  guarded(reload, { what: 'Listing secrets' });
}

// ---------------------------------------------------------------- Files tab
function filesTab(view, leftRoot, rightRoot) {
  const { confirmDialog, messageDialog, promptText, note, guarded, writeFollowingLink } = view.ui;
  const f = { rows: [], expanded: new Set(['/']), selected: '/', filter: '', view: uiSettings.files_view === 'icons' ? 'icons' : 'tree', cwd: '/' };
  const search = el('input', { placeholder: 'Search by name', spellcheck: 'false' });
  const tree = el('div', { class: 'list tree' });
  const preview = el('div', { class: 'previewbox' });
  const detail = el('div', { class: 'filedetail' });
  const metaBox = el('div', { class: 'metabox' });
  const ROOT = { path: '/', type: 'dir', size: 0 };         // the root folder: a row of its own, selectable and extractable
  const rowOf = (p) => (p === '/' ? ROOT : f.rows.find((r) => r.path === p));
  const nameOf = (r) => (r.path === '/' ? '/ (root)' : basename(r.path));

  function visibleRows() {
    const match = nameMatcher(f.filter);
    const byPath = new Map(f.rows.map((r) => [r.path, r]));
    const keep = new Set(['/']);
    if (f.filter) {
      for (const r of f.rows) if (match(basename(r.path))) { for (let p = r.path; p !== '/'; p = parentOf(p)) keep.add(p); keep.add(r.path); }
    }
    const children = new Map();
    for (const r of f.rows) { const p = parentOf(r.path); (children.get(p) || children.set(p, []).get(p)).push(r); }
    const out = [[ROOT, 0]];
    (function walk(dir, depth) {
      for (const r of (children.get(dir) || []).sort((a, b) => (a.type === b.type ? a.path.localeCompare(b.path) : a.type === 'dir' ? -1 : 1))) {
        if (f.filter && !keep.has(r.path)) continue;
        out.push([r, depth]);
        if (r.type === 'dir' && (f.filter || f.expanded.has(r.path))) walk(r.path, depth + 1);
      }
    })('/', 1);
    return out;
  }
  // The icon view (like a file manager's icons): the folder being looked at as tiles, a folder icon, a PDF icon, an image icon
  // or a plain file icon each (no thumbnails), a bar with Up and the path above. A click on a folder goes into it, a click on a
  // file selects it exactly as in the tree; with a search text, the matches from the whole luggage are shown as tiles.
  function iconFor(r) { return r.type === 'dir' ? 'folder' : IMAGE_EXT.test(r.path) ? 'image' : /\.pdf$/i.test(r.path) ? 'pdf' : 'file'; }
  function drawIcons() {
    const match = nameMatcher(f.filter);
    if (!rowOf(f.cwd) && f.cwd !== '/') f.cwd = '/';
    const entries = (f.filter ? f.rows.filter((r) => match(basename(r.path))) : f.rows.filter((r) => parentOf(r.path) === f.cwd))
      .sort((a, b) => (a.type === b.type ? basename(a.path).toLowerCase().localeCompare(basename(b.path).toLowerCase()) : a.type === 'dir' ? -1 : 1));
    const up = el('button', { class: 'squarebtn', title: 'Up one folder', disabled: f.cwd === '/' || !!f.filter, onclick: () => {
      f.cwd = parentOf(f.cwd); f.selected = f.cwd; dismissRightPanel(); const r = rowOf(f.cwd); if (r) showFile(r); else clearPreview(); drawTree();
    } }, svgIcon('up'));
    const bar = el('div', { class: 'iconbar' }, up, el('span', { class: 'iconpath', title: f.cwd, text: f.filter ? `Search results (${entries.length})` : f.cwd }));
    const tiles = entries.map((r) => {
      const tile = el('div', {
        class: 'tile' + (r.path === f.selected ? ' sel' : ''), title: r.path,
        onclick: () => {
          dismissRightPanel();
          f.selected = r.path;
          if (r.type === 'dir') { f.cwd = r.path; f.filter = ''; search.value = ''; }
          showFile(r);
          drawTree();
        },
        ondblclick: () => { if (r.type === 'file') display(r); },
      }, svgIcon(iconFor(r), 'big'), el('span', { class: 'tilename', text: basename(r.path) }));
      return tile;
    });
    tree.replaceChildren(bar, el('div', { class: 'tilegrid' }, ...tiles));
    if (!tiles.length) tree.append(el('div', { class: 'item muted', text: f.filter ? 'No files match.' : 'This folder is empty.' }));
    refreshButtons();
  }
  function drawTree() {
    if (f.view === 'icons') return drawIcons();
    const rows = visibleRows();
    tree.replaceChildren(
      ...rows.map(([r, depth]) => {
        const open = r.type === 'dir' && (f.filter || r.path === '/' || f.expanded.has(r.path));      // the root is always open
        const row = el('div', {
          class: 'item row' + (r.path === f.selected ? ' sel' : ''),
          onclick: () => {
            dismissRightPanel();
            f.selected = r.path;
            if (r.type === 'dir' && !f.filter && r.path !== '/') { f.expanded.has(r.path) ? f.expanded.delete(r.path) : f.expanded.add(r.path); }
            showFile(r);
            drawTree();
          },
          ondblclick: () => { if (r.type === 'file') display(r); },
        }, '  '.repeat(depth) + (r.type === 'dir' ? (open ? '▾ ' : '▸ ') : '  ') + nameOf(r),
        el('span', { class: 'size', text: r.type === 'file' ? humanSize(r.size) : '' }));
        return row;
      }));
    if (f.filter ? rows.length <= 1 : !f.rows.length) tree.append(el('div', { class: 'item muted', text: f.filter ? 'No files match.' : 'No files stored.' }));
    refreshButtons();
  }
  function targetDir() { const r = rowOf(f.selected); return !r || r.type === 'dir' ? f.selected : parentOf(r.path); }

  async function reload() { f.rows = await view.call('files.tree'); drawTree(); }
  async function importPaths(paths, dir) {
    note(`Importing ${paths.length === 1 ? basename(paths[0]) : paths.length + ' items'}...`, 0);
    try {
      // All or nothing: the server refuses the whole import if any name would be overwritten, and undoes it if it fails half-way.
      // A file keeps its name inside the destination folder; a folder is imported inside it (the library's rule).
      await view.call('files.import_many', { disk_paths: paths, virtual_path: dir });
      note('Import finished.');
    } catch (err) {
      if (err.viewGone) return;
      note('');
      await messageDialog(err.message, err.code === 'exists' || err.code === 'bad_path' ? 'Nothing was imported' : 'Import failed');
    }
    await reload();
  }
  // A dropdown of the folders of the luggage (the root included), starting at the selected folder (or the folder of the
  // selected file); clicking in the tree while a panel is open changes it.
  function dirSelect(title) {
    const dirs = ['/', ...f.rows.filter((r) => r.type === 'dir').map((r) => r.path).sort((a, b) => a.localeCompare(b))];
    const select = el('select', { class: 'importdest', title }, ...dirs.map((d) => el('option', { value: d, text: d })));
    const setDest = (d) => { if (dirs.includes(d)) select.value = d; };
    setDest(targetDir());
    return { select, setDest };
  }
  // + Dir: the parent folder (any, the root included) and the name of the new folder, in the right column.
  function showNewDirPanel() {
    if (blobUrl) { URL.revokeObjectURL(blobUrl); blobUrl = null; }
    if (pdfDoc) { pdfDoc.destroy(); pdfDoc = null; }
    preview.replaceChildren(); preview.style.display = 'none';
    const { select, setDest } = dirSelect('Folder that will contain the new folder');
    const name = el('input', { placeholder: 'Name of the new folder', spellcheck: 'false', title: 'Use a/b to create the folder b inside a new folder a' });
    const leave = () => { importPanel = null; preview.style.display = ''; const r = rowOf(f.selected); if (r && f.selected !== '/') showFile(r); else clearPreview(); };
    const create = async () => {
      const n = name.value.trim();
      if (!n) { name.focus(); return; }
      const to = select.value;
      importPanel = null; preview.style.display = '';
      clearPreview();
      await guarded(async () => { await view.call('files.mkdir', { virtual_path: joinVirtual(to, n) }); f.expanded.add(to); f.selected = joinVirtual(to, n); await reload(); note(`Created ${joinVirtual(to, n)}.`); },
        { what: 'Creating the folder' });
    };
    name.addEventListener('keydown', (e) => { if (e.key === 'Enter') create(); });
    metaBox.replaceChildren(el('div', { class: 'meta' }, el('div', { class: 'fname', text: 'New folder' }),
      el('div', { class: 'importlabel', text: 'Parent folder in the luggage' }), select,
      el('div', { class: 'importlabel', text: 'Name' }), name));
    detail.replaceChildren(el('div', { class: 'rgroup' },
      el('button', { class: 'block', text: 'Create', onclick: create }),
      el('button', { class: 'block', text: 'Cancel', onclick: leave })));
    importPanel = { setDest };
    name.focus();
  }
  // Import: what the system dialog chose is listed in the right column (with the total size) and the destination folder
  // is picked in a dropdown (the selected folder, or the folder of the selected file, to begin with); only then it is imported.
  let importPanel = null;
  async function showImportPanel(paths) {
    paths = (paths || []).filter(Boolean);
    if (!paths.length) return;
    let stats = null;
    try { stats = await view.wait(http('POST', '/api/disk.stat_paths', { paths })); } catch (err) { if (err.viewGone) return; /* the totals are a courtesy */ }
    if (blobUrl) { URL.revokeObjectURL(blobUrl); blobUrl = null; }
    if (pdfDoc) { pdfDoc.destroy(); pdfDoc = null; }
    preview.replaceChildren(); preview.style.display = 'none';       // no empty display box while importing
    const itemOf = (path) => (stats ? stats.items.find((i) => i.path === path || i.path === path.replace(/\/+$/, '')) : null);
    const lines = [];
    for (const path of paths) {
      const it = itemOf(path);
      lines.push(el('div', { class: 'importitem importtop', title: path, text: path + (it && it.kind === 'dir' ? '/' : '') + (it && it.kind === 'missing' ? '  (not found)' : '') }));
      if (it && it.kind === 'dir') {         // a folder: what it holds fills the list (it is imported as a folder, inside the destination)
        for (const e of it.entries || []) lines.push(el('div', { class: 'importitem importsub', title: e, text: e }));
        if (it.more_entries > 0) lines.push(el('div', { class: 'importitem importsub', text: `... and ${it.more_entries} more files` }));
      }
    }
    const list = el('div', { class: 'importlist' }, ...lines);
    const { select: dest, setDest } = dirSelect('Folder of the luggage that receives the import');
    const totals = stats
      ? [['Items', String(paths.length)], ['Files', `${stats.total_files}${stats.truncated ? '+' : ''}`],
         ['Total size', humanSize(stats.total_size) + (stats.truncated ? '+' : '')]]
      : [['Items', String(paths.length)]];
    metaBox.replaceChildren(el('div', { class: 'meta' }, el('div', { class: 'fname', text: 'Import' }), list, kvTable(totals),
      el('div', { class: 'importlabel', text: 'Destination folder in the luggage' }), dest));
    const leave = () => { importPanel = null; preview.style.display = ''; const r = rowOf(f.selected); if (r && f.selected !== '/') showFile(r); else clearPreview(); };
    detail.replaceChildren(el('div', { class: 'rgroup' },
      el('button', { class: 'block', text: 'Import', onclick: () => { const to = dest.value; importPanel = null; preview.style.display = ''; clearPreview(); importPaths(paths, to); } }),
      el('button', { class: 'block', text: 'Cancel', onclick: leave })));
    importPanel = { setDest };
  }
  // The system's own file / folder chooser (on the machine running this server); without one, the typed path.
  async function chooseForImport(folder) {
    await guarded(async () => {
      let paths;
      try {
        const r = await view.wait(http('POST', folder ? '/api/disk.choose_folder' : '/api/disk.choose_files',
          { start: state.root, title: folder ? 'Folder to import' : 'Files to import' }));
        paths = folder ? (r.path ? [r.path] : []) : r.paths;
      } catch (err) {
        if (err.code !== 'no_chooser') throw err;
        const p = folder ? await api.chooseImportFolder(promptText) : await api.chooseImportFiles(promptText);
        paths = folder ? (p ? [p] : []) : p;
      }
      await showImportPanel(paths);
    }, { what: 'Choosing what to import' });
  }
  tree.addEventListener('click', (e) => { if (e.target === tree || e.target.classList.contains('tilegrid')) { f.selected = f.view === 'icons' ? f.cwd : '/'; if (f.view === 'icons' && rowOf(f.cwd)) showFile(rowOf(f.cwd)); else clearPreview(); drawTree(); } });   // empty space: the top
  // No drag and drop here (no moving by dragging, no highlight); only stop the browser from opening a file dropped on the page.
  tree.addEventListener('dragover', (e) => e.preventDefault());
  tree.addEventListener('drop', (e) => e.preventDefault());

  const IMAGE_EXT = /\.(png|jpe?g|gif|webp|bmp|svg|ico)$/i;
  const TEXT_EXT = /\.(txt|md|csv|tsv|json|ya?ml|toml|ini|cfg|conf|log|xml|html?|css|js|py|sh|c|h|cpp|java|rs|go|tex|rst|sql)$/i;
  const kindOf = (path) => IMAGE_EXT.test(path) ? 'image' : TEXT_EXT.test(path) ? 'text' : /\.pdf$/i.test(path) ? 'PDF'
    : /\.(docx?|xlsx?|pptx?|odt|ods|odp)$/i.test(path) ? 'office document' : 'file';
  // The selected file: its name and size, centred, and a button to try to display it (text and images are
  // shown here from memory; nothing is written to disk).
  function showFile(r) {
    if (importPanel) { importPanel.setDest(targetDir()); return; }       // choosing the destination by clicking in the tree
    if (blobUrl) { URL.revokeObjectURL(blobUrl); blobUrl = null; }
    if (pdfDoc) { pdfDoc.destroy(); pdfDoc = null; }
    preview.replaceChildren();
    const isFile = r.type === 'file';
    const isRoot = r.path === '/';
    metaBox.replaceChildren(el('div', { class: 'meta' },
        el('div', { class: 'fname', text: nameOf(r) }),
        kvTable([['Path', r.path], ['Type', isFile ? kindOf(r.path) : 'folder'], ['Size', isFile ? humanSize(r.size) : '']])));
    detail.replaceChildren(
      el('div', { class: 'rgroup' },
        ...(isFile ? [dispBtn = el('button', { class: 'block', text: 'Display', onclick: () => (preview.childNodes.length ? showFile(r) : display(r)) })] : []),
        el('button', { class: 'block', text: isFile ? 'Extract file...' : 'Extract directory...', onclick: () => { f.selected = r.path; extract(); } })),
      ...(isRoot ? [] : [el('div', { class: 'rgroup' },
        el('button', { class: 'block', text: 'Rename / move', onclick: () => { f.selected = r.path; rename(); } }),
        el('button', { class: 'block danger', text: 'Delete', onclick: () => { f.selected = r.path; del(); } }))]));
  }
  let blobUrl = null;
  let dispBtn = null;                // Display <-> Hide: one button, whichever applies
  let left = false;                                     // the tab has been left
  let pdfDoc = null;                                    // the pdf.js document being shown (destroyed when we leave it)
  async function drawPdf(bytes, name, shown) {
    const pdfjs = await import('/pdf.min.mjs');
    pdfjs.GlobalWorkerOptions.workerSrc = '/pdf.worker.min.mjs';
    if (pdfDoc) { pdfDoc.destroy(); pdfDoc = null; }
    const doc = await pdfjs.getDocument({ data: bytes, isEvalSupported: false, useSystemFonts: true }).promise;
    if (left) { doc.destroy(); return; }              // the tab was left while it was being read
    pdfDoc = doc;
    const box = el('div', { class: 'pdfpages', title: name });
    shown(box);
    const width = Math.max(200, box.clientWidth - 20);
    for (let n = 1; n <= doc.numPages && pdfDoc === doc; n++) {
      const page = await doc.getPage(n);
      const base = page.getViewport({ scale: 1 });
      const ratio = window.devicePixelRatio || 1;
      const vp = page.getViewport({ scale: width / base.width * ratio });
      const canvas = el('canvas', { class: 'pdfpage' });
      canvas.width = Math.floor(vp.width); canvas.height = Math.floor(vp.height);
      canvas.style.width = `${Math.floor(vp.width / ratio)}px`;
      box.append(canvas);
      await page.render({ canvasContext: canvas.getContext('2d'), viewport: vp }).promise;
    }
  }
  function revokeOnLeave(url) { if (blobUrl) URL.revokeObjectURL(blobUrl); blobUrl = url; if (pdfDoc) { pdfDoc.destroy(); pdfDoc = null; } }
  async function display(r) {
    const shown = (...nodes) => { preview.replaceChildren(...nodes); if (dispBtn) dispBtn.textContent = 'Hide'; };
    await guarded(async () => {
      if (IMAGE_EXT.test(r.path)) {
        const img = await view.call('files.image', { virtual_path: r.path });
        shown(el('div', { class: 'imgbox' }, el('img', { class: 'shown', src: `data:${img.mime};base64,${img.data}`, alt: basename(r.path) })));
        return;
      }
      if (/\.pdf$/i.test(r.path)) {
        // Always drawn by the bundled pdf.js, from memory: the browser's own viewer is not used. navigator.pdfViewerEnabled
        // does not tell whether a PDF in a frame would be shown or offered as a download (Firefox set to "Save File"), and
        // a download would put the plaintext on disk.
        const pdf = await view.call('files.pdf', { virtual_path: r.path });
        const bytes = Uint8Array.from(atob(pdf.data), (c) => c.charCodeAt(0));
        await drawPdf(bytes, basename(r.path), shown);
        return;
      }
      const v = await view.call('files.view', { virtual_path: r.path });
      if (v.binary) {
        const why = v.too_large ? `Too large to preview (${humanSize(v.size)}).` : kindOf(r.path) === 'office document'
          ? 'There is no built-in viewer for Office documents yet.' : 'This looks like a binary file.';
        shown(el('div', { class: 'box', text: why + ' Extract it to open it with another program.' }));
        return;
      }
      const box = el('textarea', { readonly: true, class: 'mono', value: v.text, spellcheck: 'false' });
      shown(box);
    }, { what: 'Displaying' });
  }
  function clearPreview() {
    if (importPanel) { importPanel.setDest(targetDir()); return; }
    const r = rowOf(f.selected);
    if (r) { showFile(r); return; }
    preview.replaceChildren(); detail.replaceChildren(); metaBox.replaceChildren(el('div', { class: 'meta muted', text: 'Select a file or folder, or import some.' }));
  }

  // Extract with the system's own dialog (on the machine running this server): "save as" for a file, a folder chooser
  // for a folder (extracted inside the chosen one). Nothing is replaced before the server has said that something is
  // there and the user has agreed here: the dialog may or may not have asked, and not about where a link leads.
  async function extract() {
    const r = rowOf(f.selected);
    if (!r) return note('Select a file or folder first.');
    await guarded(async () => {
      const start = f.lastDir || state.root;
      const file = r.type === 'file';
      const isRoot = r.path === '/';
      const chosen = await view.wait(http('POST', file ? '/api/disk.choose_file' : '/api/disk.choose_folder',
        file ? { start, save_name: basename(r.path), title: 'Extract ' + basename(r.path) }
          : { start, title: isRoot ? 'Extract everything into' : 'Extract ' + basename(r.path) + ' into' }));
      if (!chosen.path) return;
      // A folder is extracted inside the chosen one; the root, which has no name, straight into it.
      const dest = file ? chosen.path : isRoot ? (chosen.path.replace(/\/+$/, '') || '/') : chosen.path.replace(/\/$/, '') + '/' + basename(r.path);
      if (isRoot && !(await confirmDialog(`Extract everything in the luggage into ${dest}?`, { yes: 'Extract' }))) return;
      f.lastDir = file ? dirname(dest) : chosen.path;
      const written = await writeFollowingLink(dest, async (target) => {
        try { await view.call('files.extract', { virtual_path: r.path, disk_path: target, overwrite: false }); } catch (err) {
          if (err.code !== 'exists') throw err;
          if (!(await confirmDialog(`${err.message}\nOverwrite?`, { yes: 'Overwrite', danger: true }))) return false;
          await view.call('files.extract', { virtual_path: r.path, disk_path: target, overwrite: true });
        }
      });
      if (written === null) return;
      note(`Extracted to ${written}.`);
    }, { what: 'Extracting' });
  }
  async function rename() {
    const r = rowOf(f.selected);
    if (!r || r.path === '/') return;
    const next = await promptText('New path (rename or move)', r.path, { title: 'Rename / move', yes: 'Move' });
    if (!next || next === r.path) return;
    await guarded(async () => { await view.call('files.move', { source_path: r.path, target_path: next }); f.selected = next; await reload(); }, { what: 'Moving' });
  }
  async function del() {
    const r = rowOf(f.selected);
    if (!r || r.path === '/') return;
    await guarded(async () => {
      const { count } = await view.call('files.delete', { virtual_path: r.path, dry_run: true });
      if (!(await confirmDialog(`Delete ${r.path}? ${count} element${count === 1 ? '' : 's'} will go. This cannot be undone.`, { yes: 'Delete', danger: true }))) return;
      await view.call('files.delete', { virtual_path: r.path });
      f.selected = '/'; clearPreview(); await reload();
    }, { what: 'Deleting' });
  }
  const btn = {};
  btn.files = el('button', { title: 'Import files from this machine into the luggage', onclick: () => chooseForImport(false) }, svgIcon('download'), 'Files');
  btn.folder = el('button', { title: 'Import a folder from this machine into the luggage', onclick: () => chooseForImport(true) }, svgIcon('download'), 'Dir');
  btn.extract = el('button', { text: 'Extract...', onclick: extract });      // (not on the page: Extract file... / Extract directory... are in the right column)
  btn.mkdir = el('button', { text: '+ Dir', title: 'Create an empty folder in the luggage', onclick: showNewDirPanel });
  btn.rename = el('button', { text: 'Rename / move', onclick: rename });
  btn.del = el('button', { class: 'danger', text: 'Delete', onclick: del });
  function refreshButtons() { const r = rowOf(f.selected); btn.extract.disabled = !r; btn.rename.disabled = btn.del.disabled = !r || r.path === '/'; }
  search.addEventListener('input', () => { f.filter = search.value; drawTree(); });

  const viewBtn = el('button', { class: 'squarebtn' });
  const drawViewBtn = () => {
    viewBtn.replaceChildren(svgIcon(f.view === 'tree' ? 'tree' : 'grid'));
    viewBtn.title = f.view === 'tree' ? 'Tree view (click for the icon view)' : 'Icon view (click for the tree view)';
  };
  viewBtn.addEventListener('click', () => {
    if (f.view === 'tree') {            // into the icons: look at the folder of the selection
      const r = rowOf(f.selected);
      f.cwd = !r ? '/' : r.type === 'dir' ? r.path : parentOf(r.path);
      f.view = 'icons';
    } else {                            // back to the tree: open the way to the selection
      for (let p = parentOf(f.selected); p && p !== '/'; p = parentOf(p)) f.expanded.add(p);
      f.view = 'tree';
    }
    saveSetting('files_view', f.view); drawViewBtn(); drawTree();
  });
  drawViewBtn();
  leftRoot.append(el('div', { class: 'head' }, search, viewBtn), tree,
    el('div', { class: 'head addbar' }, btn.files, btn.folder, btn.mkdir));
  rightRoot.append(el('div', { class: 'detailbody' }, metaBox, detail, newNoteSlot(), preview));
  clearPreview();
  tabCleanup = () => {
    left = true; importPanel = null;
    preview.replaceChildren(); metaBox.replaceChildren(); detail.replaceChildren(); tree.replaceChildren(); f.rows = [];
    if (blobUrl) { URL.revokeObjectURL(blobUrl); blobUrl = null; }
    if (pdfDoc) { pdfDoc.destroy(); pdfDoc = null; }
    return true;
  };
  guarded(reload, { what: 'Listing files' });
}

// ---------------------------------------------------------------- Keys tab
function keysTab(view, leftRoot, rightRoot) {
  const { confirmDialog, messageDialog, warningDialog, promptText, rightPanel, note, guarded } = view.ui;
  // Left: the keyslots as a tree by type, and "Add key" at the bottom. Right: the selected keyslot's details (or the
  // luggage's own when none is selected), what can be read, what can be changed.
  const k = { data: null, selected: null, highlight: null, closed: new Set() };
  const list = el('div', { class: 'list' });
  const metaBox = el('div', { class: 'metabox' });
  const detail = el('div', { class: 'filedetail' });
  const backSlot = el('div', { class: 'backslot' });        // the Back button, floated to the bottom of the column
  const slotOf = (id) => (k.data ? k.data.slots : []).find((x) => x.slot_id === id);
  const shown = (v) => v !== undefined && v !== null && v !== '' && v !== '-';

  function drawList() {
    const rows = [];
    const types = new Map();
    for (const sl of k.data ? k.data.slots : []) (types.get(sl.type) || types.set(sl.type, []).get(sl.type)).push(sl);
    for (const [type, slots] of [...types.entries()].sort(([a], [b]) => String(a).localeCompare(String(b)))) {
      const open = !k.closed.has(type);
      rows.push(el('div', { class: 'item', onclick: () => { open ? k.closed.add(type) : k.closed.delete(type); drawList(); } },
        el('span', { class: 'caret', text: open ? '▾ ' : '▸ ' }), `${type} (${slots.length})`));
      if (open) for (const sl of slots) {
        rows.push(el('div', { class: 'item' + (sl.slot_id === k.selected ? ' sel' : '') + (sl.slot_id === k.highlight ? ' hit' : ''),
          onclick: () => { dismissRightPanel(); k.selected = sl.slot_id; drawList(); drawDetail(); } },
          '    ', sl.id + (shown(sl.device) ? '  ' + sl.device : '')));
      }
    }
    list.replaceChildren(...rows);
    if (!rows.length) list.append(el('div', { class: 'item muted', text: 'No keyslots.' }));
  }
  function drawDetail() {
    const sl = slotOf(k.selected);
    const group = (...buttons) => buttons.some(Boolean) ? el('div', { class: 'rgroup' }, ...buttons.filter(Boolean)) : null;
    if (!sl) {
      const i = k.data ? k.data.info : null;
      metaBox.replaceChildren(el('div', { class: 'meta' },
        el('div', { class: 'fname infoname', text: i ? i.name : '' }),
        el('pre', { class: 'logo openlock' }, tidyArt(window.LOGO_PADLOCK_OPEN)),
        ...(i ? [kvTable([['Format', formatValue(i)],
          ['KDF', nonDefaultKdf(i)],
          ['File size', humanSize(i.file_size_bytes)], ['Space efficiency', efficiencyRow(i)],
          ['Rollback', rollbackValue(k.data.rollback, i)]])] : []),
        ...(k.data && k.data.system && k.data.system.length ? [el('div', { class: 'paneltitle', text: 'System' }), kvTable(k.data.system.map(([name, value, level]) => [name, level ? el('span', { class: `lv-${level}`, text: value }) : value]))] : [])));
      detail.replaceChildren(); backSlot.replaceChildren();
      return;
    }
    metaBox.replaceChildren(el('div', { class: 'meta' }, el('div', { class: 'fname', text: 'Keyslot ' + sl.id }),
      kvTable([['Type', sl.type, true], ['Device', sl.device], ['Host', sl.host],
        ['Details', sl.details], ['Created (UTC)', sl.created]])));
    detail.replaceChildren(...[
      group(['passphrase', 'password'].includes(sl.type) ? el('button', { class: 'block', text: 'Change passphrase...', onclick: changePass }) : null,
        el('button', { class: 'block danger', text: 'Remove', onclick: removeKey }))].filter(Boolean));
    backSlot.replaceChildren(group(el('button', { class: 'block', text: 'Back', title: 'Back to the luggage information', onclick: () => { k.selected = null; drawList(); drawDetail(); } })));
  }
  async function refresh() {
    return guarded(async () => {
      k.data = await view.call('keys.list');
      if (k.selected && !slotOf(k.selected)) k.selected = null;
      drawList(); drawDetail();
    }, { what: 'Listing keys' });
  }

  async function addKey() {
    const way = (value) => [value, WAYS.label[value], WAYS.tip[value]];
    const kind = await rightPanel({ title: 'Add a keyslot', kind: 'choice', groups: usableGroups([['Interactive', ['password', 'fido2-nopin', 'fido2-pin'].map(way)],
      ['Automatic', ['tpm-machine', 'tpm-os', 'tpm-session'].map(way)], ['Remote', ['passkey'].map(way)]]) });
    if (!kind) return;
    await guarded(async () => {
      let r;
      if (kind === 'passkey') {           // PASSKEY HOOK 4/4 (passkey.js)
        // Enrol first. A passkey that verified the user (PIN or fingerprint) is added with no warning; one that did not
        // (touch only) opens for anyone who can use it, so the server asks for the typed word and we show the warning then.
        note('Create the passkey when the browser asks', 0);
        const passkey = await PasskeyUI.enrol({ label: 'Cryptoluggage ' + view.name, onStep: (n, total, text) => note(`Step ${n} of ${total}: ${text}`, 0) });
        try {
          try { r = await view.call('keys.add', { kind, passkey }); } catch (err) {
            if (err.code !== 'confirmation_required') throw err;
            note('');
            const typed = await warningDialog(err.warning, err.word);
            if (typed !== err.word) return;
            r = await view.call('keys.add', { kind, passkey, confirm: typed });
          }
        } finally { wipePasskey(passkey); }
      } else if (kind === 'password') {
        const first = await promptText('Passphrase for the new keyslot', '', { password: true, title: 'New passphrase', yes: 'Next', acceptEmpty: true });
        if (first === null) return;
        const second = await promptText('Repeat it', '', { password: true, title: 'New passphrase', yes: 'Add' });
        if (second !== first) { await messageDialog('Passphrases do not match. No keyslot was enrolled.'); return; }
        if (first === '') {
          if (!(await confirmDialog('The passphrase is empty: anyone who has the file can open this luggage. Use it anyway?', { yes: 'Use it', danger: true }))) return;
        } else {
          const strength = await view.wait(api.call('luggage.strength', { passphrase: first }));
          if (strength.short && !(await confirmDialog(`That passphrase is only ${strength.length} characters long. ${strength.min_recommended_length}+ is recommended. Use it anyway?`, { yes: 'Use it', danger: true }))) return;
        }
        r = await view.call('keys.add', { kind, passphrase: first, allow_empty: first === '' });
      } else {
        try { r = await view.call('keys.add', { kind }); } catch (err) {
          if (err.code !== 'confirmation_required') throw err;
          const typed = await warningDialog(err.warning, err.word);
          if (typed !== err.word) return;
          note('Enrolling... follow the prompts of your key / TPM', 0);
          r = await view.call('keys.add', { kind, confirm: typed });
        }
      }
      k.selected = r.slot_id;
      await refresh();
      note('Enrolled keyslot ' + r.slot_id.slice(0, 6) + '. It can now open this Luggage on its own.');
    }, { what: 'Adding the key' });
  }
  async function removeKey() {
    const slot = slotOf(k.selected);
    if (!slot) return;
    if (!(await confirmDialog(`Remove keyslot ${slot.id} (${slot.type})? Whatever it held will no longer open this Luggage.`, { yes: 'Remove', danger: true }))) return;
    await guarded(async () => {
      try { await view.call('keys.remove', { slot_id: slot.slot_id }); } catch (err) {
        if (err.code !== 'confirmation_required') throw err;
        const typed = await warningDialog(err.warning, err.word);
        if (typed !== err.word) return;
        await view.call('keys.remove', { slot_id: slot.slot_id, confirm: typed });
      }
      k.selected = null; await refresh(); note('Keyslot removed.');
    }, { what: 'Removing the key' });
  }
  async function changePass() {
    // An open luggage allows key changes without re-authentication: the current passphrase is not asked for.
    const first = await promptText('New passphrase', '', { password: true, title: 'Change passphrase', yes: 'Next', acceptEmpty: true });
    if (first === null) return;
    const second = await promptText('Repeat the new passphrase', '', { password: true, title: 'Change passphrase', yes: 'Change' });
    if (second !== first) { await messageDialog('Passphrases do not match. Nothing was changed.'); return; }
    if (first === '' && !(await confirmDialog('The new passphrase is empty: anyone who has the file can open this luggage. Use it anyway?', { yes: 'Use it', danger: true }))) return;
    await guarded(async () => {
      await view.call('keys.change_passphrase', { new: first, allow_empty: first === '' });
      await refresh(); note('Passphrase changed.');
    }, { what: 'Changing the passphrase' });
  }
  // The KDF is a luggage property worth showing only when it is not what every new luggage gets (argon2id, 2 GiB, 1 pass, 4 lanes):
  // an old pbkdf2 file or custom settings. The fixed parameters belong in the manual, not here.
  function nonDefaultKdf(i) {
    if (!i.kdf) return '';
    const isDefault = i.kdf === 'argon2id' && i.argon2_memory_cost_kib === 2097152 && i.argon2_time_cost === 1 && i.argon2_parallelism === 4;
    if (isDefault) return '';
    return i.kdf + (i.argon2_memory_cost_kib ? ` (${Math.round(i.argon2_memory_cost_kib / 1024)} MiB, t=${i.argon2_time_cost}, p=${i.argon2_parallelism})` : '');
  }
  // "Space efficiency": how much of the file is live data (full bar = nothing to reclaim). The Compact button shows only when the
  // reclaimable share reaches the library's own automatic-compaction threshold (Luggage.compaction_min_reclaimable_fraction, 10%).
  const COMPACT_MIN_RECLAIMABLE = 0.10;
  function efficiencyRow(i) {
    const size = i.file_size_bytes || 0, reclaimable = i.reclaimable_bytes || 0;
    const fraction = size > 0 ? Math.max(0, Math.min(1, 1 - reclaimable / size)) : 1;
    const fill = el('span', { class: 'efffill' }); fill.style.width = Math.round(fraction * 100) + '%';
    return el('div', { class: 'effrow' },
      el('span', { class: 'efftrack', title: `${Math.round(fraction * 100)}% of the file is in use; ${humanSize(reclaimable)} can be reclaimed` }, fill),
      (1 - fraction >= COMPACT_MIN_RECLAIMABLE)
        ? el('button', { class: 'effbtn', text: 'Compact', onclick: compactLuggage,
          title: 'Rewrite the file without the space freed by deleted secrets and files' })
        : '');
  }
  async function compactLuggage() {
    await guarded(async () => {
      const r = await view.call('luggage.compact', { force: true });
      await refresh();
      note(r.compacted ? `Compacted: ${humanSize(r.size_before)} -> ${humanSize(r.size_after)} (${humanSize(r.size_before - r.size_after)} reclaimed).`
        : `Nothing to compact: only ${humanSize(r.reclaimable_before)} reclaimable.`, 8000, r.compacted ? 'okmsg' : '');
    }, { what: 'Compacting' });
  }
  leftRoot.append(el('div', { class: 'paneltitle', text: 'Keyslots' }), list, el('div', { class: 'head addbar' }, el('button', { text: 'Add keyslot', title: 'Add a keyslot', onclick: addKey })));
  rightRoot.append(el('div', { class: 'detailbody' }, metaBox, detail, newNoteSlot(), backSlot));
  tabCleanup = () => { k.data = null; list.replaceChildren(); metaBox.replaceChildren(); detail.replaceChildren(); return true; };
  refresh();
}

// ---------------------------------------------------------------- Signatures tab
function signaturesTab(view, leftRoot, rightRoot) {
  const { confirmDialog, guarded, writeFollowingLink } = view.ui;
  // Left: one button per action of the porcelain (sign, verify), centred. Right: the inputs of the chosen action.
  const g = { action: null };
  const form = el('div', { class: 'sigform' });
  const buttons = {};
  const pathRow = (label, input, browse) => el('div', { class: 'sigfield' }, el('div', { class: 'siglabel', text: label }),
    el('div', { class: 'sigrow' }, input, browse));
  const pathInput = (placeholder) => el('input', { class: 'mono', placeholder, spellcheck: 'false', autocomplete: 'off' });
  // The system's own chooser (on the machine running this server), starting where the current value is.
  const pickFile = (input) => el('button', { text: 'Browse...', onclick: () => guarded(async () => {
    const r = await view.wait(http('POST', '/api/disk.choose_file', { any: true, start: input.value ? dirname(input.value) : state.root }));
    if (r.path) { input.value = r.path; input.dispatchEvent(new Event('input')); }
  }, { what: 'Opening the file chooser' }) });
  // For an output a dialog would ask "overwrite?" on its own: choose the folder, the name stays as typed.
  const pickFolder = (input) => el('button', { text: 'Browse...', title: 'Choose the folder; the file name stays', onclick: () => guarded(async () => {
    const r = await view.wait(http('POST', '/api/disk.choose_folder', { start: input.value ? dirname(input.value) : state.root }));
    if (r.path) { input.value = r.path.replace(/\/$/, '') + '/' + (basename(input.value) || 'signature.cls'); input.dispatchEvent(new Event('input')); }
  }, { what: 'Opening the folder chooser' }) });
  // The signature file defaults to `<file>.cls` until the user types another name there.
  function linked(fileInput, sigInput) {
    let custom = false;
    sigInput.addEventListener('input', () => { custom = sigInput.value !== '' && sigInput.value !== fileInput.value + '.cls'; });
    fileInput.addEventListener('input', () => { if (!custom) sigInput.value = fileInput.value ? fileInput.value + '.cls' : ''; });
  }
  const result = () => el('div', { class: 'sigresult' });

  function signForm() {
    const file = pathInput('Path of the file to sign'), sig = pathInput('Path of the signature to write');
    linked(file, sig);
    const out = result();
    const sign = el('button', { class: 'block', text: 'Sign', onclick: () => guarded(async () => {
      if (!file.value.trim() || !sig.value.trim()) throw new Error('Give the file to sign and the signature file to write.');
      const call = (target, overwrite) => view.call('sign.sign', { disk_path: file.value.trim(), signature_path: target, overwrite });
      const written = await writeFollowingLink(sig.value.trim(), async (target) => {
        try { await call(target, false); } catch (err) {
          if (err.code !== 'exists') throw err;
          if (!(await confirmDialog(`${err.message}\nOverwrite?`, { yes: 'Overwrite', danger: true }))) return false;
          await call(target, true);
        }
      });
      if (written === null) return;
      out.className = 'sigresult okmsg'; out.textContent = `Signature written to ${written}.`;
    }, { what: 'Signing' }) });
    return [el('div', { class: 'fname', text: 'Sign a file' }),
      el('div', { class: 'muted', text: "With this luggage's identity." }),
      pathRow('File to sign', file, pickFile(file)), pathRow('Signature file', sig, pickFolder(sig)),
      el('div', { class: 'rgroup' }, sign), out];
  }
  function verifyForm() {
    const file = pathInput('Path of the file that was signed'), sig = pathInput('Path of the signature');
    linked(file, sig);
    const out = result();
    const verify = el('button', { class: 'block', text: 'Verify', onclick: () => guarded(async () => {
      if (!file.value.trim() || !sig.value.trim()) throw new Error('Give the signed file and its signature file.');
      const r = await view.call('sign.verify', { disk_path: file.value.trim(), signature_path: sig.value.trim() });
      out.className = 'sigresult ' + (r.valid ? 'okmsg' : 'error'); out.textContent = r.reason;
    }, { what: 'Verifying' }) });
    return [el('div', { class: 'fname', text: 'Verify a signature' }),
      el('div', { class: 'muted', text: "Against this luggage's identity." }),
      pathRow('Signed file', file, pickFile(file)), pathRow('Signature file', sig, pickFile(sig)),
      el('div', { class: 'rgroup' }, verify), out];
  }
  function choose(action) {
    g.action = action;
    for (const [k, b] of Object.entries(buttons)) b.classList.toggle('sel', k === action);
    form.replaceChildren(...(action === 'sign' ? signForm() : verifyForm()));
  }
  buttons.sign = el('button', { class: 'block kind', text: 'Sign', onclick: () => choose('sign') });
  buttons.verify = el('button', { class: 'block kind', text: 'Verify', onclick: () => choose('verify') });
  leftRoot.append(el('div', { class: 'sigactions' }, buttons.sign, buttons.verify));
  form.append(el('div', { class: 'muted', text: 'Choose an action on the left.' }));
  rightRoot.append(form);
  tabCleanup = () => { form.replaceChildren(); return true; };
}

// ---------------------------------------------------------------- start
(async function start() {
  if (token) {
    // This tab was reloaded and has forgotten its luggage: tell the server to close it (it needs the session token, so
    // a page or process that merely reaches the port cannot).
    try { await http('POST', '/api/session.fresh', {}); await enterSession(); return; } catch { setToken(null); }
  }
  showGate();
})();
