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
  ['password', 'password', 'a passphrase you type'],
  ['fido2-nopin', 'security key, touch only', 'a FIDO2 security key, opens with a touch'],
  ['fido2-pin', 'security key, touch + PIN', 'a FIDO2 security key, opens with a touch and its PIN'],
  ['tpm-machine', 'TPM, machine', "this machine's TPM; lapses if the firmware changes (PCR 0-3)"],
  ['tpm-os', 'TPM, OS', "this machine's TPM; lapses if the boot chain changes (PCR 4,7)"],
  ['tpm-session', 'TPM, session', "this machine's TPM; works until the next reboot"],
];
const CREATE_KINDS = KEY_KINDS.filter(([kind]) => kind !== 'tpm-session');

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
const $app = () => document.getElementById('app');
function render(...nodes) { $app().replaceChildren(...nodes); }

let statusTimer = null;
function status(text, ms = 4000, spinning = false) {
  // On the pages with the framed logo the message appears inside the frame, in a slot kept free from the start so
  // the frame never changes size; elsewhere it is the pill at the bottom of the window.
  const slot = document.getElementById('framestatus');
  const box = slot || document.getElementById('status');
  document.getElementById('status').className = '';
  clearTimeout(statusTimer);
  if (!text) { box.className = slot ? 'framestatus' : ''; return; }
  box.replaceChildren(...(spinning ? [el('span', { class: 'spinner' })] : []), text);
  box.className = slot ? 'framestatus show' : 'show';
  if (ms) statusTimer = setTimeout(() => { box.className = slot ? 'framestatus' : ''; }, ms);
}

function modal(build) {
  return new Promise((resolve) => {
    const overlay = el('div', { class: 'overlay' });
    const close = (value) => { overlay.remove(); resolve(value); };
    overlay.append(build(close));
    document.getElementById('modals').append(overlay);
    const focusable = overlay.querySelector('input, textarea, button.primary, button');
    if (focusable) focusable.focus();
  });
}
function confirmDialog(text, { yes = 'OK', danger = false, title = 'Please confirm' } = {}) {
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box', text }),
    el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(false) }),
      el('button', { class: danger ? 'danger' : 'primary', text: yes, onclick: () => close(true) }))));
}
function messageDialog(text, title = 'Notice') {
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box', text }),
    el('div', { class: 'actions' }, el('button', { class: 'primary', text: 'OK', onclick: () => close(true) }))));
}
function typedDialog(warning, word, title = 'Warning') {
  return modal((close) => {
    const input = el('input', { class: 'mono', autocomplete: 'off', spellcheck: 'false' });
    const go = el('button', { class: 'primary', text: 'Confirm', disabled: true, onclick: () => close(input.value) });
    input.addEventListener('input', () => { go.disabled = input.value !== word; });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && input.value === word) close(input.value); });
    return el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box', text: warning }),
      el('div', { class: 'row' }, el('span', {}, 'Type exactly ', el('b', { class: 'mono', text: word }), ' to proceed:'), input),
      el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }), go));
  });
}
// A warning with Cancel and Confirm, nothing to type: for setting up hardware keys, the TPM or "No passphrase". The click
// is the confirmation; the page sends the server the word it asks for (the API keeps the word so scripts cannot skip it).
function warningDialog(warning, word, title = 'Warning') {
  return modal((close) => el('div', { class: 'panel' }, el('h2', { text: title }), el('div', { class: 'box', text: warning }),
    el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }),
      el('button', { text: 'Confirm', onclick: () => close(word) }))));
}
function promptText(label, initial = '', { password = false, title = '' } = {}) {
  return modal((close) => {
    const input = el('input', { class: 'mono', value: initial, type: password ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false' });
    const done = () => { const v = input.value; input.value = ''; close(v); };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') done(); if (e.key === 'Escape') close(null); });
    return el('div', { class: 'panel' }, title ? el('h2', { text: title }) : null,
      el('div', { class: 'row' }, el('label', { text: label }), input),
      el('div', { class: 'actions' }, el('button', { text: 'Cancel', onclick: () => close(null) }),
        el('button', { class: 'primary', text: 'OK', onclick: done })));
  });
}
function choiceDialog(title, options) {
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

function basename(p) { return String(p).split(/[\\/]/).filter(Boolean).pop() || ''; }
function joinVirtual(dir, name) { return (dir === '/' ? '' : dir) + '/' + name; }
function parentOf(p) { const i = p.lastIndexOf('/'); return i <= 0 ? '/' : p.slice(0, i); }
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
function setToken(value) {
  token = value;
  if (value) sessionStorage.setItem(TOKEN_KEY, value); else sessionStorage.removeItem(TOKEN_KEY);
}
let sessionLostShown = false;
async function http(method, path, body) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (method === 'POST') headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {
    method, headers, body: method === 'POST' ? JSON.stringify(body || {}) : undefined,
    cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
  });
  let data;
  try { data = await res.json(); } catch { data = { ok: false, error: { code: 'bad_reply', message: 'Bad reply from the server.' } }; }
  if (!data.ok) {
    if (res.status === 401 && data.error && data.error.code === 'unauthorized' && token && !sessionLostShown) {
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
        const result = await http('GET', `${route}?after=${cursors[which]}&wait=20`);
        cursors[which] = result.last;
        for (const event of result.events) callback(event);
      } catch { await new Promise((r) => setTimeout(r, 2000)); }
    }
  })();
}

const api = {
  call: (method, params) => (method === 'luggage.provide' && !token)
    ? http('POST', '/api/gate/provide', params || {}) : http('POST', '/api/' + method, params || {}),
  onEvent: startPolling,
  chooseNewLuggage: () => promptText('Path of the new luggage (.lug)', (state.root || '.') + '/new.lug', { title: 'Create a Luggage' }),
  chooseImportFiles: async () => { const p = await promptText('Path of the file to import (on the machine running cl gui)', (state.root || '') + '/', { title: 'Import a file' }); return p ? [p] : null; },
  chooseImportFolder: () => promptText('Path of the folder to import', (state.root || '') + '/', { title: 'Import a folder' }),
  chooseSaveFile: (name) => promptText('Save as (path)', (state.root || '.') + '/' + name, { title: 'Extract' }),
  chooseSaveFolder: () => promptText('Extract into (path of the folder)', (state.root || '.') + '/', { title: 'Extract' }),
  chooseAnyFile: () => promptText('Path of the file', (state.root || '') + '/', { title: 'Choose a file' }),
  saveTextFile: async (name, text) => {
    const path = await promptText('Save as (path)', (state.root || '.') + '/' + name, { title: 'Save' });
    if (!path) return null;
    try { await http('POST', '/api/disk.write_text', { path, text }); } catch (err) {
      if (err.code !== 'exists') throw err;
      if (!(await confirmDialog(`${err.message}\nOverwrite?`, { yes: 'Overwrite', danger: true }))) return null;
      await http('POST', '/api/disk.write_text', { path, text, overwrite: true });
    }
    return path;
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
const state = { path: null, name: '', tab: 'secrets', unlockContext: null, locking: false, root: '' };
let tabCleanup = null;

// Events from the process.
const pending = { pinResolver: null };
api.onEvent(async (event) => {
  switch (event.event) {
    case 'touch': if (!setTouch('now')) status(event.text, 0); break;
    case 'touch_done': if (!setTouch('done')) status(event.text, 1500); break;
    case 'info': status(event.text, 6000); break;
    case 'pin_required': {
      status('');
      const ctx = state.unlockContext;
      let pin = ctx && ctx.pin ? ctx.pin : null;
      if (ctx) ctx.pin = null;
      if (pin === null) pin = await askSecret('Security key PIN', 'PIN needed', true);
      try {
        if (pin === null) await api.call('luggage.provide', { kind: 'cancel' });
        else await api.call('luggage.provide', { kind: 'pin', value: pin });
      } finally { pin = null; }
      break;
    }
    case 'passphrase_required': {
      const value = await askSecret(event.retry ? 'Wrong passphrase. Passphrase' : 'Passphrase', 'Unlock');
      if (value === null) await api.call('luggage.provide', { kind: 'cancel' });
      else await api.call('luggage.provide', { kind: 'passphrase', value });
      break;
    }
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
function logoBlock(...controls) {
  return el('div', { class: 'logoframe' },
    el('pre', { class: 'logo' }, tidyArt(window.LOGO_LINES)),
    el('div', { class: 'version', text: appVersion ? 'v' + appVersion : '\u00a0' }),
    el('pre', { class: 'logo pad' }, tidyArt(window.LOGO_PADLOCK_LOCKED)),
    controls.length ? el('div', { class: 'blocks' }, ...controls) : null,
    el('div', { id: 'frameprompt', class: 'frameprompt' }),
    el('div', { id: 'framestatus', class: 'framestatus', role: 'status' }));
}
// A question asked inside the framed logo (a PIN, a passphrase, a warning to confirm) instead of in a pop-up. `input` adds
// a secret field; resolves to the typed text, `value` for a plain confirmation, or null when cancelled. Returns undefined
// when the page has no frame, so the caller can fall back to a dialog.
function frameAsk({ text, input = false, password = true, confirmText = 'OK', cancelText = 'Cancel', value = true, touch = false }) {
  const slot = document.getElementById('frameprompt');
  if (!slot) return undefined;
  return new Promise((resolve) => {
    const field = input ? el('input', { type: password ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false' }) : null;
    const done = (v) => { slot.replaceChildren(); resolve(v); };
    const ok = el('button', { class: 'block', text: confirmText, onclick: () => done(field ? field.value : value) });
    const cancel = el('button', { class: 'block back', text: cancelText, onclick: () => done(null) });
    if (field) field.addEventListener('keydown', (e) => { if (e.key === 'Enter') ok.click(); if (e.key === 'Escape') cancel.click(); });
    const inputs = field ? [touch ? el('div', { class: 'pinrow' }, field, touchLabel()) : field] : [];
    slot.replaceChildren(el('div', { class: 'frameprompt-text', text }), ...inputs,
      el('div', { class: 'actionrow' }, cancel, ok));
    if (field) field.focus();
  });
}
async function askSecret(text, title, touch = false) {
  const inFrame = frameAsk({ text, input: true, touch });
  return inFrame === undefined ? promptText(text, '', { password: true, title }) : inFrame;
}
async function askConfirm(warning, word, title = 'Warning') {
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

function blockButton(text, onclick, { title } = {}) {
  return el('button', { class: 'block', text, title, onclick });
}

function endSession(message) {
  state.path = null; state.name = ''; state.unlockContext = null;
  if (tabCleanup) { try { tabCleanup('force'); } catch { /* nothing to clean */ } tabCleanup = null; }
  document.getElementById('modals').replaceChildren();
  sessionLostShown = false;
  showGate(message);
}

// Reset GUI: what it costs, and one confirmation that does it (the GUI's own setup is deleted, then set up again).
async function resetGui() {
  const text = "Reset GUI\n• Deletes the GUI's setup: your list of recent luggages, pins and settings are lost.\n" +
    "• Your luggages and their keys are not affected.\n• You set the GUI up again afterwards.";
  const inFrame = frameAsk({ text, confirmText: 'Confirm' });
  const ok = inFrame === undefined ? await confirmDialog(text, { yes: 'Confirm', danger: true, title: 'Reset GUI' }) : await inFrame;
  if (!ok) return;
  await guarded(async () => { await http('POST', '/api/gate/reset', { confirm: true }); showGate(); }, { what: 'Resetting the GUI' });
}

// The gate: first-run protection choice, or unlocking the web UI luggage (the server's own config).
async function showGate(message) {
  let gate;
  try { gate = await http('GET', '/api/gate/state'); } catch (err) {
    return render(el('div', { class: 'panel' }, el('h2', { text: 'Cannot reach the server' }), el('div', { class: 'box error', text: err.message })));
  }
  appVersion = gate.version || appVersion;
  if (gate.state === 'first_run') return showFirstRun();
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
    status('');
    try { mgr = (await http('GET', '/api/gate/state')).webui || mgr; } catch { /* keep what we know */ }
  }
  showUnlockChoices(gate, mgr, message || autoMessage);
}

// One button per way of unlocking that this web UI luggage has (a group), and "Reset GUI" below it. A single way goes
// straight to its controls; with several, Back returns to the buttons. Each way shows only what it needs.
function showUnlockChoices(gate, mgr, message) {
  const input = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
  const errorLine = el('div', { class: 'error' }, message || '');
  const detail = el('div', { class: 'firstdetail' });
  const go = el('button', { class: 'block', text: 'Unlock' });
  const back = el('button', { class: 'block back', text: 'Back', onclick: () => showChoices() });
  const actions = el('div', { class: 'actionrow', style: 'display:none' }, back, go);
  const choices = el('div', { class: 'blocks groups' });
  const reset = el('button', { class: 'block kind reset', text: 'Reset GUI', title: 'Set the GUI up again',
    onclick: () => resetGui() });
  // The input (passphrase / PIN) and the Unlock button form one tight group; the rest sits further apart around it.
  const group = el('div', { class: 'inputgroup' }, detail, actions);
  const box = logoBlock(el('div', { class: 'frametitle', text: 'Unlock GUI' }), choices, group, errorLine, reset);

  async function attempt(params, pending) {
    errorLine.textContent = '';
    go.disabled = true;
    status(pending, 0, true);
    if (params.method === 'fido2') setTouch('wait');
    try {
      const result = await http('POST', '/api/gate/unlock', params);
      status('');
      setToken(result.token);
      await enterSession();
    } catch (err) {
      status('');
      setTouch('idle');
      go.disabled = false;
      errorLine.textContent = err.retry_after ? `${err.message} Wait ${err.retry_after} s.` : err.message;
    }
  }
  // Each way: its button text, a tooltip, the controls it needs (a secret input or not), and what Unlock does.
  const methods = [];
  if (mgr.has_passphrase) {
    if (mgr.empty_passphrase) methods.push({ name: 'No passphrase', tip: 'This GUI is set up without a passphrase.', action: 'Open',
      run: () => attempt({ passphrase: '', method: 'passphrase' }, 'Opening...') });
    else methods.push({ name: 'Passphrase', tip: 'Type the passphrase.', action: 'Unlock', field: 'Passphrase',
      run: (value) => value ? attempt({ passphrase: value, method: 'passphrase' }, 'Unlocking...') : (errorLine.textContent = 'Type the passphrase.') });
  }
  if (mgr.has_fido2) methods.push(mgr.pin_likely
    ? { name: 'FIDO2 key (touch + PIN)', tip: "Type the key's PIN, then touch the key.", action: 'Unlock', field: 'PIN',
        touch: true, run: (value) => value ? attempt({ method: 'fido2', pin: value }, 'Unlocking...') : (errorLine.textContent = "Type the key's PIN.") }
    : { name: 'FIDO2 key (touch)', tip: 'Plug in the FIDO2 key and touch it.', action: 'Unlock', touch: true,
        run: () => attempt({ method: 'fido2' }, 'Unlocking...') });
  if (mgr.has_tpm) methods.push({ name: 'TPM', tip: "Try this machine's TPM again.", action: 'Try the TPM again',
    run: () => attempt({ method: 'tpm' }, 'Asking the TPM...') });

  function showMethod(method) {
    choices.style.display = 'none'; errorLine.textContent = message && methods.length === 1 ? message : '';
    actions.style.display = 'flex';
    back.style.display = methods.length > 1 ? '' : 'none';           // Back only if there is somewhere to go back to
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
  }
  choices.append(el('div', { class: 'groupname', text: 'Unlock with' }),
    ...methods.map((method) => el('button', { class: 'block kind', text: method.name, title: method.tip, onclick: () => showMethod(method) })));
  if (!methods.length) choices.append(el('div', { class: 'framehint', text: 'This GUI has no usable way to unlock.' }));
  if (gate.session_active) errorLine.textContent = 'A session is already active; it must be locked or expire first.';
  render(el('div', { class: 'front' }, box));
  if (methods.length === 1) showMethod(methods[0]);                // one way only: straight to its controls
}

async function showFirstRun(started = false) {
  // Before the first set-up the framed logo has a single block button; it leads to the choice of protection.
  if (!started) {
    return render(el('div', { class: 'front' }, logoBlock(
      el('div', { class: 'framehint', text: 'No GUI set up yet. A one-time configuration is required.' }),
      blockButton('Set up GUI on this machine', () => showFirstRun(true), { title: 'One-time setup' }))));
  }
  // "Setting up GUI", inside the framed logo: how to unlock it (one button per way), what the chosen way means and
  // only its inputs, and Create at the bottom once everything needed is there.
  let kind = null;
  const FIRST_RUN_TEXT = {
    'password': ['Type a passphrase to open the GUI.'],
    'fido2-nopin': ['Plug in a FIDO2 key and touch it to open the GUI.'],
    'fido2-pin': ['Touch a FIDO2 key and enter its PIN to open the GUI.', 'The key must already have a PIN.'],
    'tpm-machine': ["The GUI opens by itself with this machine's TPM.", 'Stops working after a firmware/UEFI change.'],
    'tpm-os': ["The GUI opens by itself with this machine's TPM.", 'Stops working after a bootloader or Secure Boot certificate update.'],
    'none': ['The GUI opens by itself; nothing to type.', 'Anyone who can use this account can see which luggages you have opened, but not their content.'],
  };
  const FIRST_RUN_GROUPS = [
    ['Interactive', ['password', 'fido2-nopin', 'fido2-pin']],
    ['Automatic', ['tpm-machine', 'tpm-os', 'none']],
  ];
  const FIRST_RUN_LABEL = {
    'password': 'Passphrase', 'fido2-nopin': 'FIDO2 key (touch)', 'fido2-pin': 'FIDO2 key (touch + PIN)',
    'tpm-machine': 'TPM (machine)', 'tpm-os': 'TPM (OS)', 'none': 'No passphrase',
  };
  const FIRST_RUN_TIP = {
    'password': 'Type a passphrase each time the GUI starts.',
    'fido2-nopin': 'A FIDO2 hardware key (YubiKey and similar): plug it in and touch it.',
    'fido2-pin': "A FIDO2 hardware key: touch it and enter the key's own PIN (the key must already have one).",
    'tpm-machine': "Opens by itself with this computer's TPM. Stops working after a firmware/UEFI update or setting change.",
    'tpm-os': "Opens by itself with this computer's TPM. Stops working after a bootloader or Secure Boot certificate update.",
    'none': 'Opens by itself; nothing to type.',
  };
  const label = (value) => FIRST_RUN_LABEL[value] || value;
  const detail = el('div', { class: 'firstdetail' });
  const errorLine = el('div', { class: 'error' });
  const create = el('button', { class: 'block', text: 'Set up GUI', style: 'display:none' });
  const back = el('button', { class: 'block back', text: 'Back', onclick: () => { kind = null; drawKind(); } });
  const actions = el('div', { class: 'actionrow', style: 'display:none' }, back, create);
  const chooseHint = el('div', { class: 'framehint', text: 'Choose how to unlock the GUI.' });
  let pass1 = null, pass2 = null, pin1 = null;
  let kinds = null;
  const kindButtons = new Map();

  function ready() {
    if (kind === null) return false;
    if (kind === 'fido2-pin') return !!pin1.value;
    return kind !== 'password' || pass1.value === pass2.value;        // empty twice is fine: no passphrase
  }
  function refresh() {
    create.style.display = ready() ? 'block' : 'none';
    actions.style.display = kind === null ? 'none' : 'flex';
    kinds.style.display = chooseHint.style.display = kind === null ? '' : 'none';
  }

  function drawKind() {
    pass1 = pass2 = pin1 = null;
    for (const [value, button] of kindButtons) button.classList.toggle('sel', value === kind);
    if (kind === null) { detail.replaceChildren(); errorLine.textContent = ''; refresh(); return; }
    const nodes = [el('div', { class: 'framechosen', text: label(kind) }), el('ul', { class: 'framelist' }, ...FIRST_RUN_TEXT[kind].map((line) => el('li', { text: line })))];
    if (kind === 'password') {
      pass1 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: 'Passphrase' });
      pass2 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: 'Repeat the passphrase' });
      const meter = el('div', { class: 'meter' });
      const meterText = el('div', { class: 'framehint', text: 'Empty: no passphrase.' });
      let timer = null;
      pass1.addEventListener('input', () => {          // the meter follows every keystroke (a short pause first)
        clearTimeout(timer);
        timer = setTimeout(async () => {
          let strength;
          try { strength = await http('POST', '/api/gate/strength', { passphrase: pass1.value }); } catch { return; }
          const pct = Math.min(100, (strength.bits / 80) * 100);
          meter.replaceChildren(el('div', { style: `width:${pct}%;background:${strength.bits < 40 ? 'var(--bad)' : strength.bits < 60 ? 'var(--warn)' : 'var(--ok)'}` }));
          meterText.textContent = !pass1.value ? 'Empty: no passphrase.'
            : `${Math.round(strength.bits)} bits \u00b7 ${strength.crack_time}` + (strength.short ? ' \u00b7 short' : '');
        }, 120);
        refresh();
      });
      pass2.addEventListener('input', refresh);
      pass2.addEventListener('keydown', (e) => { if (e.key === 'Enter' && ready()) submit(); });
      nodes.push(pass1, meter, meterText, pass2);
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
    errorLine.textContent = '';
    const params = { kind };
    if (kind === 'password') {
      if (pass1.value !== pass2.value) { errorLine.textContent = 'The passphrases do not match.'; return; }
      if (pass1.value) params.passphrase = pass1.value;
      else params.kind = 'none';                                  // an empty passphrase is the "no passphrase" set-up
      pass1.value = ''; pass2.value = '';
    } else if (kind === 'fido2-pin') {
      params.pin = pin1.value; pin1.value = '';
    }
    create.disabled = true;
    status('Creating...', 0, true);
    if (kind.startsWith('fido2')) setTouch('wait');
    try {
      let result;
      try { result = await http('POST', '/api/gate/first_run', params); } catch (err) {
        if (err.code !== 'confirmation_required') throw err;
        status('');
        const typed = await askConfirm(err.warning, err.word);
        if (typed !== err.word) { create.disabled = false; return; }
        status('Creating...', 0, true);
        result = await http('POST', '/api/gate/first_run', { ...params, confirm: typed });
      }
      status('');
      setToken(result.token);
      await enterSession();
    } catch (err) {
      status(''); setTouch('idle'); create.disabled = false;
      errorLine.textContent = `${err.message.replace(/\.?\s*$/, '.')} Nothing was set up.`;      // a failed set-up leaves nothing behind
    }
  }
  create.addEventListener('click', submit);
  kinds = el('div', { class: 'blocks groups' }, ...FIRST_RUN_GROUPS.flatMap(([title, values]) => [
    el('div', { class: 'groupname', text: title }),
    ...values.map((value) => {
      const button = el('button', { class: 'block kind', text: label(value), title: FIRST_RUN_TIP[value], onclick: () => { kind = value; drawKind(); } });
      kindButtons.set(value, button);
      return button;
    }),
  ]));
  render(el('div', { class: 'front' }, logoBlock(
    el('div', { class: 'frametitle', text: 'Setting up GUI' }),
    chooseHint, kinds, detail, errorLine, actions)));
}

async function enterSession() {
  sessionLostShown = false;
  const info = await http('GET', '/api/session.state');
  state.root = info.root;
  await showFront();
  if (info.initial_path) showUnlock(info.initial_path);
}

// The front page: recent luggages (pinned first), `.lug` files found under the server's working
// directory, a path field, and Create.
async function showFront(message) {
  state.path = null; state.name = ''; state.unlockContext = null;
  if (tabCleanup) { tabCleanup('force'); tabCleanup = null; }
  let listing = { found: [], recents: [], root: state.root };
  try { listing = await http('GET', '/api/browser.list'); } catch (err) { message = message || err.message; }
  state.root = listing.root;
  const row = (path, extra) => el('div', { class: 'lugrow' },
    el('a', { class: 'lugname', href: '#', title: path, onclick: (e) => { e.preventDefault(); showUnlock(path); } },
      el('b', { text: basename(path) }), el('span', { class: 'muted', text: '  ' + path })), extra);
  const recents = listing.recents.map((r) => row(r.path, el('span', { class: 'lugtools' },
    el('button', { text: r.pinned ? 'Unpin' : 'Pin', onclick: () => guarded(async () => { await http('POST', '/api/recents.pin', { path: r.path, pinned: !r.pinned }); showFront(); }) }),
    el('button', { class: 'danger', text: 'Forget', onclick: () => guarded(async () => { await http('POST', '/api/recents.delete', { path: r.path }); showFront(); }) }))));
  const recentPaths = new Set(listing.recents.map((r) => r.path));
  const found = listing.found.filter((f) => !recentPaths.has(f.path)).map((f) => row(f.path, el('span', { class: 'muted', text: humanSize(f.size) })));
  const typed = el('input', { class: 'mono', placeholder: '/path/to/file.lug', style: 'flex:1', autocomplete: 'off', spellcheck: 'false' });
  const open = () => { if (typed.value.trim()) showUnlock(typed.value.trim()); };
  const browse = () => guarded(async () => {
    const r = await http('POST', '/api/disk.choose_file', { start: typed.value.trim() || state.root });
    if (r.path) showUnlock(r.path);
  });
  typed.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
  render(el('div', { class: 'front' }, logoBlock(),
    el('div', { class: 'panel browser' },
      el('h2', { text: 'Recent' }), recents.length ? recents : el('div', { class: 'muted', text: 'Nothing yet.' }),
      el('h2', { text: 'Found in ' + listing.root }), found.length ? found : el('div', { class: 'muted', text: 'No other .lug files here.' }),
      el('h2', { text: 'Open a path' }), el('div', { class: 'toolbar' }, typed, el('button', { text: 'Browse...', title: 'Choose a luggage with the system file chooser', onclick: browse }), el('button', { class: 'primary', text: 'Open', onclick: open })),
      el('div', { class: 'actions' }, el('button', { text: 'Create a new one...', onclick: createFlow }),
        el('button', { text: 'Lock', onclick: async () => { try { await http('POST', '/api/session.lock', {}); } catch { /* already gone */ } setToken(null); endSession('Locked.'); } }))),
    message ? el('div', { class: 'note', text: message }) : null));
}

// ---------------------------------------------------------------- unlock
async function showUnlock(path) {
  let info;
  try { info = await api.call('luggage.info', { path }); } catch (err) {
    return showFront(`Cannot read ${path}: ${err.message}`);
  }
  if (info.error || info.params_error) return showFront(`${basename(path)} is not a Luggage: ${info.error || info.params_error}`);
  state.path = path;
  const errorLine = el('div', { class: 'error', style: 'min-height:1.4em' });
  const pass = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
  const pin = info.pin_likely ? el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' }) : null;
  const accept = el('div');
  const unlockButton = el('button', { class: 'primary', text: 'Unlock' });
  let acceptWord = false;

  const hardware = info.has_fido2 || info.has_tpm;
  const how = [];
  if (info.has_passphrase) how.push('a passphrase');
  if (info.has_fido2) how.push(info.pin_likely ? 'a security key (touch + PIN)' : 'a security key (touch)');
  if (info.has_tpm) how.push("this machine's TPM");

  async function attempt() {
    errorLine.textContent = '';
    const typed = pass.value;
    const typedPin = pin ? pin.value : null;
    pass.value = ''; if (pin) pin.value = '';
    if (!typed && !hardware) { errorLine.textContent = 'Type the passphrase.'; pass.focus(); return; }
    const params = { path };
    if (typed) params.passphrase = typed;
    if (acceptWord) params.accept_rollback = 'ACCEPT';
    state.unlockContext = { pin: typedPin || null };
    unlockButton.disabled = true;
    status(hardware && !typed ? 'Unlocking...' : 'Unlocking with the passphrase...', 0);
    try {
      const summary = await api.call('luggage.open', params);
      status('');
      state.name = summary.name;
      showMain();
    } catch (err) {
      status('');
      unlockButton.disabled = false;
      if (err.code === 'wrong_passphrase') { errorLine.textContent = 'Wrong passphrase. Try again.'; pass.focus(); }
      else if (err.code === 'rollback_detected') {
        errorLine.textContent = '';
        const word = await typedDialog(err.message + '\n\nIf this is intentional (for example you restored an old backup on purpose), this becomes the new locally-trusted baseline.', 'ACCEPT', 'Possible rollback');
        if (word === 'ACCEPT') { acceptWord = true; attempt(); }
      } else if (err.code === 'cancelled') { errorLine.textContent = 'Cancelled.'; }
      else errorLine.textContent = err.message;
    } finally { state.unlockContext = null; }
  }
  unlockButton.addEventListener('click', attempt);
  pass.addEventListener('keydown', (e) => { if (e.key === 'Enter') attempt(); });

  render(el('div', { class: 'panel' }, el('h2', { text: basename(path) }),
    el('div', { class: 'kv' },
      el('span', { class: 'k', text: 'Format' }), el('span', { text: info.format_label || String(info.format_version) }),
      el('span', { class: 'k', text: 'Opens with' }), el('span', { text: how.join(', ') || 'unknown' })),
    info.has_passphrase ? el('div', { class: 'row' }, el('label', { text: hardware ? 'Passphrase (leave empty to use the key)' : 'Passphrase' }), pass) : null,
    pin ? el('div', { class: 'row' }, el('label', { text: 'Security key PIN' }), pin) : null,
    hardware && !info.has_passphrase ? el('div', { class: 'muted', text: 'Plug in the key, press Unlock and touch it when asked.' }) : null,
    errorLine, accept,
    el('div', { class: 'actions' }, el('button', { text: 'Back', onclick: () => showFront() }), unlockButton)));
  pass.focus();
}

// ---------------------------------------------------------------- create
async function createFlow() {
  const path = await api.chooseNewLuggage();
  if (!path) return;
  let kind = 'password';
  const body = el('div');
  const errorLine = el('div', { class: 'error', style: 'min-height:1.4em' });
  const create = el('button', { class: 'primary', text: 'Create' });
  let pass1, pass2, meter, meterText;

  async function drawKind() {
    pass1 = pass2 = null;
    const nodes = [];
    if (kind === 'password') {
      pass1 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
      pass2 = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
      meter = el('div'); meterText = el('div', { class: 'muted' });
      let timer = null;
      pass1.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(async () => {
          const s = await api.call('luggage.strength', { passphrase: pass1.value });
          const pct = Math.min(100, (s.bits / 80) * 100);
          meter.replaceChildren(el('div', { style: `width:${pct}%;background:${s.bits < 40 ? 'var(--bad)' : s.bits < 60 ? 'var(--warn)' : 'var(--ok)'}` }));
          meterText.textContent = pass1.value ? `${Math.round(s.bits)} bits \u00b7 ${s.crack_time}` + (s.short ? ' \u00b7 short' : '') : '';
        }, 150);
      });
      meter.className = 'meter';
      nodes.push(el('div', { class: 'row' }, el('label', { text: 'Passphrase' }), pass1, meter, meterText),
        el('div', { class: 'row' }, el('label', { text: 'Confirm passphrase' }), pass2));
    } else {
      const w = await api.call('luggage.create_warning', { kind });
      nodes.push(el('div', { class: 'box', text: w.warning }),
        el('div', { class: 'muted', text: w.word ? `You will be asked to type ${w.word}.` : 'The touch of the key is the confirmation: nothing is created until you touch it.' }));
    }
    body.replaceChildren(...nodes);
  }

  async function submit() {
    errorLine.textContent = '';
    const params = { path, kind };
    if (kind === 'password') {
      if (!pass1.value) { errorLine.textContent = 'Type a passphrase.'; return; }
      if (pass1.value !== pass2.value) { errorLine.textContent = 'The passphrases do not match.'; return; }
      params.passphrase = pass1.value; pass1.value = ''; pass2.value = '';
    }
    create.disabled = true;
    status(kind === 'password' ? 'Creating...' : 'Creating... follow the prompts of your key / TPM', 0);
    try {
      let summary;
      try { summary = await api.call('luggage.create', params); } catch (err) {
        if (err.code !== 'confirmation_required') throw err;
        status('');
        const typed = await warningDialog(err.warning, err.word);
        if (typed !== err.word) { create.disabled = false; return; }
        status('Creating...', 0, true);
        summary = await api.call('luggage.create', { ...params, confirm: typed });
      }
      status('');
      state.path = path; state.name = summary.name;
      showMain();
    } catch (err) {
      status('');
      create.disabled = false;
      errorLine.textContent = err.message;
    }
  }
  create.addEventListener('click', submit);
  const picker = el('div', { class: 'kinds' }, ...CREATE_KINDS.map(([value, label, hint]) =>
    el('label', {}, el('input', { type: 'radio', name: 'kind', value, checked: value === kind, onchange: () => { kind = value; drawKind(); } }),
      el('span', {}, el('b', { text: label }), el('span', { class: 'muted', text: '  ' + hint })))));
  render(el('div', { class: 'panel' }, el('h2', { text: 'Create ' + basename(path) }),
    el('div', { class: 'muted', text: 'The first way in to open it:' }), picker, body, errorLine,
    el('div', { class: 'actions' }, el('button', { text: 'Back', onclick: () => showFront() }), create)));
  await drawKind();
}

// ---------------------------------------------------------------- lock + idle
async function lock(reason) {
  if (state.locking) return;
  state.locking = true;
  if (tabCleanup) { try { await tabCleanup('force'); } catch { /* nothing to clean */ } tabCleanup = null; }
  document.getElementById('modals').replaceChildren();
  render(el('div', { class: 'front' }, el('div', { class: 'muted', text: 'Locking...' })));
  try { await api.call('luggage.close'); } catch { /* the process may be gone */ }
  state.locking = false;
  showFront(reason ? `Locked (${reason.toLowerCase()}).` : undefined);
}

let idleTimer = null;
let lastPing = 0;
function bumpIdle() {
  if (token && Date.now() - lastPing > 60000) { lastPing = Date.now(); http('GET', '/api/session.state').catch(() => {}); }
  clearTimeout(idleTimer);
  if (state.path && document.querySelector('.topbar')) idleTimer = setTimeout(() => lock('Idle for 5 minutes'), IDLE_LOCK_MS);
}
for (const type of ['mousemove', 'mousedown', 'keydown', 'wheel', 'touchstart']) document.addEventListener(type, bumpIdle, true);

// ---------------------------------------------------------------- main
const TABS = [['secrets', 'Secrets'], ['files', 'Files'], ['keys', 'Keys'], ['utilities', 'Utilities']];

function showMain() {
  state.tab = 'secrets';
  const content = el('div', { class: 'content' });
  const tabs = el('div', { class: 'tabs' });
  async function go(tab) {
    if (tabCleanup) {
      const ok = await tabCleanup();
      if (ok === false) return;
      tabCleanup = null;
    }
    state.tab = tab;
    for (const b of tabs.children) b.classList.toggle('active', b.dataset.tab === tab);
    content.replaceChildren();
    ({ secrets: secretsTab, files: filesTab, keys: keysTab, utilities: utilitiesTab })[tab](content);
  }
  for (const [id, label] of TABS) tabs.append(el('button', { 'data-tab': id, text: label, onclick: () => go(id) }));
  render(el('div', { class: 'topbar' }, el('span', { class: 'name', text: state.name }), tabs,
    el('button', { text: 'Lock', onclick: () => guardedLock() })), content);
  go('secrets');
  bumpIdle();
}
async function guardedLock() {
  if (tabCleanup) { const ok = await tabCleanup(); if (ok === false) return; tabCleanup = null; }
  lock();
}

// ---------------------------------------------------------------- Secrets tab
function secretsTab(root) {
  const s = { names: [], filter: '', current: null, original: '', open: new Set() };
  const search = el('input', { placeholder: 'Search by name (* ? [ for a glob)', spellcheck: 'false' });
  const list = el('div', { class: 'list' });
  const title = el('div', { class: 'title' });
  const editor = el('textarea', { spellcheck: 'false', disabled: true, autocomplete: 'off' });
  const buttons = {};
  const dirty = () => s.current !== null && editor.value !== s.original;

  function refreshButtons() {
    const on = s.current !== null;
    for (const key of ['save', 'revert', 'rename', 'del', 'gen', 'copy']) buttons[key].disabled = !on;
    buttons.save.disabled = !dirty(); buttons.revert.disabled = !dirty();
    title.textContent = on ? s.current + (dirty() ? '  (unsaved)' : '') : 'Select a secret, or create a new one';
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
  function drawList() {
    const match = nameMatcher(s.filter);
    const top = buildTree(s.names);
    const hit = (node) => (node.hit = (node.secret !== null && match(node.secret)) || [...node.children.values()].map(hit).some(Boolean));
    hit(top);
    if (s.current) { const parts = s.current.split('/'); for (let k = 1; k < parts.length; k++) s.open.add(parts.slice(0, k).join('/')); }
    const width = String(Math.max(0, s.names.length - 1)).length;
    const rows = [];
    (function walk(node, depth) {
      const kids = [...node.children.entries()].sort(([a, x], [b, y]) =>
        (x.children.size > 0) === (y.children.size > 0) ? a.toLowerCase().localeCompare(b.toLowerCase()) : x.children.size > 0 ? -1 : 1);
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
          child.secret !== null ? el('span', { class: 'idx', text: `[${String(child.index).padStart(width)}] ` }) : '', part || '/'));
        if (open) walk(child, depth + 1);
      }
    })(top, 0);
    list.replaceChildren(...rows);
    if (!rows.length) list.append(el('div', { class: 'item muted', text: s.filter ? 'No secrets match.' : 'No secrets stored.' }));
  }
  async function reload() {
    s.names = (await api.call('secrets.list')).map((x) => x.name);
    drawList();
  }
  async function leave() {          // false: the user wants to stay
    if (!dirty()) return true;
    return confirmDialog(`Discard the unsaved changes to ${s.current}?`, { yes: 'Discard', danger: true });
  }
  function clearEditor() { editor.value = ''; s.current = null; s.original = ''; editor.disabled = true; }
  async function select(name) {
    if (name === s.current) return;
    if (!(await leave())) return;
    await guarded(async () => {
      const text = await api.call('secrets.get', { name });
      s.current = name; s.original = text; editor.value = text; editor.disabled = false;
      drawList(); refreshButtons(); editor.focus();
    }, { what: 'Opening the secret' });
  }
  async function save() {
    await guarded(async () => {
      await api.call('secrets.set', { name: s.current, text: editor.value });
      s.original = editor.value; refreshButtons(); status('Saved.');
    }, { what: 'Saving' });
  }
  async function newSecret() {
    if (!(await leave())) return;
    const name = await promptText('Name of the new secret', '', { title: 'New secret' });
    if (!name || !name.trim()) return;
    await guarded(async () => {
      if (s.names.includes(name)) throw new Error(`A secret named ${name} already exists.`);
      await api.call('secrets.set', { name, text: '' });
      await reload(); s.current = null; await select(name);
    }, { what: 'Creating the secret' });
  }
  async function rename() {
    const next = await promptText('New name', s.current, { title: 'Rename' });
    if (!next || next === s.current) return;
    if (dirty()) await save();
    await guarded(async () => {
      await api.call('secrets.rename', { name: s.current, new_name: next });
      s.current = next; await reload(); refreshButtons();
    }, { what: 'Renaming' });
  }
  async function del() {
    if (!(await confirmDialog(`Delete the secret ${s.current}? This cannot be undone.`, { yes: 'Delete', danger: true }))) return;
    await guarded(async () => {
      await api.call('secrets.delete', { name: s.current });
      clearEditor(); await reload(); refreshButtons();
    }, { what: 'Deleting' });
  }
  async function copy() {
    const start = editor.selectionStart, end = editor.selectionEnd;
    let text = editor.value.slice(start, end);
    if (!text) {
      const lines = editor.value.split('\n');
      const lineAt = editor.value.slice(0, start).split('\n').length - 1;
      const passLine = /^\s*pass(word)?\s*:\s*/i;
      const candidate = passLine.test(lines[lineAt] || '') ? lines[lineAt] : lines.find((l) => passLine.test(l));
      text = candidate ? candidate.replace(passLine, '').trimEnd() : editor.value;
    }
    if (!text) return;
    await api.copyWithExpiry(text, CLIPBOARD_SECONDS);
    status(`Copied. The clipboard is cleared in ${CLIPBOARD_SECONDS} s.`);
  }
  function genMenu() {
    const pop = el('div', { class: 'pop' }, ...GENERATE_KINDS.map(([kind, label], i) =>
      el('div', { onclick: async () => {
        pop.remove();
        await guarded(async () => {
          const pw = await api.call('secrets.generate', { kind });
          editor.setRangeText(pw, editor.selectionStart, editor.selectionEnd, 'end');
          editor.focus(); refreshButtons();
        }, { what: 'Generating' });
      } }, `${i + 1}  ${label}`)));
    buttons.gen.parentNode.append(pop);
    const away = (e) => { if (!pop.contains(e.target)) { pop.remove(); document.removeEventListener('mousedown', away, true); } };
    setTimeout(() => document.addEventListener('mousedown', away, true), 0);
  }

  buttons.save = el('button', { class: 'primary', text: 'Save', onclick: save });
  buttons.revert = el('button', { text: 'Revert', onclick: () => { editor.value = s.original; refreshButtons(); } });
  buttons.rename = el('button', { text: 'Rename', onclick: rename });
  buttons.del = el('button', { class: 'danger', text: 'Delete', onclick: del });
  buttons.gen = el('button', { text: 'Generate...', onclick: genMenu });
  buttons.copy = el('button', { text: 'Copy', onclick: copy });
  editor.addEventListener('input', refreshButtons);
  editor.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); if (dirty()) save(); } });
  search.addEventListener('input', () => { s.filter = search.value; drawList(); });

  root.append(el('div', { class: 'split' },
    el('div', { class: 'left' }, el('div', { class: 'head' }, search, el('button', { text: '+ New', onclick: newSecret })), list),
    el('div', { class: 'right' }, title, editor,
      el('div', { class: 'toolbar' }, buttons.save, buttons.revert, buttons.rename, buttons.del,
        el('span', { class: 'menu' }, buttons.gen), buttons.copy))));
  tabCleanup = async (mode) => {
    if (mode !== 'force' && !(await leave())) return false;
    clearEditor();                         // the text is dropped when leaving the tab or locking
    return true;
  };
  guarded(reload, { what: 'Listing secrets' }).then(refreshButtons);
}

// ---------------------------------------------------------------- Files tab
function filesTab(root) {
  const f = { rows: [], expanded: new Set(['/']), selected: '/', filter: '' };
  const search = el('input', { placeholder: 'Search by name', spellcheck: 'false' });
  const tree = el('div', { class: 'list tree' });
  const preview = el('div', { class: 'right' });
  const rowOf = (p) => f.rows.find((r) => r.path === p);

  function visibleRows() {
    const match = nameMatcher(f.filter);
    const byPath = new Map(f.rows.map((r) => [r.path, r]));
    const keep = new Set(['/']);
    if (f.filter) {
      for (const r of f.rows) if (match(basename(r.path))) { for (let p = r.path; p !== '/'; p = parentOf(p)) keep.add(p); keep.add(r.path); }
    }
    const children = new Map();
    for (const r of f.rows) { const p = parentOf(r.path); (children.get(p) || children.set(p, []).get(p)).push(r); }
    const out = [];
    (function walk(dir, depth) {
      for (const r of (children.get(dir) || []).sort((a, b) => (a.type === b.type ? a.path.localeCompare(b.path) : a.type === 'dir' ? -1 : 1))) {
        if (f.filter && !keep.has(r.path)) continue;
        out.push([r, depth]);
        if (r.type === 'dir' && (f.filter || f.expanded.has(r.path))) walk(r.path, depth + 1);
      }
    })('/', 0);
    return out;
  }
  function drawTree() {
    const rows = visibleRows();
    tree.replaceChildren(el('div', { class: 'row' + (f.selected === '/' ? ' sel' : ''), onclick: () => { f.selected = '/'; drawTree(); }, ondragover: allowDrop, ondrop: (e) => dropOn(e, '/') },
      '[/]  (top)'),
      ...rows.map(([r, depth]) => {
        const open = r.type === 'dir' && (f.filter || f.expanded.has(r.path));
        const row = el('div', {
          class: 'row' + (r.path === f.selected ? ' sel' : ''), draggable: 'true',
          onclick: () => {
            f.selected = r.path;
            if (r.type === 'dir' && !f.filter) { f.expanded.has(r.path) ? f.expanded.delete(r.path) : f.expanded.add(r.path); }
            if (r.type === 'file') showFile(r); else clearPreview();
            drawTree();
          },
          ondblclick: () => { if (r.type === 'file') display(r); },
          ondragstart: (e) => { e.dataTransfer.setData('text/x-luggage-path', r.path); e.dataTransfer.effectAllowed = 'move'; },
        }, '  '.repeat(depth) + (r.type === 'dir' ? (open ? '▾ ' : '▸ ') : '  ') + basename(r.path),
        el('span', { class: 'size', text: r.type === 'file' ? humanSize(r.size) : '' }));
        if (r.type === 'dir') { row.addEventListener('dragover', allowDrop); row.addEventListener('drop', (e) => dropOn(e, r.path)); }
        return row;
      }));
    refreshButtons();
  }
  function allowDrop(e) { e.preventDefault(); }
  function targetDir() { const r = rowOf(f.selected); return !r || r.type === 'dir' ? f.selected : parentOf(r.path); }

  async function reload() { f.rows = await api.call('files.tree'); drawTree(); }
  async function importPaths(paths, dir) {
    for (const disk of paths) {
      status(`Importing ${basename(disk)}...`, 0);
      try {
        // A file keeps its name inside the target folder; a folder is imported inside it (the library's rule).
        await api.call('files.import', { disk_path: disk, virtual_path: dir });
      } catch (err) {
        status('');
        if (err.code === 'exists' || err.code === 'bad_path') await messageDialog(err.message, 'Import');
        else await messageDialog(err.message, 'Import failed');
      }
    }
    status('Import finished.');
    await reload();
  }
  async function dropOn(e, dir) {
    e.preventDefault(); e.stopPropagation();
    tree.classList.remove('dropping');
    const moved = e.dataTransfer.getData('text/x-luggage-path');
    if (moved) {
      if (moved === dir || dir.startsWith(moved + '/') || parentOf(moved) === dir) return;
      return guarded(async () => { await api.call('files.move', { source_path: moved, target_path: dir }); await reload(); }, { what: 'Moving' });
    }
    if (e.dataTransfer.files.length) status('A browser cannot tell the server where a dropped file lives: use Import and type its path.', 6000);
  }
  tree.addEventListener('dragover', (e) => { e.preventDefault(); tree.classList.add('dropping'); });
  tree.addEventListener('dragleave', () => tree.classList.remove('dropping'));
  tree.addEventListener('drop', (e) => dropOn(e, targetDir()));

  const IMAGE_EXT = /\.(png|jpe?g|gif|webp|bmp|svg|ico)$/i;
  const TEXT_EXT = /\.(txt|md|csv|tsv|json|ya?ml|toml|ini|cfg|conf|log|xml|html?|css|js|py|sh|c|h|cpp|java|rs|go|tex|rst|sql)$/i;
  const kindOf = (path) => IMAGE_EXT.test(path) ? 'image' : TEXT_EXT.test(path) ? 'text' : /\.pdf$/i.test(path) ? 'PDF'
    : /\.(docx?|xlsx?|pptx?|odt|ods|odp)$/i.test(path) ? 'office document' : 'file';
  // The selected file: its name and size, centred, and a button to try to display it (text and images are
  // shown here from memory; nothing is written to disk).
  function showFile(r) {
    if (blobUrl) { URL.revokeObjectURL(blobUrl); blobUrl = null; }
    preview.replaceChildren(el('div', { class: 'filecard' },
      el('div', { class: 'fname', text: basename(r.path) }),
      el('div', { class: 'muted', text: r.path }),
      el('div', { class: 'muted', text: `${humanSize(r.size)} \u00b7 ${kindOf(r.path)}` }),
      el('div', { class: 'toolbar' },
        el('button', { class: 'primary', text: 'Display', onclick: () => display(r) }),
        el('button', { text: 'Extract...', onclick: () => { f.selected = r.path; extract(); } }))));
  }
  let blobUrl = null;
  function revokeOnLeave(url) { if (blobUrl) URL.revokeObjectURL(blobUrl); blobUrl = url; }
  async function display(r) {
    const header = el('div', { class: 'title', text: `${r.path}  (${humanSize(r.size)})` });
    const toolbar = el('div', { class: 'toolbar' }, el('button', { text: 'Back', onclick: () => showFile(r) }),
      el('button', { text: 'Extract...', onclick: () => { f.selected = r.path; extract(); } }));
    await guarded(async () => {
      if (IMAGE_EXT.test(r.path)) {
        const img = await api.call('files.image', { virtual_path: r.path });
        preview.replaceChildren(header, el('div', { class: 'imgbox' }, el('img', { class: 'shown', src: `data:${img.mime};base64,${img.data}`, alt: basename(r.path) })), toolbar);
        return;
      }
      if (/\.pdf$/i.test(r.path)) {
        // The browser's own PDF viewer, fed from memory: a blob: URL that lives until we leave this view.
        const pdf = await api.call('files.pdf', { virtual_path: r.path });
        const bytes = Uint8Array.from(atob(pdf.data), (c) => c.charCodeAt(0));
        const url = URL.createObjectURL(new Blob([bytes], { type: 'application/pdf' }));
        revokeOnLeave(url);
        preview.replaceChildren(header, el('iframe', { class: 'pdfview', src: url, title: basename(r.path) }), toolbar);
        return;
      }
      const v = await api.call('files.view', { virtual_path: r.path });
      if (v.binary) {
        const why = v.too_large ? `Too large to preview (${humanSize(v.size)}).` : kindOf(r.path) === 'office document'
          ? 'There is no built-in viewer for Office documents yet.' : 'This looks like a binary file.';
        preview.replaceChildren(header, el('div', { class: 'filecard' }, el('div', { class: 'box', text: why + ' Extract it to open it with another program.' })), toolbar);
        return;
      }
      preview.replaceChildren(header, el('textarea', { readonly: true, class: 'mono', value: v.text, spellcheck: 'false' }), toolbar);
    }, { what: 'Displaying' });
  }
  function clearPreview() { preview.replaceChildren(el('div', { class: 'muted filecard', text: 'Select a file to see it here, or double-click it to display it. Use Import to add files from this machine.' })); }

  async function extract() {
    const r = rowOf(f.selected);
    if (!r) return status('Select a file or folder first.');
    const dest = r.type === 'file' ? await api.chooseSaveFile(basename(r.path)) : await api.chooseSaveFolder();
    if (!dest) return;
    await guarded(async () => {
      try { await api.call('files.extract', { virtual_path: r.path, disk_path: dest }); } catch (err) {
        if (err.code !== 'exists') throw err;
        if (!(await confirmDialog(`${err.message}\nOverwrite?`, { yes: 'Overwrite', danger: true }))) return;
        await api.call('files.extract', { virtual_path: r.path, disk_path: dest, overwrite: true });
      }
      status(`Extracted to ${dest}.`);
    }, { what: 'Extracting' });
  }
  async function mkdir() {
    const name = await promptText('Name of the new folder', '', { title: 'New folder' });
    if (!name || !name.trim()) return;
    await guarded(async () => { await api.call('files.mkdir', { virtual_path: joinVirtual(targetDir(), name.trim()) }); await reload(); }, { what: 'Creating the folder' });
  }
  async function rename() {
    const r = rowOf(f.selected);
    if (!r) return;
    const next = await promptText('New path (rename or move)', r.path, { title: 'Rename / move' });
    if (!next || next === r.path) return;
    await guarded(async () => { await api.call('files.move', { source_path: r.path, target_path: next }); f.selected = next; await reload(); }, { what: 'Moving' });
  }
  async function del() {
    const r = rowOf(f.selected);
    if (!r) return;
    await guarded(async () => {
      const { count } = await api.call('files.delete', { virtual_path: r.path, dry_run: true });
      if (!(await confirmDialog(`Delete ${r.path}? ${count} element${count === 1 ? '' : 's'} will go. This cannot be undone.`, { yes: 'Delete', danger: true }))) return;
      await api.call('files.delete', { virtual_path: r.path });
      f.selected = '/'; clearPreview(); await reload();
    }, { what: 'Deleting' });
  }
  const btn = {};
  btn.files = el('button', { text: 'Import files...', onclick: async () => { const p = await api.chooseImportFiles(); if (p) importPaths(p, targetDir()); } });
  btn.folder = el('button', { text: 'Import folder...', onclick: async () => { const p = await api.chooseImportFolder(); if (p) importPaths([p], targetDir()); } });
  btn.extract = el('button', { text: 'Extract...', onclick: extract });
  btn.mkdir = el('button', { text: 'New folder', onclick: mkdir });
  btn.rename = el('button', { text: 'Rename / move', onclick: rename });
  btn.del = el('button', { class: 'danger', text: 'Delete', onclick: del });
  function refreshButtons() { const on = f.selected !== '/' && !!rowOf(f.selected); btn.extract.disabled = btn.rename.disabled = btn.del.disabled = !on; }
  search.addEventListener('input', () => { f.filter = search.value; drawTree(); });

  root.append(el('div', { class: 'split' },
    el('div', { class: 'left', style: 'width:430px' }, el('div', { class: 'head' }, search),
      el('div', { class: 'head', style: 'flex-wrap:wrap' }, btn.files, btn.folder, btn.mkdir),
      el('div', { class: 'head', style: 'flex-wrap:wrap;padding-top:0' }, btn.extract, btn.rename, btn.del), tree),
    preview));
  clearPreview();
  tabCleanup = () => { preview.replaceChildren(); if (blobUrl) { URL.revokeObjectURL(blobUrl); blobUrl = null; } return true; };
  guarded(reload, { what: 'Listing files' });
}

// ---------------------------------------------------------------- Keys tab
function keysTab(root) {
  const k = { slots: [], selected: null, highlight: null };
  const infoBox = el('section');
  const table = el('section');
  const buttons = {};

  const KV = (rows) => el('div', { class: 'kv' }, ...rows.flatMap(([a, b]) => [el('span', { class: 'k', text: a }), el('span', { class: 'mono', text: b })]));
  function draw(data) {
    const i = data.info;
    const counts = i.keyslot_counts_public ? Object.entries(i.keyslot_counts_public).map(([t, n]) => `${n} ${t}`).join(', ') : 'none (format_version 1)';
    infoBox.replaceChildren(el('h2', { text: 'Luggage info' }), KV([
      ['Name', i.name], ['Format', i.format_label || String(i.format_version)],
      ['KDF', i.kdf ? (i.kdf + (i.argon2_memory_cost_kib ? ` (${Math.round(i.argon2_memory_cost_kib / 1024)} MiB, t=${i.argon2_time_cost}, p=${i.argon2_parallelism})` : '')) : '-'],
      ['File size', humanSize(i.file_size_bytes)], ['Public keyslot summary', counts],
      ['FIDO2 PIN hints', (i.fido2_uv_hints || []).join(', ') || '-'], ['Identity', i.luggage_id_display || '-'],
      ['Rollback', `${data.rollback.status}: ${data.rollback.explanation} (generation ${data.rollback.current_generation ?? '-'}, recorded ${data.rollback.recorded_generation ?? '-'})`],
      ['Unlocked with', data.slots.filter((x) => x.opened_this_session).map((x) => x.type).join(', ') || '-'],
    ]));
    k.slots = data.slots;
    const head = ['ID', 'TYPE', 'DEVICE', 'HOST', 'DIFFICULTY', 'DETAILS', 'CREATED (UTC)'];
    table.replaceChildren(el('h2', { text: 'Keyslots' }),
      el('table', {}, el('thead', {}, el('tr', {}, head.map((h) => el('th', { text: h })))),
        el('tbody', {}, data.slots.map((s) => el('tr', {
          class: (s.slot_id === k.selected ? 'sel ' : '') + (s.slot_id === k.highlight ? 'hit' : ''),
          onclick: () => { k.selected = s.slot_id; draw(data); },
        }, [s.id, s.type, s.device, s.host, s.difficulty, s.details, s.created].map((c) => el('td', { text: c })))))),
      el('div', { class: 'muted', style: 'margin:8px 0', text: 'Summary: ' + data.summary + '.' }),
      el('div', { class: 'toolbar' }, buttons.add, buttons.remove, buttons.pass, buttons.identify));
    buttons.remove.disabled = !k.selected;
  }
  async function refresh() { return guarded(async () => draw(await api.call('keys.list')), { what: 'Listing keys' }); }

  async function addKey() {
    const kind = await choiceDialog('Add a key', KEY_KINDS);
    if (!kind) return;
    await guarded(async () => {
      if (kind === 'password') {
        const first = await promptText('Passphrase for the new keyslot', '', { password: true, title: 'New passphrase' });
        if (first === null) return;
        const second = await promptText('Repeat it', '', { password: true, title: 'New passphrase' });
        if (second !== first) { await messageDialog('Passphrases do not match. No keyslot was enrolled.'); return; }
        const strength = await api.call('luggage.strength', { passphrase: first });
        if (strength.short && !(await confirmDialog(`That passphrase is only ${strength.length} characters long. ${strength.min_recommended_length}+ is recommended. Use it anyway?`, { yes: 'Use it', danger: true }))) return;
        const r = await api.call('keys.add', { kind, passphrase: first });
        status('Enrolled keyslot ' + r.slot_id.slice(0, 6) + '. It can now open this Luggage on its own.');
      } else {
        let r;
        try { r = await api.call('keys.add', { kind }); } catch (err) {
          if (err.code !== 'confirmation_required') throw err;
          const typed = await warningDialog(err.warning, err.word);
          if (typed !== err.word) return;
          status('Enrolling... follow the prompts of your key / TPM', 0);
          r = await api.call('keys.add', { kind, confirm: typed });
        }
        status('Enrolled keyslot ' + r.slot_id.slice(0, 6) + '. It can now open this Luggage on its own.', 6000);
      }
      await refresh();
    }, { what: 'Adding the key' });
  }
  async function removeKey() {
    const slot = k.slots.find((x) => x.slot_id === k.selected);
    if (!slot) return;
    if (!(await confirmDialog(`Remove keyslot ${slot.id} (${slot.type})? Whatever it held will no longer open this Luggage.`, { yes: 'Remove', danger: true }))) return;
    await guarded(async () => {
      try { await api.call('keys.remove', { slot_id: slot.slot_id }); } catch (err) {
        if (err.code !== 'confirmation_required') throw err;
        const typed = await warningDialog(err.warning, err.word);
        if (typed !== err.word) return;
        await api.call('keys.remove', { slot_id: slot.slot_id, confirm: typed });
      }
      k.selected = null; status('Keyslot removed.'); await refresh();
    }, { what: 'Removing the key' });
  }
  async function changePass() {
    const old = await promptText('Current passphrase', '', { password: true, title: 'Change passphrase' });
    if (old === null) return;
    const first = await promptText('New passphrase', '', { password: true, title: 'Change passphrase' });
    if (first === null) return;
    const second = await promptText('Repeat the new passphrase', '', { password: true, title: 'Change passphrase' });
    if (second !== first) { await messageDialog('Passphrases do not match. Nothing was changed.'); return; }
    await guarded(async () => {
      await api.call('keys.change_passphrase', { old, new: first });
      status('Passphrase changed.', 8000);
      await refresh();
    }, { what: 'Changing the passphrase' });
  }
  async function identify() {
    status('Touch the key you want to identify...', 0);
    await guarded(async () => {
      const r = await api.call('keys.identify');
      status('');
      k.highlight = r.slot_id;
      await messageDialog(r.slot_id ? `The connected key opens keyslot ${r.id}.` : 'No enrolled keyslot is opened by the connected key.', 'Identify');
      await refresh();
    }, { what: 'Identifying' });
  }
  buttons.add = el('button', { class: 'primary', text: 'Add key...', onclick: addKey });
  buttons.remove = el('button', { class: 'danger', text: 'Remove', onclick: removeKey, disabled: true });
  buttons.pass = el('button', { text: 'Change passphrase...', onclick: changePass });
  buttons.identify = el('button', { text: 'Identify a key', onclick: identify });
  root.append(el('div', { class: 'page' }, infoBox, table));
  tabCleanup = () => true;
  refresh();
}

// ---------------------------------------------------------------- Utilities tab
function utilitiesTab(root) {
  const signOut = el('pre', { class: 'out', text: '' });
  const verifyOut = el('div');
  const rollbackOut = el('div');
  let diskPath = null, record = '';

  // Sign
  const signSource = el('select', {}, el('option', { value: 'disk', text: 'A file on disk' }), el('option', { value: 'lug', text: 'A file inside the Luggage' }));
  const signFile = el('input', { class: 'mono', placeholder: 'path inside the Luggage, e.g. /docs/a.txt', style: 'display:none;width:320px' });
  const signDisk = el('span', { class: 'muted', text: 'none chosen' });
  const signPick = el('button', { text: 'Choose file...', onclick: async () => { const p = await api.chooseAnyFile(); if (p) { diskPath = p; signDisk.textContent = p; } } });
  signSource.addEventListener('change', () => {
    const lug = signSource.value === 'lug';
    signFile.style.display = lug ? '' : 'none'; signPick.style.display = lug ? 'none' : ''; signDisk.style.display = lug ? 'none' : '';
  });
  const saveRecord = el('button', { text: 'Save record...', disabled: true, onclick: async () => { const p = await api.saveTextFile('signature.json', signOut.textContent); if (p) status('Saved to ' + p); } });
  const signButton = el('button', { class: 'primary', text: 'Sign', onclick: () => guarded(async () => {
    const params = signSource.value === 'lug' ? { virtual_path: signFile.value } : { disk_path: diskPath };
    if (!params.virtual_path && !params.disk_path) throw new Error('Choose a file first.');
    const rec = await api.call('sign.sign', params);
    signOut.textContent = JSON.stringify(rec, null, 2); saveRecord.disabled = false;
  }, { what: 'Signing' }) });

  // Verify
  let verifyFile = null;
  const verifyFileLabel = el('span', { class: 'muted', text: 'none chosen' });
  const recordBox = el('textarea', { class: 'mono', rows: 5, placeholder: 'Paste the signature record (JSON), or load it from a file', style: 'width:100%', spellcheck: 'false' });
  const keyBox = el('input', { class: 'mono', placeholder: "Public key (hex); empty = this Luggage's identity", style: 'width:100%' });
  const verifyButton = el('button', { class: 'primary', text: 'Verify', onclick: () => guarded(async () => {
    if (!verifyFile) throw new Error('Choose the file that was signed.');
    const r = await api.call('sign.verify', { disk_path: verifyFile, record: recordBox.value, public_key: keyBox.value || null });
    verifyOut.className = r.valid ? 'okmsg' : 'error'; verifyOut.textContent = r.reason;
  }, { what: 'Verifying' }) });

  const exportButton = el('button', { text: 'Export public identity...', onclick: async () => {
    const p = await api.chooseSaveFile('luggage-identity.pub');
    if (!p) return;
    await guarded(async () => { const r = await api.call('sign.export_identity', { disk_path: p }); status('Identity written to ' + r.written); }, { what: 'Exporting' });
  } });

  const rollbackButton = el('button', { class: 'primary', text: 'Run the check', onclick: () => guarded(async () => {
    const r = await api.call('rollback.check');
    rollbackOut.replaceChildren(el('div', { class: r.status === 'ok' ? 'okmsg' : r.status === 'invalid' ? 'error' : 'warn', text: r.status.toUpperCase() + ': ' + r.explanation }),
      el('div', { class: 'muted', text: `Current generation ${r.current_generation ?? '-'}; this machine's record ${r.recorded_generation ?? 'none'}.` }));
  }, { what: 'The rollback check' }) });

  root.append(el('div', { class: 'page' },
    el('section', {}, el('h2', { text: 'Sign' }),
      el('div', { class: 'toolbar' }, signSource, signPick, signDisk, signFile, signButton),
      signOut, el('div', { class: 'toolbar', style: 'margin-top:8px' }, saveRecord)),
    el('section', {}, el('h2', { text: 'Verify' }),
      el('div', { class: 'toolbar' }, el('button', { text: 'Choose signed file...', onclick: async () => { const p = await api.chooseAnyFile(); if (p) { verifyFile = p; verifyFileLabel.textContent = p; } } }), verifyFileLabel),
      el('div', { class: 'row' }, recordBox, el('div', { class: 'toolbar' }, el('button', { text: 'Load record from file...', onclick: async () => { const t = await api.loadTextFile(); if (t) recordBox.value = t; } }))),
      el('div', { class: 'row' }, keyBox), el('div', { class: 'toolbar' }, verifyButton, verifyOut)),
    el('section', {}, el('h2', { text: 'Identity' }), el('div', { class: 'muted', text: "The public key that verifies this Luggage's signatures." }),
      el('div', { class: 'toolbar', style: 'margin-top:8px' }, exportButton)),
    el('section', {}, el('h2', { text: 'Rollback check' }),
      el('div', { class: 'muted', text: "Compares the file's generation with this machine's own record, to spot a replaced older copy." }),
      el('div', { class: 'toolbar', style: 'margin:8px 0' }, rollbackButton), rollbackOut)));
  tabCleanup = () => { recordBox.value = ''; signOut.textContent = ''; return true; };
}

// ---------------------------------------------------------------- start
(async function start() {
  if (token) {
    try { await enterSession(); return; } catch { setToken(null); }
  }
  showGate();
})();
