// Drives the web GUI in headless Chromium over the DevTools protocol and saves the pictures of the manual's front page.
// Started by shots.py (which runs the throw-away server and the browser); not meant to be run alone.
// Usage: node shots.js GUI_PORT CDP_PORT OUT_DIR [STAGE ...]     (no stage: all of them, in order)
'use strict';
const fs = require('fs');
const path = require('path');

const [GUI_PORT, CDP_PORT, OUT, ...ONLY] = process.argv.slice(2);
const LUGGAGE_PASSPHRASE = 'correct horse battery';      // dummy, like everything else in the pictures
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function connect() {
  for (let i = 0; i < 50; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json();
      const page = list.find((t) => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* the browser is still starting */ }
    await sleep(200);
  }
  throw new Error('no headless browser on port ' + CDP_PORT);
}

(async () => {
  const ws = new WebSocket(await connect());
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0;
  const pending = new Map();
  const problems = [];
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); return; }
    if (d.method === 'Runtime.exceptionThrown') problems.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const i = ++id;
    pending.set(i, (d) => (d.error ? reject(new Error(method + ': ' + d.error.message)) : resolve(d.result)));
    ws.send(JSON.stringify({ id: i, method, params }));
  });
  const ev = async (expr) => {
    const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(expr.slice(0, 90) + ': ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  };
  const seen = () => ev(`document.body.innerText.replace(/\\s+/g, ' ').slice(0, 500)`);
  // Waits until a page expression is true (the GUI talks to the server; a luggage's key derivation is slow).
  const until = async (expr, what, ms = 60000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) { if (await ev(`!!(${expr})`)) return; await sleep(100); }
    throw new Error(`timed out waiting for ${what}; the page says: ${await seen()}`);
  };
  const S = JSON.stringify;
  const visible = (x) => `${x} && ${x}.offsetParent`;
  const button = (text, scope = 'document') => `[...${scope}.querySelectorAll('button')].find((b) => b.offsetParent && (b.textContent.trim() || b.title) === ${S(text)})`;
  const click = async (text, scope) => {
    await until(button(text, scope), `button "${text}"`, 20000);
    await ev(`${button(text, scope)}.click()`);
    await sleep(250);
  };
  // Typing as a person would: the value, then the input event the page listens to.
  const type = (selector, value) => ev(`(() => { const i = ${selector}; i.focus(); i.value = ${S(value)};
    i.dispatchEvent(new Event('input', { bubbles: true })); return 1; })()`);
  const enter = (selector) => ev(`${selector}.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))`);
  const item = (text) => `[...document.querySelectorAll('.list .item, .tree .row, .tile')].find((x) => x.textContent.includes(${S(text)}))`;
  const tab = (name) => `[...document.querySelectorAll('.tabs button')].find((b) => b.textContent.trim() === ${S(name)})`;
  // One picture: the framed GUI block plus a small margin, nothing else of the page; the pointer is moved away first.
  // `marks` say where to look: [{ at: expression (or list of them, whose union is meant), label }]. They are not drawn
  // here: the picture stays the GUI's own, and the rectangles go into gui-marks.json for the manual to draw over it, in a
  // colour the GUI does not use.
  const registry = {};
  const rect = (expr) => ev(`(() => { const e = (${expr}); const els = (Array.isArray(e) ? e : [e]);
    const boxes = els.map((x) => x.getBoundingClientRect());
    const x0 = Math.min(...boxes.map((b) => b.left)), y0 = Math.min(...boxes.map((b) => b.top));
    const x1 = Math.max(...boxes.map((b) => b.right)), y1 = Math.max(...boxes.map((b) => b.bottom));
    return { x: x0, y: y0 + scrollY, width: x1 - x0, height: y1 - y0 }; })()`);
  const shot = async (name, { title = '', marks = [] } = {}) => {
    await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1, y: 1 });
    await ev(`document.activeElement && document.activeElement.blur && document.activeElement.blur(), 1`);
    await sleep(500);
    const r = await rect(`document.querySelector('.logoframe')`);
    const pad = 12;
    const clip = { x: Math.max(0, r.x - pad), y: Math.max(0, r.y - pad), width: r.width + 2 * pad, height: r.height + 2 * pad, scale: 1 };
    const found = [];
    for (const { at, label } of marks) {
      const boxes = await Promise.all([].concat(at).map(rect));
      const x0 = Math.min(...boxes.map((b) => b.x)), y0 = Math.min(...boxes.map((b) => b.y));
      const x1 = Math.max(...boxes.map((b) => b.x + b.width)), y1 = Math.max(...boxes.map((b) => b.y + b.height));
      found.push({ label, x: (x0 - clip.x) / clip.width, y: (y0 - clip.y) / clip.height, w: (x1 - x0) / clip.width, h: (y1 - y0) / clip.height });
    }
    const { data } = await send('Page.captureScreenshot', { format: 'png', clip, captureBeyondViewport: true });
    fs.writeFileSync(path.join(OUT, name), Buffer.from(data, 'base64'));
    registry[name] = { title, width: Math.round(clip.width), height: Math.round(clip.height), marks: found };
    console.log('shot', name, Math.round(clip.width) + 'x' + Math.round(clip.height), found.length + ' marks');
  };
  const saveMarks = () => {
    const file = path.join(OUT, 'gui-marks.json');
    let all = {};
    try { all = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* the first run */ }
    fs.writeFileSync(file, JSON.stringify({ ...all, ...registry }, null, 1) + '\n');
  };
  const go = async () => {
    await send('Page.navigate', { url: `http://localhost:${GUI_PORT}/` });
    await until(`document.readyState === 'complete'`, 'the page');
    await until(button('Create luggage'), 'the front page', 90000);      // the GUI unlocks itself first (a slow key derivation)
  };

  // What is on the screen, for finding the way while a stage is being written.
  const dump = async (label = '') => console.log('--- ' + label + '\n' + await ev(`(() => {
    const vis = (x) => x.offsetParent !== null;
    const buttons = [...document.querySelectorAll('button')].filter(vis).map((b) => b.textContent.trim() || b.title || b.className);
    const inputs = [...document.querySelectorAll('input, textarea, select')].filter(vis)
      .map((i) => i.tagName.toLowerCase() + '.' + (i.className || '-') + '[' + (i.type || '') + ']');
    return 'TEXT: ' + document.body.innerText.replace(/\\s+/g, ' ').slice(0, 400) + '\\nBUTTONS: ' + buttons.join(' | ') + '\\nINPUTS: ' + inputs.join(' | ');
  })()`));
  const ctx = { ev, until, click, type, enter, item, tab, shot, button, sleep, go, S, seen, send, dump, LUGGAGE_PASSPHRASE };
  const stages = require('./stages.js');
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 860, deviceScaleFactor: 1, mobile: false });
  let failed = false;
  try {
    await go();
    for (const [name, run] of stages) {
      if (ONLY.length && !ONLY.includes(name)) continue;
      console.log('stage', name);
      await run(ctx);
    }
  } catch (e) {
    failed = true;
    console.error('gui shots:', e.message);
    await shot('gui-debug-failed.png').catch(() => {});
  }
  saveMarks();
  ws.close();
  if (problems.length) { console.error('page errors:\n' + problems.join('\n')); failed = true; }
  process.exit(failed ? 1 : 0);
})();
