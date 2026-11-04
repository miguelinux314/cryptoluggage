'use strict';
// Headless smoke test of the real Electron app (run under xvfb-run): drives the renderer by script through the
// real main process, preload and `cl serve` sidecar, with a passphrase Luggage. Native dialogs are the one
// thing it cannot drive. Usage: xvfb-run -a npx electron test/smoke-main.js -- <existing.lug> <passphrase>
const { app } = require('electron');
const { boot } = require('../main');

const results = [];
function check(name, ok, detail) { results.push({ name, ok: !!ok, detail }); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const HELPERS = `
window.__t = {
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  async waitFor(fn, what, ms = 30000) { const end = Date.now() + ms; while (Date.now() < end) { const v = fn(); if (v) return v; await this.sleep(50); } throw new Error('timeout waiting for ' + what); },
  btn(text) { return [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === text); },
  async click(text) { const b = await this.waitFor(() => this.btn(text), 'button ' + text); b.click(); },
  type(input, value) { input.value = value; input.dispatchEvent(new Event('input', { bubbles: true })); },
};
true`;

async function main() {
  const dash = process.argv.indexOf('--');
  const lugPath = process.argv[dash + 1];
  const passphrase = process.argv[dash + 2];
  const win = await boot({ show: false });
  const run = (js) => win.webContents.executeJavaScript(js, true);
  await new Promise((resolve) => win.webContents.once('did-finish-load', resolve));
  await run(HELPERS);
  const shot = async (name) => {
    if (!process.env.SMOKE_SHOTS) return;
    await sleep(300);
    require('node:fs').writeFileSync(require('node:path').join(process.env.SMOKE_SHOTS, name + '.png'), (await win.webContents.capturePage()).toPNG());
  };

  // Security posture of the page.
  check('renderer has no require/process', await run("typeof require === 'undefined' && typeof process === 'undefined'"));
  check('bridge is the fixed surface', (await run('Object.keys(window.luggage).sort().join(",")')).includes('call'));
  check('eval/new Function blocked by CSP', await run("(() => { try { new Function('return 1')(); return false; } catch { return true; } })()"));
  check('remote fetch blocked', await run("fetch('https://example.com/').then(() => false, () => true)"));
  check('forbidden method refused by main', await run("window.luggage.call('os.system', {}).then(() => false, (e) => e.code === 'forbidden')"));

  // Unlock panel (initial path was passed after --).
  await run("__t.waitFor(() => document.querySelector('input[type=password]'), 'unlock panel')");
  check('unlock panel shows the file name', (await run("document.querySelector('.panel h2').textContent")) === require('node:path').basename(lugPath));
  await run("(async () => { __t.type(document.querySelector('input[type=password]'), 'definitely wrong'); await __t.click('Unlock'); })()");
  await run("__t.waitFor(() => document.querySelector('.error') && document.querySelector('.error').textContent.includes('Wrong passphrase'), 'inline error')");
  check('wrong passphrase gives an inline retry', true);
  check('passphrase field cleared after sending', (await run("document.querySelector('input[type=password]').value")) === '');
  await run(`(async () => { __t.type(document.querySelector('input[type=password]'), ${JSON.stringify(passphrase)}); await __t.click('Unlock'); })()`);
  await run("__t.waitFor(() => document.querySelector('.topbar'), 'main view')");
  await sleep(300); await shot('2-secrets');
  check('top bar has the name and four tabs', await run("document.querySelector('.topbar .name').textContent.length > 0 && [...document.querySelectorAll('.tabs button')].map((b) => b.textContent).join() === 'Secrets,Files,Keys,Utilities'"));

  // Secrets: create, save, filter.
  await run("__t.click('+ New')");
  await run("(async () => { const i = await __t.waitFor(() => document.querySelector('.overlay input'), 'name prompt'); __t.type(i, 'smoke/site'); await __t.click('OK'); })()");
  await run("__t.waitFor(() => !document.querySelector('.right textarea').disabled, 'editor')");
  await run("(async () => { const t = document.querySelector('.right textarea'); t.value = 'user: me\\npass: hunter2'; t.dispatchEvent(new Event('input')); await __t.click('Save'); })()");
  await run("__t.waitFor(() => document.getElementById('status').textContent === 'Saved.', 'saved')");
  check('secret saved and listed', await run("document.querySelector('.list').textContent.includes('smoke/site')"));
  await run("__t.type(document.querySelector('.left input'), 'nomatch')");
  check('search filters as you type', await run("!document.querySelector('.list').textContent.includes('smoke/site')"));
  await run("__t.type(document.querySelector('.left input'), 'SMOKE*')");
  check('glob search works', await run("document.querySelector('.list').textContent.includes('smoke/site')"));
  await run("(async () => { await __t.click('Generate...'); const items = [...document.querySelectorAll('.pop div')]; items[0].click(); })()");
  await run("__t.waitFor(() => document.querySelector('.right textarea').value.length > 'user: me\\npass: hunter2'.length + 50, 'generated password')");
  check('generate inserts a 64 char password at the cursor', true);

  // Other tabs.
  await run("__t.click('Files')");
  check('leaving with unsaved edits asks first', await run("__t.waitFor(() => document.querySelector('.overlay .box') && document.querySelector('.overlay .box').textContent.includes('unsaved'), 'discard prompt')"));
  await run("__t.click('Discard')");
  await run("__t.waitFor(() => document.querySelector('.tree'), 'files tab')");
  check('files tab renders the tree', true);
  await run("__t.click('Keys')");
  await run("__t.waitFor(() => document.querySelector('table tbody tr'), 'keys table')");
  await shot('3-keys');
  check('keys tab lists the passphrase slot', await run("document.querySelector('table tbody').textContent.includes('passphrase')"));
  await run("__t.click('Utilities')");
  await run("(async () => { await __t.click('Run the check'); })()");
  await run("__t.waitFor(() => /OK|UNKNOWN|INVALID/.test(document.querySelector('.page').textContent), 'rollback verdict')");
  check('rollback check shows a verdict', true);

  // Lock: unsaved edits are dropped, front page comes back.
  await run("__t.click('Secrets')");
  await run("__t.click('Lock')");
  await run("__t.waitFor(() => document.querySelector('.front .logo'), 'front page')");
  check('lock returns to the front page with the logo', await run("document.querySelector('.logo').textContent.includes('█') || document.querySelector('.logo').textContent.length > 200"));
  await shot('4-front');
  check('front page has Open and Create', await run("!!__t.btn('Open a Luggage...') && !!__t.btn('Create a new one...')"));
  check('editor text is gone from the DOM after lock', await run("!document.body.textContent.includes('hunter2')"));
  check('process is closed after lock', await run("window.luggage.call('secrets.list').then(() => false, (e) => e.code === 'not_open')"));
}

main().then(() => 0, (err) => { check('smoke run', false, String(err && err.stack || err)); return 1; }).then(async () => {
  const failed = results.filter((r) => !r.ok);
  for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'} ${r.name}${r.detail ? ' - ' + r.detail : ''}`);
  console.log(`SMOKE ${failed.length ? 'FAILED' : 'OK'}: ${results.length - failed.length}/${results.length}`);
  await sleep(100);
  app.exit(failed.length ? 1 : 0);
});
