'use strict';
// Node test of the sidecar bridge (gui/sidecar.js) against the real `python -m cryptoluggage serve`.
// Needs a Python with the cryptoluggage dependencies: CRYPTOLUGGAGE_PYTHON, else ~/venv/bin/python3, else python3.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Sidecar, ALLOWED_METHODS } = require('../sidecar');

function python() {
  if (process.env.CRYPTOLUGGAGE_PYTHON) return process.env.CRYPTOLUGGAGE_PYTHON;
  const venv = path.join(os.homedir(), 'venv', 'bin', 'python3');
  return fs.existsSync(venv) ? venv : 'python3';
}

test('requests, errors, events and exit through the real process', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-bridge-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  process.env.CRYPTOLUGGAGE_NO_TPM = '1'; process.env.CRYPTOLUGGAGE_NO_FIDO2 = '1';
  process.env.CRYPTOLUGGAGE_RUNTIME_DIR = dir;
  const sidecar = new Sidecar({ python: python() }).start();
  const events = [];
  sidecar.on('event', (e) => events.push(e));
  t.after(() => sidecar.stop());

  assert.equal((await sidecar.request('app.version')).protocol, 1);
  await assert.rejects(sidecar.request('secrets.list'), (e) => e.code === 'not_open');
  await assert.rejects(sidecar.request('no.such'), (e) => e.code === 'unknown_method');
  const lug = path.join(dir, 'b.lug');
  await sidecar.request('luggage.create', { path: lug, kind: 'password', passphrase: 'bridge passphrase 12345' });
  await sidecar.request('secrets.set', { name: 'n', text: 'v' });
  assert.equal(await sidecar.request('secrets.get', { name: 'n' }), 'v');
  await sidecar.request('luggage.close');
  await assert.rejects(sidecar.request('luggage.open', { path: lug, passphrase: 'bad' }), (e) => e.code === 'wrong_passphrase');
  // Prompt as an event, answered by luggage.provide.
  const opening = sidecar.request('luggage.open', { path: lug });
  await new Promise((resolve) => { const check = () => (events.some((e) => e.event === 'passphrase_required') ? resolve() : setTimeout(check, 20)); check(); });
  await sidecar.request('luggage.provide', { kind: 'passphrase', value: 'bridge passphrase 12345' });
  assert.equal((await opening).secrets, 1);
  assert.ok(events.some((e) => e.event === 'ready'));
  // Closing stdin ends the process.
  const exited = new Promise((resolve) => sidecar.once('exit', resolve));
  sidecar.stop();
  await exited;
  await assert.rejects(sidecar.request('app.version'), (e) => e.code === 'sidecar_exited');
});

test('the window-facing allowlist matches the documented protocol and excludes anything else', () => {
  for (const method of ['luggage.open', 'luggage.provide', 'secrets.get', 'files.tree', 'keys.add', 'sign.verify', 'rollback.check']) {
    assert.ok(ALLOWED_METHODS.has(method), method);
  }
  assert.ok(!ALLOWED_METHODS.has('os.system'));
  assert.ok(!ALLOWED_METHODS.has('__proto__'));
});

test('every method in the allowlist exists in the Python server', () => {
  const { execFileSync } = require('node:child_process');
  const code = 'import io,json,sys;sys.path.insert(0,sys.argv[1]);from cryptoluggage.serve import Server;'
    + 's=Server(stdin=io.StringIO(),stdout=io.StringIO());print(json.dumps(sorted(s._handlers())))';
  const out = execFileSync(python(), ['-c', code, path.resolve(__dirname, '..', '..')], { encoding: 'utf8' });
  const server = new Set(JSON.parse(out));
  server.add('luggage.provide');       // answered by the reader thread, not a worker handler
  for (const method of ALLOWED_METHODS) assert.ok(server.has(method), `${method} missing in serve`);
});
