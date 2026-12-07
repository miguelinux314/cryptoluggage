'use strict';
// Runs cryptoluggage/webui/passkey.js in Node against a software WebAuthn stand-in (NOT a browser: it models
// navigator.credentials.create/get with the prf extension). Used by test/test_passkey_page.py.
//   node passkey_harness.js <enrol|unlock|available> <state.json> [json input]
// state.json holds the stand-in authenticator (its options and credentials) between runs.
const fs = require('fs');
const vm = require('vm');
const nodeCrypto = require('crypto');

const [mode, statePath, rawInput] = process.argv.slice(2);
const input = rawInput ? JSON.parse(rawInput) : {};
const state = fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, 'utf8')) : { creds: {} };
const opt = Object.assign({ prf: true, uv: false, attachment: 'cross-platform', secretAtCreate: false, hostname: 'localhost', getAuthData: true }, input.options);

const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const ab = (buf) => { const b = Buffer.from(buf); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); };
const toBuf = (v) => Buffer.from(ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : new Uint8Array(v));
const prf = (cred, salt) => {
  const secret = Buffer.from(opt.uv ? cred.withUv : cred.noUv, 'hex');
  const hashed = nodeCrypto.createHash('sha256').update(Buffer.concat([Buffer.from('WebAuthn PRF\0'), toBuf(salt)])).digest();
  return ab(nodeCrypto.createHmac('sha256', secret).update(hashed).digest());
};
const authData = () => { const d = Buffer.alloc(37); d[32] = 0x01 | (opt.uv ? 0x04 : 0); return ab(d); };
const calls = [];

const credentials = {
  async create({ publicKey }) {
    calls.push('create');
    if (publicKey.rp.id !== 'localhost') throw Object.assign(new Error('rp'), { name: 'SecurityError' });
    const id = nodeCrypto.randomBytes(32);
    state.creds[b64u(id)] = { noUv: nodeCrypto.randomBytes(32).toString('hex'), withUv: nodeCrypto.randomBytes(32).toString('hex') };
    const ext = opt.prf ? { enabled: true } : {};
    if (opt.prf && opt.secretAtCreate) ext.results = { first: prf(state.creds[b64u(id)], publicKey.extensions.prf.eval.first) };
    const response = {};
    if (opt.getAuthData) response.getAuthenticatorData = () => authData();
    return { rawId: ab(id), authenticatorAttachment: opt.attachment, response, getClientExtensionResults: () => (opt.prf ? { prf: ext } : {}) };
  },
  async get({ publicKey }) {
    calls.push('get:' + publicKey.userVerification);
    if (publicKey.rpId !== 'localhost') throw Object.assign(new Error('rp'), { name: 'SecurityError' });
    if (opt.cancel) throw Object.assign(new Error('x'), { name: 'NotAllowedError' });
    for (const allowed of publicKey.allowCredentials) {
      const key = b64u(allowed.id);
      const cred = state.creds[key];
      if (!cred) continue;
      const salt = publicKey.extensions.prf.evalByCredential[key].first;
      const results = opt.prf ? { prf: { results: { first: prf(cred, salt) } } } : {};
      if (opt.shortPrf) results.prf.results.first = results.prf.results.first.slice(0, 16);
      return { rawId: ab(Buffer.from(allowed.id.buffer ? Buffer.from(allowed.id) : allowed.id)), response: { authenticatorData: authData() }, getClientExtensionResults: () => results };
    }
    throw Object.assign(new Error('x'), { name: 'NotAllowedError' });
  },
};

const window = {};
window.PublicKeyCredential = function () {};
const sandbox = {
  window, navigator: { credentials }, location: { hostname: opt.hostname, port: '10099' },
  crypto: nodeCrypto.webcrypto, atob, btoa, console, Uint8Array, ArrayBuffer, Array, Set, Object, String, Error, Promise,
};
window.isSecureContext = true;
sandbox.isSecureContext = true;
vm.createContext(sandbox);
sandbox.window = Object.assign(sandbox.window, { isSecureContext: true, PublicKeyCredential: window.PublicKeyCredential });
vm.runInContext(fs.readFileSync(__dirname + '/../../cryptoluggage/webui/passkey.js', 'utf8'), sandbox);
const ui = sandbox.window.PasskeyUI;

const steps = [];
(async () => {
  let out;
  try {
    if (mode === 'available') out = ui.available();
    else if (mode === 'enrol') out = await ui.enrol({ label: 'test', onStep: (n, total, text) => steps.push(`${n}/${total} ${text}`) });
    else if (mode === 'unlock') out = await ui.getSecret(input.passkeys);
    else throw new Error('mode');
    // The page returns the secrets as byte arrays (the real transport is a framed binary body); `cl serve` takes base64 text.
    for (const name of ['prf', 'prf_check']) if (out && out[name] instanceof Uint8Array) out[name] = Buffer.from(out[name]).toString('base64');
    process.stdout.write(JSON.stringify({ ok: true, result: out, calls, steps }));
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, message: err.message, calls }));
  }
  fs.writeFileSync(statePath, JSON.stringify(state));
})();
