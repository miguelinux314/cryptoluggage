'use strict';
// Passkey (WebAuthn) support for the cryptoluggage page. Loaded before app.js; exposes window.PasskeyUI.
//
// A passkey keyslot gets its secret from the WebAuthn `prf` extension: the authenticator (a security key, this device's
// platform authenticator, or a synced passkey: whatever the browser offers) computes 32 bytes from a per-slot random
// salt, the page sends them to the local server (loopback only, over the same API as everything else, as raw bytes after
// the JSON part: see http() in app.js) and the server derives the key-encryption key. The secret is kept in Uint8Arrays
// that the caller wipes with PasskeyUI.wipe(payload) when the request is done. That narrows where it lingers; it does not
// remove it: the browser, the kernel's socket buffers and the server's read buffer may still hold copies. The relying party id is "localhost", so the page must be open as
// http://localhost:<port>/ (not the IP address). No innerHTML, no inline script, nothing stored in the browser.
//
//   PasskeyUI.available()                 -> { ok, reason }  whether a ceremony can run here
//   await PasskeyUI.enrol({ label })      -> payload for keys.add / luggage.create / gate first_run ("passkey" param):
//                                            { credential_id, salt, prf, uv, prf_check, uv_check, attachment }
//                                            (prf and prf_check are Uint8Arrays; the rest is text/booleans)
//                                            Refuses (throws) when the authenticator has no PRF support: nothing to undo.
//   await PasskeyUI.getSecret(passkeys)   -> { credential_id, prf (Uint8Array) } for luggage.open / gate unlock ("passkey" param);
//                                            `passkeys` is the public list from luggage.info or the gate state.
//   PasskeyUI.wipe(payload)               -> zero the secret bytes of a payload from enrol/getSecret (call it when done)
// Errors thrown here carry a ready-to-show sentence in .message.

(function () {
  const RP_ID = 'localhost';
  const RP_NAME = 'Cryptoluggage';
  const TIMEOUT_MS = 120000;
  const PRF_BYTES = 32;

  function bytes(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; }
  function asView(buffer) {
    return ArrayBuffer.isView(buffer) ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength) : new Uint8Array(buffer);
  }
  function toB64(buffer) {
    let s = '';
    for (const b of asView(buffer)) s += String.fromCharCode(b);
    return btoa(s);
  }
  function fromB64(text) {
    const s = atob(String(text).replace(/-/g, '+').replace(/_/g, '/'));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function toB64Url(buffer) { return toB64(buffer).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function wipe(buffer) { try { asView(buffer).fill(0); } catch { /* detached or read-only */ } }
  function userVerified(authenticatorData) { return (asView(authenticatorData)[32] & 0x04) !== 0; }

  function available() {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) {
      return { ok: false, reason: 'This browser has no WebAuthn support.' };
    }
    if (!window.isSecureContext || location.hostname !== RP_ID) {
      return { ok: false, reason: `Passkeys need this page to be open as http://${RP_ID}:${location.port || 80}/ (not the IP address). Open that address and try again.` };
    }
    return { ok: true, reason: '' };
  }
  function need() {
    const a = available();
    if (!a.ok) throw Object.assign(new Error(a.reason), { passkeyMessage: true });
  }
  function fail(message) { return Object.assign(new Error(message), { passkeyMessage: true }); }

  // A browser error as one clear sentence. Never includes anything secret.
  function describe(err) {
    const name = err && err.name;
    if (name === 'NotAllowedError') return 'The passkey request was cancelled, timed out, or was not allowed.';
    if (name === 'SecurityError') return `The browser refused the passkey request for this address. Open the page as http://${RP_ID}:${location.port || 80}/.`;
    if (name === 'NotSupportedError') return 'This authenticator or browser does not support what a passkey keyslot needs.';
    if (name === 'InvalidStateError') return 'That passkey already exists on this authenticator.';
    if (name === 'AbortError') return 'The passkey request was cancelled.';
    return (err && err.message) || 'The passkey request failed.';
  }
  async function guarded(action) {
    try { return await action(); } catch (err) {
      if (err && err.passkeyMessage) throw err;
      throw fail(describe(err));
    }
  }

  // One navigator.credentials.get for the given credential ids with PRF salts (evalByCredential, base64url keys).
  async function assertion(credentialIds, evalByCredential, userVerification) {
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: bytes(32), rpId: RP_ID, timeout: TIMEOUT_MS, userVerification,
        allowCredentials: credentialIds.map((id) => ({ type: 'public-key', id })),
        extensions: { prf: { evalByCredential } },
      },
    });
    if (!cred) throw fail('No passkey was selected.');
    const ext = cred.getClientExtensionResults().prf;
    const first = ext && ext.results && ext.results.first;
    if (!first || first.byteLength !== PRF_BYTES) {
      throw fail('This passkey did not give a secret (its authenticator or this browser may not support the PRF extension).');
    }
    return { id: cred.rawId, prf: first, uv: userVerified(cred.response.authenticatorData) };
  }

  async function getSecret(passkeys) {
    need();
    if (!Array.isArray(passkeys) || !passkeys.length) throw fail('This Luggage has no passkey keyslot.');
    const ids = [], evals = {};
    for (const p of passkeys) {
      const id = fromB64(p.credential_id);
      ids.push(id);
      evals[toB64Url(id)] = { first: fromB64(p.salt) };
    }
    const wants = new Set(passkeys.map((p) => p.uv === true));
    const userVerification = wants.size === 1 ? (wants.has(true) ? 'required' : 'discouraged') : 'preferred';
    return guarded(async () => {
      const got = await assertion(ids, evals, userVerification);
      const used = passkeys.find((p) => toB64(fromB64(p.credential_id)) === toB64(got.id));
      const result = { credential_id: toB64(got.id), prf: new Uint8Array(asView(got.prf)) };      // a copy we can wipe
      wipe(got.prf);
      if (used && typeof used.uv === 'boolean' && used.uv !== got.uv) {
        throw fail('The authenticator verified you differently than when this passkey was added (a PIN or fingerprint was ' +
          (got.uv ? 'asked now, and not before' : 'not asked now, and was before') + '), so it cannot open this Luggage.');
      }
      return result;
    });
  }

  async function enrol(options) {
    need();
    const label = (options && options.label) || RP_NAME;
    // Progress for the page: onStep(n, total, text) before each browser ceremony (each may ask for the PIN and a touch).
    // The total starts at 3 (create, read the secret, confirm) and drops to 2 when the authenticator gives the secret at creation.
    let total = 3;
    const step = (n, text) => { try { if (options && typeof options.onStep === 'function') options.onStep(n, total, text); } catch { /* progress only */ } };
    return guarded(async () => {
      const salt = bytes(32);
      step(1, 'create the passkey');
      const created = await navigator.credentials.create({
        publicKey: {
          rp: { id: RP_ID, name: RP_NAME },
          user: { id: bytes(16), name: label, displayName: label },
          challenge: bytes(32), timeout: TIMEOUT_MS, attestation: 'none',
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
          extensions: { prf: { eval: { first: salt } } },
        },
      });
      if (!created) throw fail('No passkey was created.');
      const ext = created.getClientExtensionResults().prf;
      const supported = !!ext && (ext.enabled === true || !!(ext.results && ext.results.first));
      if (!supported) {
        throw fail('This authenticator does not support the PRF extension that a passkey keyslot needs. Nothing was added. ' +
          'Try another authenticator (for example a security key with hmac-secret, or a passkey manager with PRF support).');
      }
      const id = created.rawId;
      const evals = { [toB64Url(id)]: { first: salt } };
      // The secret: from creation when the authenticator already gave it (and its UV flag is readable), else from a first assertion.
      let secret, uv;
      const atCreate = ext.results && ext.results.first;
      if (atCreate && atCreate.byteLength === PRF_BYTES && typeof created.response.getAuthenticatorData === 'function') {
        secret = new Uint8Array(atCreate.slice(0));
        wipe(atCreate);
        uv = userVerified(created.response.getAuthenticatorData());
        total = 2;
      } else {
        step(2, 'read the secret');
        const first = await assertion([id], evals, 'preferred');
        secret = new Uint8Array(first.prf.slice(0));
        wipe(first.prf);
        uv = first.uv;
      }
      // The check: a second assertion must give the same secret and the same user-verification state (the server enforces it).
      step(total, 'confirm');
      const second = await assertion([id], evals, uv ? 'required' : 'discouraged');
      const payload = {
        credential_id: toB64(id), salt: toB64(salt), prf: secret, uv,
        prf_check: new Uint8Array(asView(second.prf)), uv_check: second.uv,
        attachment: created.authenticatorAttachment === 'platform' || created.authenticatorAttachment === 'cross-platform'
          ? created.authenticatorAttachment : null,
      };
      wipe(second.prf);
      return payload;
    });
  }

  // Zero the secret bytes of a payload (after the request that carried them is done, or was abandoned).
  function wipePayload(payload) {
    if (!payload) return;
    for (const name of ['prf', 'prf_check']) if (payload[name] instanceof Uint8Array) wipe(payload[name]);
  }

  window.PasskeyUI = { RP_ID, available, enrol, getSecret, describe, wipe: wipePayload };
})();
