'use strict';
// The bridge to `python -m cryptoluggage serve`: JSON lines over the child's stdin/stdout.
// No network port; the child exits when its stdin closes. This module never logs params or results.
const { spawn } = require('node:child_process');
const { EventEmitter } = require('node:events');
const path = require('node:path');

// Methods the window may call (everything else is refused in the main process).
const ALLOWED_METHODS = new Set([
  'app.version', 'luggage.info', 'luggage.create', 'luggage.open', 'luggage.provide', 'luggage.close',
  'luggage.strength', 'luggage.create_warning',
  'secrets.list', 'secrets.get', 'secrets.set', 'secrets.rename', 'secrets.delete', 'secrets.generate',
  'files.tree', 'files.import', 'files.extract', 'files.mkdir', 'files.move', 'files.delete', 'files.view',
  'keys.list', 'keys.warning', 'keys.add', 'keys.remove', 'keys.change_passphrase', 'keys.identify',
  'sign.sign', 'sign.verify', 'sign.export_identity', 'rollback.check',
]);

class Sidecar extends EventEmitter {
  constructor({ python, repoRoot, args } = {}) {
    super();
    this.python = python || process.env.CRYPTOLUGGAGE_PYTHON || 'python3';
    this.repoRoot = repoRoot || path.resolve(__dirname, '..');
    this.args = args || ['-m', 'cryptoluggage', 'serve'];
    this.nextId = 0;
    this.pending = new Map();
    this.buffer = '';
    this.child = null;
    this.exited = false;
  }

  start() {
    const env = { ...process.env, PYTHONPATH: this.repoRoot + (process.env.PYTHONPATH ? path.delimiter + process.env.PYTHONPATH : '') };
    this.child = spawn(this.python, this.args, { cwd: this.repoRoot, env, stdio: ['pipe', 'pipe', 'pipe'] });
    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => this._onData(chunk));
    // The sidecar's stderr carries method names and error codes only; keep the tail for diagnostics.
    this.stderrTail = '';
    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk) => { this.stderrTail = (this.stderrTail + chunk).slice(-4000); });
    this.child.on('error', (err) => this._onExit(`Cannot start ${this.python}: ${err.message}`));
    this.child.on('exit', (code, signal) => this._onExit(`The cryptoluggage process ended (${signal || code}).`));
    this.child.stdin.on('error', () => {});
    return this;
  }

  _onData(chunk) {
    this.buffer += chunk;
    let index;
    while ((index = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, index).trim();
      this.buffer = this.buffer.slice(index + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (msg.event) { this.emit('event', msg); continue; }
      const waiter = this.pending.get(msg.id);
      if (!waiter) continue;
      this.pending.delete(msg.id);
      if (msg.ok) waiter.resolve(msg.result);
      else waiter.reject(Object.assign(new Error(msg.error.message), { code: msg.error.code, data: msg.error }));
    }
  }

  _onExit(message) {
    if (this.exited) return;
    this.exited = true;
    for (const waiter of this.pending.values()) waiter.reject(Object.assign(new Error(message), { code: 'sidecar_exited' }));
    this.pending.clear();
    this.emit('exit', message);
  }

  request(method, params = {}) {
    if (this.exited || !this.child) return Promise.reject(Object.assign(new Error('The cryptoluggage process is not running.'), { code: 'sidecar_exited' }));
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
    });
  }

  stop() {
    if (this.child && !this.exited) {
      try { this.child.stdin.end(); } catch { /* already closed */ }
      setTimeout(() => { if (!this.exited) this.child.kill(); }, 3000).unref();
    }
  }
}

module.exports = { Sidecar, ALLOWED_METHODS };
