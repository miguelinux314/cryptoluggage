'use strict';
const { app, BrowserWindow, ipcMain, dialog, clipboard, session, shell } = require('electron');
const path = require('node:path');
const fs = require('node:fs/promises');
const { Sidecar, ALLOWED_METHODS } = require('./sidecar');

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'none'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// `electron . -- /path/to/file.lug`
function initialLuggagePath() {
  const dash = process.argv.indexOf('--');
  const candidate = dash >= 0 ? process.argv[dash + 1] : null;
  return candidate && !candidate.startsWith('-') ? path.resolve(candidate) : null;
}

let sidecar = null;
let win = null;
let copiedText = null;

function createWindow(options = {}) {
  win = new BrowserWindow({
    width: 1100, height: 760, minWidth: 820, minHeight: 560, backgroundColor: '#14110f', title: 'Cryptoluggage',
    show: options.show !== false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true,
      allowRunningInsecureContent: false, webviewTag: false, spellcheck: false,
    },
  });
  win.setMenuBarVisibility(false);
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  // No navigation away, no new windows, no remote content, no permissions.
  win.webContents.on('will-navigate', (event) => event.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.on('minimize', () => win.webContents.send('cl:event', { event: 'shell_minimized' }));
  win.on('closed', () => { win = null; });
}

function dialogFilters(kind) {
  return kind === 'open-luggage' || kind === 'new-luggage'
    ? [{ name: 'Luggage', extensions: ['lug'] }, { name: 'All files', extensions: ['*'] }] : undefined;
}

async function handleDialog(kind, suggested) {
  const parent = win || undefined;
  let result;
  switch (kind) {
    case 'open-luggage':
      result = await dialog.showOpenDialog(parent, { title: 'Open a Luggage', properties: ['openFile'], filters: dialogFilters(kind) });
      break;
    case 'new-luggage':
      result = await dialog.showSaveDialog(parent, { title: 'Create a Luggage', defaultPath: 'new.lug', filters: dialogFilters(kind) });
      return result.canceled ? null : result.filePath;
    case 'import-files':
      result = await dialog.showOpenDialog(parent, { title: 'Import files', properties: ['openFile', 'multiSelections'] });
      break;
    case 'import-folder':
      result = await dialog.showOpenDialog(parent, { title: 'Import a folder', properties: ['openDirectory'] });
      break;
    case 'any-file':
      result = await dialog.showOpenDialog(parent, { title: 'Choose a file', properties: ['openFile'] });
      break;
    case 'save-file':
      result = await dialog.showSaveDialog(parent, { title: 'Extract to', defaultPath: String(suggested || 'file') });
      return result.canceled ? null : result.filePath;
    case 'save-folder':
      result = await dialog.showOpenDialog(parent, { title: 'Extract into folder', properties: ['openDirectory', 'createDirectory'] });
      break;
    default:
      throw new Error('unknown dialog');
  }
  if (result.canceled || !result.filePaths.length) return null;
  return kind === 'import-files' ? result.filePaths : result.filePaths[0];
}

function registerIpc() {
  ipcMain.handle('cl:request', async (_event, method, params) => {
    if (typeof method !== 'string' || !ALLOWED_METHODS.has(method)) {
      return { ok: false, error: { code: 'forbidden', message: `Method not allowed: ${method}` } };
    }
    try {
      return { ok: true, result: await sidecar.request(method, params && typeof params === 'object' ? params : {}) };
    } catch (err) {
      return { ok: false, error: { ...(err.data || {}), code: err.code || 'internal', message: err.message } };
    }
  });
  ipcMain.handle('cl:dialog', (_event, kind, suggested) => handleDialog(kind, suggested));
  ipcMain.handle('cl:save-text', async (_event, suggestedName, text) => {
    if (text.length > 1024 * 1024) return null;
    const result = await dialog.showSaveDialog(win || undefined, { title: 'Save', defaultPath: suggestedName });
    if (result.canceled) return null;
    await fs.writeFile(result.filePath, text, { mode: 0o644 });
    return result.filePath;
  });
  ipcMain.handle('cl:load-text', async () => {
    const result = await dialog.showOpenDialog(win || undefined, { title: 'Load a signature record', properties: ['openFile'] });
    if (result.canceled || !result.filePaths.length) return null;
    const stat = await fs.stat(result.filePaths[0]);
    if (stat.size > 1024 * 1024) throw new Error('That file is too large to be a signature record.');
    return fs.readFile(result.filePaths[0], 'utf8');
  });
  ipcMain.handle('cl:initial-path', () => initialLuggagePath());
  ipcMain.handle('cl:copy', (_event, text, seconds) => {
    clipboard.writeText(text);
    copiedText = text;
    setTimeout(() => {
      if (copiedText === text && clipboard.readText() === text) clipboard.clear();
      if (copiedText === text) copiedText = null;
    }, Math.max(1, Math.min(seconds, 120)) * 1000).unref();
    return true;
  });
}

function boot(options = {}) {
  return app.whenReady().then(() => {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({ responseHeaders: { ...details.responseHeaders, 'Content-Security-Policy': [CSP] } });
  });
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    callback({ cancel: !(details.url.startsWith('file://') || details.url.startsWith('devtools://')) });
  });
  sidecar = new Sidecar().start();
  sidecar.on('event', (event) => { if (win) win.webContents.send('cl:event', event); });
  sidecar.on('exit', (message) => { if (win) win.webContents.send('cl:event', { event: 'sidecar_exit', text: message }); });
  registerIpc();
  createWindow(options);
  return win;
  });
}

app.on('window-all-closed', () => {
  if (sidecar) sidecar.stop();
  app.quit();
});
app.on('before-quit', () => { if (sidecar) sidecar.stop(); });

module.exports = { boot, CSP };
if (require.main === module) boot();
