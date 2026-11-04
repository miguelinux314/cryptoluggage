'use strict';
// The window's entire surface towards the system: a fixed set of functions, nothing else.
const { contextBridge, ipcRenderer, webUtils } = require('electron');

contextBridge.exposeInMainWorld('luggage', {
  // JSON request to the cryptoluggage process. Resolves with the result; rejects with {code, message}.
  call: async (method, params) => {
    const reply = await ipcRenderer.invoke('cl:request', method, params || {});
    if (!reply.ok) throw { ...reply.error };      // a plain object: contextBridge drops custom properties of Error objects
    return reply.result;
  },
  // Events from the process (touch, pin_required, passphrase_required, ...) and from the shell (minimized).
  onEvent: (callback) => {
    const listener = (_e, event) => callback(event);
    ipcRenderer.on('cl:event', listener);
    return () => ipcRenderer.removeListener('cl:event', listener);
  },
  // Native dialogs: the only way a path enters the window. Each resolves with a path (or paths), or null.
  chooseOpenLuggage: () => ipcRenderer.invoke('cl:dialog', 'open-luggage'),
  chooseNewLuggage: () => ipcRenderer.invoke('cl:dialog', 'new-luggage'),
  chooseImportFiles: () => ipcRenderer.invoke('cl:dialog', 'import-files'),
  chooseImportFolder: () => ipcRenderer.invoke('cl:dialog', 'import-folder'),
  chooseSaveFile: (suggestedName) => ipcRenderer.invoke('cl:dialog', 'save-file', suggestedName),
  chooseSaveFolder: () => ipcRenderer.invoke('cl:dialog', 'save-folder'),
  chooseAnyFile: () => ipcRenderer.invoke('cl:dialog', 'any-file'),
  // A dropped File -> its path (drag and drop from a file manager). Electron removed File.path.
  // Non-secret text files (a signature record): saved / loaded by the shell after a dialog, never by the window.
  saveTextFile: (suggestedName, text) => ipcRenderer.invoke('cl:save-text', String(suggestedName), String(text)),
  loadTextFile: () => ipcRenderer.invoke('cl:load-text'),
  pathForDroppedFile: (file) => webUtils.getPathForFile(file),
  initialPath: () => ipcRenderer.invoke('cl:initial-path'),
  // Clipboard copy that the shell clears after `seconds` if it still holds the same text.
  copyWithExpiry: (text, seconds) => ipcRenderer.invoke('cl:copy', String(text), Number(seconds) || 20),
});
