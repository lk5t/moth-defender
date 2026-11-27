'use strict';
const { contextBridge, ipcRenderer, webUtils } = require('electron');

const CHANNELS = ['status', 'service', 'vuln', 'scan-started', 'scan-progress', 'scan-threat', 'scan-done', 'scan-error', 'event', 'rt-threat', 'defs-status', 'update-status', 'settings', 'navigate', 'toast', 'window-state'];

contextBridge.exposeInMainWorld('moth', {
  invoke: (channel, ...args) => ipcRenderer.invoke(channel, ...args),
  on: (channel, fn) => { if (CHANNELS.includes(channel)) ipcRenderer.on(channel, (_, payload) => fn(payload)); },
  pathForFile: (file) => { try { return webUtils.getPathForFile(file); } catch (_) { return null; } },
});
