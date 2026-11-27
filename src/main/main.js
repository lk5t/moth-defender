'use strict';
const { app, BrowserWindow, ipcMain, Tray, Menu, Notification, dialog, shell, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');
const { Worker } = require('worker_threads');
const { autoUpdater } = require('electron-updater');
const { Store } = require('../engine/store');
const { Quarantine, removeFile } = require('../engine/quarantine');
const definitions = require('../engine/definitions');
const system = require('../engine/system');

// Worker scripts are unpacked from app.asar (see build.asarUnpack) so worker_threads can load them.
const enginePath = (f) => path.join(__dirname, '..', 'engine', f).replace(`app.asar${path.sep}`, `app.asar.unpacked${path.sep}`);
const { Protection } = require('./protection');

const ROOT = path.join(__dirname, '..', '..');
const ICON = path.join(ROOT, 'build', 'icon.png');
const TRAY_ICON = path.join(ROOT, 'build', 'tray.png');

if (!app.requestSingleInstanceLock()) { app.quit(); process.exit(0); }
app.setAppUserModelId('com.moth.defender');

let win = null;
let tray = null;
let store, quarantine, protection;
let defsInfo = null;
let currentScan = null;
let quitting = false;
let updateState = { status: 'idle', version: null, progress: 0, error: null };

// Paths that are never scanned: Moth Defender itself (its definitions contain malware patterns
// by design), its data folder, and other security products' data folders.
function alwaysExcluded() {
  const p = paths();
  const list = [p.userData, ...system.securityProductDirs()];
  if (app.isPackaged) list.push(path.dirname(process.execPath), process.resourcesPath);
  else list.push(path.join(ROOT, 'src'), path.join(ROOT, 'definitions'), path.join(ROOT, 'node_modules'), path.join(ROOT, 'dist'));
  return list;
}

const paths = () => {
  const ud = app.getPath('userData');
  return {
    userData: ud,
    bundledDefs: app.isPackaged ? path.join(process.resourcesPath, 'definitions') : path.join(ROOT, 'definitions'),
    userDefs: path.join(ud, 'definitions'),
    quarantine: path.join(ud, 'quarantine'),
  };
};

function send(channel, payload) { if (win && !win.isDestroyed()) win.webContents.send(channel, payload); }

function notify(title, body, urgent = false) {
  if (!store.get('notifications') || !Notification.isSupported()) return;
  const n = new Notification({ title, body, icon: ICON, urgency: urgent ? 'critical' : 'normal', silent: !urgent });
  n.on('click', () => showWindow());
  n.show();
}

function addEvent(ev) {
  const e = store.addEvent(ev);
  send('event', e);
  updateTray();
  return e;
}

function reloadDefs() {
  const p = paths();
  const d = definitions.load(p.bundledDefs, p.userDefs);
  defsInfo = { version: d.version, date: d.date, signatures: d.signatureCount, rules: d.ruleCount, feed: d.feedCount };
  return defsInfo;
}

// ------------------------------------------------------------------ Window & tray
function createWindow(hidden) {
  win = new BrowserWindow({
    width: 1240, height: 800, minWidth: 1000, minHeight: 680,
    frame: false, show: false, backgroundColor: '#0b0d14', icon: ICON, title: 'Moth Defender',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.once('ready-to-show', () => { if (!hidden) win.show(); });
  win.on('close', (e) => {
    if (!quitting && store.get('minimizeToTray')) { e.preventDefault(); win.hide(); }
  });
  win.on('maximize', () => send('window-state', { maximized: true }));
  win.on('unmaximize', () => send('window-state', { maximized: false }));
  win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', (e) => e.preventDefault());
}

function showWindow(page) {
  if (!win || win.isDestroyed()) createWindow(false);
  win.show(); win.focus();
  if (page) send('navigate', page);
}

function protectionStatus() {
  const s = store.all();
  const unresolved = store.events.filter((e) => e.level === 'threat' && !e.resolved).length;
  if (!s.realtime) return { level: 'danger', text: 'Real-time protection is off' };
  if (unresolved) return { level: 'warn', text: `${unresolved} issue(s) need attention` };
  return { level: 'safe', text: 'You are protected' };
}

function updateTray() {
  if (!tray) return;
  const st = protectionStatus();
  tray.setToolTip(`Moth Defender — ${st.text}`);
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: `Moth Defender — ${st.text}`, enabled: false },
    { type: 'separator' },
    { label: 'Open Moth Defender', click: () => showWindow() },
    { label: 'Quick Scan', click: () => { showWindow('scan'); startScan({ type: 'quick' }); } },
    { label: 'Update definitions', click: () => updateDefinitions(true) },
    { type: 'separator' },
    { label: 'Real-time protection', type: 'checkbox', checked: !!store.get('realtime'), click: (i) => setSettings({ realtime: i.checked }) },
    { type: 'separator' },
    { label: 'Exit', click: () => { quitting = true; app.quit(); } },
  ]));
}

function createTray() {
  const img = nativeImage.createFromPath(fs.existsSync(TRAY_ICON) ? TRAY_ICON : ICON).resize({ width: 16, height: 16 });
  tray = new Tray(img);
  tray.on('click', () => showWindow());
  updateTray();
}

// ------------------------------------------------------------------ Scanning
function scanJob(opts) {
  const p = paths();
  const s = store.all();
  let roots = []; let label = 'Custom Scan';
  let includeProcesses = false, includeAutoruns = false, smart = s.smartScan;
  switch (opts.type) {
    case 'quick': roots = system.quickScanLocations(); label = 'Quick Scan'; includeProcesses = true; includeAutoruns = true; smart = true; break;
    case 'full': roots = system.fullScanLocations(); label = 'System Scan'; includeProcesses = true; includeAutoruns = true; break;
    case 'memory': roots = []; label = 'Process Scan'; includeProcesses = true; includeAutoruns = true; break;
    default: roots = opts.paths || []; label = opts.paths && opts.paths.length === 1 ? `Scan: ${path.basename(opts.paths[0]) || opts.paths[0]}` : 'Custom Scan'; smart = opts.smart !== undefined ? opts.smart : false;
  }
  return {
    type: opts.type, label, roots, smart, includeProcesses, includeAutoruns,
    settings: { sensitivity: s.sensitivity, scanArchives: s.scanArchives },
    exclusions: [...s.exclusions, ...alwaysExcluded()], cloudCheck: s.cloudCheck, bundledDefs: p.bundledDefs, userDefs: p.userDefs, skipPrefix: p.quarantine,
  };
}

function startScan(opts) {
  if (currentScan) return { error: 'A scan is already running' };
  const job = scanJob(opts);
  const worker = new Worker(enginePath('scan-worker.js'), { workerData: job });
  currentScan = { worker, job, started: Date.now(), threats: [], stats: null, paused: false, scheduled: !!opts.scheduled };
  send('scan-started', { label: job.label, type: job.type });
  worker.on('message', async (m) => {
    if (!currentScan) return;
    if (m.type === 'progress') { currentScan.stats = m.stats; send('scan-progress', m.stats); }
    else if (m.type === 'threat') { currentScan.threats.push(m.threat); send('scan-threat', m.threat); }
    else if (m.type === 'done') await finishScan(m);
    else if (m.type === 'error') { send('scan-error', m.error); currentScan = null; }
  });
  worker.on('error', (e) => { send('scan-error', e.message); currentScan = null; });
  return { ok: true, label: job.label };
}

async function finishScan(m) {
  const scan = currentScan;
  const auto = store.get('autoAction');
  const threats = m.threats.map((t, i) => ({ ...t, id: `${Date.now()}-${i}`, status: 'unresolved' }));

  // Auto-resolve (like Autopilot): quarantine on-disk threats, kill malicious processes.
  if (auto !== 'report') {
    const done = new Map(); // file -> resulting status
    for (const t of threats) {
      if (t.category === 'pua') continue; // potentially unwanted: the user decides
      if (t.pid) { await system.killProcess(t.pid); t.status = 'process terminated'; }
      if (t.autorun && await system.removeAutorun(t.autorun)) t.status = 'startup entry removed';
      if (!t.file || !system.canAutoRemove(t)) continue;
      if (done.has(t.file)) { t.status = done.get(t.file); continue; }
      if (!fs.existsSync(t.file)) continue;
      try {
        if (auto === 'delete') { await removeFile(t.file); t.status = 'deleted'; }
        else { await quarantine.add(t.file, t); t.status = 'quarantined'; }
        done.set(t.file, t.status);
      } catch (e) { t.error = e.code || e.message; }
    }
  }

  const unresolved = threats.filter((t) => t.status === 'unresolved').length;
  const summary = {
    id: Date.now().toString(36), type: scan.job.type, label: scan.job.label, date: new Date().toISOString(),
    duration: m.stats.elapsed, scanned: m.stats.scanned, bytes: m.stats.bytes, threats: threats.length, resolved: threats.length - unresolved,
    suspicious: m.suspicious.length, cleared: (m.cleared || []).length, stopped: m.stopped,
  };
  store.addHistory(summary);
  store.set({ lastScan: summary });
  currentScan = null;
  send('scan-done', { summary, threats, suspicious: m.suspicious, cleared: m.cleared || [] });

  if (threats.length) {
    addEvent({ level: 'threat', title: `${summary.label}: ${threats.length} threat(s) found`, message: threats.slice(0, 3).map((t) => `${t.name} — ${t.path}`).join('\n'), resolved: unresolved === 0 });
    notify('Threats detected', `${summary.label} found ${threats.length} threat(s). ${unresolved ? 'Action required.' : 'All threats were neutralized.'}`, true);
  } else {
    addEvent({ level: 'success', title: `${summary.label} completed`, message: `${summary.scanned.toLocaleString()} items scanned. No threats found.` });
    if (scan.scheduled || !win || !win.isVisible()) notify('Scan complete', `${summary.label}: no threats found.`);
  }
}

// ------------------------------------------------------------------ Definitions & app updates
async function updateDefinitions(manual) {
  const p = paths();
  send('defs-status', { status: 'updating' });
  const r = await definitions.update(p.bundledDefs, p.userDefs).catch((e) => ({ errors: [e.message] }));
  const info = reloadDefs();
  protection.reloadDefinitions();
  store.set({ lastDefsUpdate: new Date().toISOString() });
  const ok = !r.errors || r.errors.length < 2;
  send('defs-status', { status: ok ? 'done' : 'error', info, result: r });
  if (manual) addEvent({ level: ok ? 'success' : 'warn', title: ok ? 'Threat definitions updated' : 'Definitions update failed', message: ok ? `${info.signatures.toLocaleString()} signatures and ${info.rules} rules loaded (+${r.feedAdded || 0} new).` : (r.errors || []).join('\n') });
  return { info, result: r };
}

function setupAutoUpdater() {
  autoUpdater.autoDownload = true;
  autoUpdater.autoInstallOnAppQuit = true;
  const push = (patch) => { updateState = { ...updateState, ...patch }; send('update-status', updateState); };
  autoUpdater.on('checking-for-update', () => push({ status: 'checking', error: null }));
  autoUpdater.on('update-available', (i) => push({ status: 'downloading', version: i.version, progress: 0 }));
  autoUpdater.on('update-not-available', () => push({ status: 'latest' }));
  autoUpdater.on('download-progress', (p) => push({ status: 'downloading', progress: Math.round(p.percent) }));
  autoUpdater.on('update-downloaded', (i) => {
    push({ status: 'ready', version: i.version, progress: 100 });
    addEvent({ level: 'info', title: `Moth Defender ${i.version} is ready`, message: 'Restart the app to finish updating.' });
    notify('Update ready', `Moth Defender ${i.version} will be installed when you restart.`);
  });
  autoUpdater.on('error', (e) => push({ status: 'error', error: String(e && e.message || e).split('\n')[0] }));
}

function checkForAppUpdates() {
  if (!app.isPackaged) { updateState = { ...updateState, status: 'dev' }; send('update-status', updateState); return; }
  autoUpdater.checkForUpdates().catch(() => {});
}

// ------------------------------------------------------------------ Scheduler
function tickScheduler() {
  const sch = store.get('schedule');
  if (!sch || !sch.enabled || currentScan) return;
  const now = new Date();
  const [h, m] = (sch.time || '12:00').split(':').map(Number);
  const due = new Date(now); due.setHours(h, m, 0, 0);
  if (sch.frequency === 'weekly' && now.getDay() !== Number(sch.day)) return;
  const last = store.get('lastScheduled') ? new Date(store.get('lastScheduled')) : null;
  if (now >= due && (!last || last < due)) {
    store.set({ lastScheduled: now.toISOString() });
    startScan({ type: sch.type || 'quick', scheduled: true });
  }
}

function setSettings(patch) {
  const prev = store.all();
  const next = store.set(patch);
  if ('launchAtStartup' in patch && app.isPackaged) app.setLoginItemSettings({ openAtLogin: !!next.launchAtStartup, args: ['--hidden'] });
  if (['realtime', 'ransomwareShield', 'startupGuard', 'processGuard'].some((k) => k in patch)) {
    protection.apply();
    for (const k of ['realtime', 'ransomwareShield']) {
      if (k in patch && prev[k] !== undefined && !patch[k]) addEvent({ level: 'warn', title: `${k === 'realtime' ? 'Real-time protection' : 'Ransomware Shield'} turned off`, message: 'Your device is more vulnerable while this is off.' });
    }
  }
  if ('sensitivity' in patch || 'scanArchives' in patch) protection.reloadDefinitions();
  updateTray();
  send('settings', next);
  return next;
}

// ------------------------------------------------------------------ IPC
function registerIpc() {
  ipcMain.handle('state', () => ({
    settings: store.all(), defs: defsInfo, events: store.events, history: store.history, quarantine: quarantine.list(),
    status: protectionStatus(), version: app.getVersion(), update: updateState, platform: process.platform,
    scan: currentScan ? { label: currentScan.job.label, stats: currentScan.stats, threats: currentScan.threats, paused: currentScan.paused } : null,
    rtStats: protection.stats,
  }));
  ipcMain.handle('settings:set', (_, patch) => setSettings(patch));
  ipcMain.handle('scan:start', (_, opts) => startScan(opts));
  ipcMain.handle('scan:pause', () => { if (currentScan) { currentScan.paused = !currentScan.paused; currentScan.worker.postMessage(currentScan.paused ? 'pause' : 'resume'); return currentScan.paused; } return false; });
  ipcMain.handle('scan:stop', () => { if (currentScan) currentScan.worker.postMessage('stop'); });
  ipcMain.handle('pick', async (_, kind) => {
    const r = await dialog.showOpenDialog(win, { properties: kind === 'file' ? ['openFile', 'multiSelections'] : ['openDirectory', 'multiSelections'] });
    return r.canceled ? [] : r.filePaths;
  });
  ipcMain.handle('threat:action', async (_, { action, threat }) => {
    try {
      if (action === 'quarantine') { await quarantine.add(threat.file, { name: threat.name || 'Suspicious', severity: threat.severity || 'low' }); }
      else if (action === 'delete') { await removeFile(threat.file); }
      else if (action === 'exclude') { const ex = new Set(store.get('exclusions')); ex.add(threat.file); setSettings({ exclusions: [...ex] }); }
      else if (action === 'kill' && threat.pid) { if (system.isCriticalProcess(null, threat.pid)) throw new Error('Protected system process'); await system.killProcess(threat.pid); }
      return { ok: true, status: { quarantine: 'quarantined', delete: 'deleted', exclude: 'excluded', ignore: 'ignored', kill: 'process terminated' }[action] };
    } catch (e) { return { ok: false, error: e.code === 'ENOENT' ? 'File no longer exists' : e.message }; }
  });
  ipcMain.handle('quarantine:list', () => quarantine.list());
  ipcMain.handle('quarantine:restore', async (_, id) => { const r = await quarantine.restore(id); addEvent({ level: 'info', title: 'File restored from quarantine', message: r.restoredTo }); return quarantine.list(); });
  ipcMain.handle('quarantine:delete', async (_, id) => { await quarantine.remove(id); return quarantine.list(); });
  ipcMain.handle('events:read', () => { store.markEventsRead(); return store.events; });
  ipcMain.handle('events:clear', () => { store.clearEvents(); updateTray(); return []; });
  ipcMain.handle('events:resolve', () => { store.events.forEach((e) => { e.resolved = true; }); store.markEventsRead(); updateTray(); return store.events; });
  ipcMain.handle('defs:update', () => updateDefinitions(true));
  ipcMain.handle('app:checkUpdate', () => { checkForAppUpdates(); return updateState; });
  ipcMain.handle('app:installUpdate', () => { quitting = true; autoUpdater.quitAndInstall(false, true); });
  ipcMain.handle('app:openExternal', (_, url) => { if (/^https:\/\//.test(url)) shell.openExternal(url); });
  ipcMain.handle('app:reveal', (_, p) => { if (p && fs.existsSync(p)) shell.showItemInFolder(p); });
  ipcMain.handle('win', (_, a) => {
    if (!win) return;
    if (a === 'min') win.minimize();
    else if (a === 'max') win.isMaximized() ? win.unmaximize() : win.maximize();
    else if (a === 'close') win.close();
  });
}

// Context-menu / CLI scan: "MothDefender.exe --scan <path>"
function handleArgv(argv) {
  const i = argv.indexOf('--scan');
  if (i !== -1 && argv[i + 1]) {
    const target = argv[i + 1];
    showWindow('scan');
    const go = () => { const r = startScan({ type: 'custom', paths: [target], smart: false }); if (r.error) send('toast', { level: 'warn', text: r.error }); };
    win.webContents.isLoading() ? win.webContents.once('did-finish-load', go) : go();
    return true;
  }
  return false;
}

app.on('second-instance', (_, argv) => { if (!handleArgv(argv)) showWindow(); });

app.whenReady().then(() => {
  const p = paths();
  store = new Store(p.userData);
  quarantine = new Quarantine(p.quarantine);
  reloadDefs();
  protection = new Protection({
    store, quarantine, quarantineDir: p.quarantine, alwaysExcluded: alwaysExcluded(), defsPaths: { bundledDefs: p.bundledDefs, userDefs: p.userDefs },
    onThreat: (t) => {
      const ev = addEvent({ level: 'threat', title: `${t.source}: ${t.name}`, message: `${t.path}\nAction: ${t.action}`, threat: t, resolved: t.action !== 'detected' });
      send('rt-threat', { ...t, eventId: ev.id });
      notify(`Threat ${t.action === 'detected' ? 'detected' : 'blocked'}`, `${t.name}\n${path.basename(t.file || t.path || '')} — ${t.action}`, true);
    },
    onEvent: (e) => addEvent(e),
  });
  protection.apply();
  registerIpc();
  setupAutoUpdater();

  const hidden = process.argv.includes('--hidden');
  createWindow(hidden);
  createTray();
  if (app.isPackaged && store.get('launchAtStartup')) app.setLoginItemSettings({ openAtLogin: true, args: ['--hidden'] });
  handleArgv(process.argv);

  // Background maintenance.
  setTimeout(() => { if (store.get('autoUpdateDefs')) updateDefinitions(false); }, 8000);
  setInterval(() => { if (store.get('autoUpdateDefs')) updateDefinitions(false); }, 3 * 60 * 60 * 1000);
  setTimeout(() => { if (store.get('autoUpdateApp')) checkForAppUpdates(); }, 5000);
  setInterval(() => { if (store.get('autoUpdateApp')) checkForAppUpdates(); }, 4 * 60 * 60 * 1000);
  setInterval(tickScheduler, 30000);
});

app.on('before-quit', () => { quitting = true; if (protection) protection.dispose(); });
app.on('window-all-closed', () => { /* keep running in tray */ });
