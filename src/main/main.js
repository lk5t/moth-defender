'use strict';
// Moth Defender desktop app.
//   "Moth Defender.exe --service"  -> headless protection service (see src/core/service.js)
//   "Moth Defender.exe --cleanup"  -> undo system changes (used by the uninstaller)
//   "Moth Defender.exe [--hidden] [--scan <path>]" -> UI: window + tray. Talks to the service when
//   it is installed; otherwise (development, non-Windows) hosts the core in-process.
const { app, BrowserWindow, ipcMain, Tray, Menu, Notification, dialog, shell, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');

if (process.argv.includes('--service')) {
  require('../core/service').run();
} else if (process.argv.includes('--cleanup')) {
  require('../engine/webguard').remove();
  app.whenReady().then(() => app.exit(0));
} else {
  runUi();
}

function runUi() {
  const { autoUpdater } = require('electron-updater');
  const { IpcClient } = require('../core/ipc');
  const vuln = require('../engine/vuln');

  const ROOT = path.join(__dirname, '..', '..');
  const ICON = path.join(ROOT, 'build', 'icon.png');
  const TRAY_ICON = path.join(ROOT, 'build', 'tray.png');
  const SERVICE_INFO = process.env.MOTH_SERVICE_INFO || path.join(process.env.ProgramData || 'C:\\ProgramData', 'MothDefender', 'service.json');

  if (!app.requestSingleInstanceLock()) { app.quit(); return; }
  app.setAppUserModelId('com.moth.defender');

  let win = null;
  let tray = null;
  let core = null; // Core (local) or IpcClient (service): same call()/'push' interface
  let connected = false;
  let settings = {};
  let status = { level: 'safe', text: 'Starting…' };
  let quitting = false;
  let updateState = { status: 'idle', version: null, progress: 0, error: null };
  let vulnState = null;

  const send = (channel, payload) => { if (win && !win.isDestroyed()) win.webContents.send(channel, payload); };

  function notify(title, body, urgent = false) {
    if (settings.notifications === false || !Notification.isSupported()) return;
    const n = new Notification({ title, body, icon: ICON, urgency: urgent ? 'critical' : 'normal', silent: !urgent });
    n.on('click', () => showWindow());
    n.show();
  }

  // ---------------------------------------------------------------- core connection
  function onPush({ channel, payload }) {
    if (channel === 'notify') { if (!win || !win.isVisible() || payload.urgent) notify(payload.title, payload.body, payload.urgent); return; }
    if (channel === 'status') { status = payload; updateTray(); }
    if (channel === 'settings') { settings = payload; applyUserSettings(); updateTray(); }
    send(channel, payload);
  }

  async function connectCore() {
    const serviceInstalled = process.platform === 'win32' ? fs.existsSync(SERVICE_INFO) : !!process.env.MOTH_SERVICE_INFO;
    if (serviceInstalled) {
      const client = new IpcClient(SERVICE_INFO);
      client.on('push', onPush);
      client.on('disconnected', () => { connected = false; status = { level: 'danger', text: 'Protection service is not running' }; updateTray(); send('service', { connected: false }); retry(client); });
      try { await client.connect(); connected = true; } catch (_) { retry(client); }
      core = client;
      return;
    }
    // No service: host the engine in-process (development builds, non-Windows platforms).
    const { Core } = require('../core/core');
    const local = new Core({
      dataDir: app.getPath('userData'),
      bundledDefs: app.isPackaged ? path.join(process.resourcesPath, 'definitions') : path.join(ROOT, 'definitions'),
      selfDirs: app.isPackaged ? [path.dirname(process.execPath)] : [path.join(ROOT, 'src'), path.join(ROOT, 'definitions'), path.join(ROOT, 'node_modules'), path.join(ROOT, 'dist')],
      mode: 'local',
      version: app.getVersion(),
    });
    local.on('push', onPush);
    local.start();
    core = local;
    connected = true;
  }

  function retry(client) {
    setTimeout(async () => {
      try {
        await client.connect();
        connected = true;
        const st = await client.call('state');
        settings = st.settings; status = st.status; updateTray();
        send('service', { connected: true });
      } catch (_) { retry(client); }
    }, 3000);
  }

  // ---------------------------------------------------------------- window & tray
  function createWindow(hidden) {
    win = new BrowserWindow({
      width: 1240, height: 800, minWidth: 1000, minHeight: 680,
      frame: false, show: false, backgroundColor: '#0b0d14', icon: ICON, title: 'Moth Defender',
      webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true },
    });
    win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
    win.once('ready-to-show', () => { if (!hidden) win.show(); });
    win.on('close', (e) => { if (!quitting && settings.minimizeToTray !== false) { e.preventDefault(); win.hide(); } });
    win.webContents.setWindowOpenHandler(({ url }) => { if (/^https:\/\//.test(url)) shell.openExternal(url); return { action: 'deny' }; });
    win.webContents.on('will-navigate', (e) => e.preventDefault());
  }

  function showWindow(page) {
    if (!win || win.isDestroyed()) createWindow(false);
    win.show(); win.focus();
    if (page) send('navigate', page);
  }

  function updateTray() {
    if (!tray) return;
    tray.setToolTip(`Moth Defender: ${status.text}`);
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: `Moth Defender: ${status.text}`, enabled: false },
      { type: 'separator' },
      { label: 'Open Moth Defender', click: () => showWindow() },
      { label: 'Quick Scan', enabled: connected, click: () => { showWindow('scan'); core.call('scan:start', { type: 'quick' }); } },
      { label: 'Update definitions', enabled: connected, click: () => core.call('defs:update') },
      { type: 'separator' },
      { label: 'Real-time protection', type: 'checkbox', enabled: connected, checked: !!settings.realtime, click: (i) => core.call('settings:set', { realtime: i.checked }) },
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

  function applyUserSettings() {
    if (app.isPackaged && process.platform === 'win32') app.setLoginItemSettings({ openAtLogin: settings.launchAtStartup !== false, args: ['--hidden'] });
  }

  // ---------------------------------------------------------------- app updates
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
      notify('Update ready', `Moth Defender ${i.version} will be installed when you restart.`);
    });
    autoUpdater.on('error', (e) => push({ status: 'error', error: String((e && e.message) || e).split('\n')[0] }));
  }

  function checkForAppUpdates() {
    if (!app.isPackaged) { updateState = { ...updateState, status: 'dev' }; send('update-status', updateState); return; }
    autoUpdater.checkForUpdates().catch(() => {});
  }

  // ---------------------------------------------------------------- IPC from the renderer
  const CORE_CHANNELS = ['settings:set', 'scan:start', 'scan:pause', 'scan:stop', 'threat:action', 'quarantine:list', 'quarantine:restore',
    'quarantine:delete', 'events:read', 'events:clear', 'events:resolve', 'defs:update', 'vault:list', 'vault:restore', 'web:status'];

  function registerIpc() {
    for (const ch of CORE_CHANNELS) {
      ipcMain.handle(ch, async (_, args) => {
        if (!connected) throw new Error('The Moth Defender protection service is not running');
        return core.call(ch, args);
      });
    }
    ipcMain.handle('state', async () => {
      const base = { version: app.getVersion(), update: updateState, platform: process.platform, connected, vuln: vulnState };
      if (!connected) return { ...base, settings, status, events: [], history: [], quarantine: [], defs: {}, mode: 'service' };
      const st = await core.call('state');
      settings = st.settings; status = st.status;
      return { ...st, ...base };
    });
    ipcMain.handle('pick', async (_, kind) => {
      const r = await dialog.showOpenDialog(win, { properties: kind === 'file' ? ['openFile', 'multiSelections'] : ['openDirectory', 'multiSelections'] });
      return r.canceled ? [] : r.filePaths;
    });
    ipcMain.handle('vuln:scan', async () => { vulnState = { running: true }; send('vuln', vulnState); vulnState = await vuln.scan(); send('vuln', vulnState); return vulnState; });
    ipcMain.handle('vuln:update', async (_, id) => vuln.updateApp(id));
    ipcMain.handle('app:checkUpdate', () => { checkForAppUpdates(); return updateState; });
    ipcMain.handle('app:installUpdate', () => { quitting = true; autoUpdater.quitAndInstall(false, true); });
    ipcMain.handle('app:openExternal', (_, url) => {
      if (/^https:\/\//.test(url)) shell.openExternal(url);
      else if (/^(ms-settings:[\w-]+|windowsdefender:\/\/[\w-]+)$/.test(url)) shell.openExternal(url);
      else if (/^(UserAccountControlSettings|optionalfeatures)\.exe$|^lusrmgr\.msc$/.test(url)) require('child_process').spawn(url, { shell: true, detached: true });
    });
    ipcMain.handle('app:reveal', (_, p) => { if (p && fs.existsSync(p)) shell.showItemInFolder(p); });
    ipcMain.handle('win', (_, a) => {
      if (!win) return;
      if (a === 'min') win.minimize();
      else if (a === 'max') (win.isMaximized() ? win.unmaximize() : win.maximize());
      else if (a === 'close') win.close();
    });
  }

  // Context-menu / CLI scan: "Moth Defender.exe --scan <path>"
  function handleArgv(argv) {
    const i = argv.indexOf('--scan');
    if (i === -1 || !argv[i + 1]) return false;
    const target = argv[i + 1];
    showWindow('scan');
    const go = async () => { const r = await core.call('scan:start', { type: 'custom', paths: [target], smart: false }).catch((e) => ({ error: e.message })); if (r && r.error) send('toast', { level: 'warn', text: r.error }); };
    win.webContents.isLoading() ? win.webContents.once('did-finish-load', go) : go();
    return true;
  }

  app.on('second-instance', (_, argv) => { if (!handleArgv(argv)) showWindow(); });

  app.whenReady().then(async () => {
    registerIpc();
    await connectCore();
    if (connected) { const st = await core.call('state'); settings = st.settings; status = st.status; applyUserSettings(); }
    setupAutoUpdater();
    createWindow(process.argv.includes('--hidden'));
    createTray();
    handleArgv(process.argv);
    setTimeout(() => { if (settings.autoUpdateApp !== false) checkForAppUpdates(); }, 5000);
    setInterval(() => { if (settings.autoUpdateApp !== false) checkForAppUpdates(); }, 4 * 60 * 60 * 1000);
  });

  app.on('before-quit', () => { quitting = true; if (core && core.stop) core.stop(); });
  app.on('window-all-closed', () => { /* keep running in the tray */ });
}
