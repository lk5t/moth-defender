'use strict';
// Service entry point: "Moth Defender.exe --service", launched as LocalSystem by the
// MothDefender Windows service (WinSW wrapper). Runs the core headless and serves the
// desktop UI(s) and the AMSI provider over local IPC.
const { app } = require('electron');
const path = require('path');
const fs = require('fs');
const { execFileSync } = require('child_process');

function dataDir() {
  if (process.env.MOTH_DATA_DIR) return process.env.MOTH_DATA_DIR;
  return path.join(process.env.ProgramData || 'C:\\ProgramData', 'MothDefender');
}

// SYSTEM + Administrators only for the quarantine and the Safe Files vault; users may read
// the rest (service.json is how the UI finds the service).
function lockDown(dir) {
  if (process.platform !== 'win32') return;
  const icacls = (args) => { try { execFileSync('icacls.exe', args, { windowsHide: true, stdio: 'ignore' }); } catch (_) { /* best effort */ } };
  icacls([dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX']);
  for (const sub of ['quarantine', 'vault']) {
    const p = path.join(dir, sub);
    fs.mkdirSync(p, { recursive: true });
    icacls([p, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F']);
  }
}

function log(dir, msg) {
  try { fs.appendFileSync(path.join(dir, 'service.log'), `${new Date().toISOString()} ${msg}\n`); } catch (_) { /* ignore */ }
}

function run() {
  process.env.MOTH_SERVICE = '1';
  app.disableHardwareAcceleration();
  const dir = dataDir();
  fs.mkdirSync(dir, { recursive: true });
  lockDown(dir);
  process.on('uncaughtException', (e) => log(dir, `uncaught: ${e.stack || e}`));

  app.on('window-all-closed', () => { /* headless: never quit on window events */ });
  app.whenReady().then(async () => {
    const { Core } = require('./core');
    const { IpcServer } = require('./ipc');
    const root = path.join(__dirname, '..', '..');
    const core = new Core({
      dataDir: dir,
      bundledDefs: app.isPackaged ? path.join(process.resourcesPath, 'definitions') : path.join(root, 'definitions'),
      selfDirs: app.isPackaged ? [path.dirname(process.execPath)] : [path.join(root, 'src'), path.join(root, 'definitions'), path.join(root, 'node_modules')],
      mode: 'service',
      version: app.getVersion(),
    });
    core.start();
    const ipc = new IpcServer(core, { infoFile: path.join(dir, 'service.json'), verifyCaller: app.isPackaged });
    const info = await ipc.listen();
    log(dir, `service ${app.getVersion()} started (pid ${process.pid}, port ${info.port}, amsi ${info.amsiPort})`);
    const shutdown = () => { log(dir, 'service stopping'); ipc.close(); core.stop(); app.exit(0); };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });
}

module.exports = { run, dataDir };
