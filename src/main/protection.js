'use strict';
// Always-on protection layers: on-access file shield, ransomware shield, startup guard, process guard.
const path = require('path');
const fs = require('fs');
const { Worker } = require('worker_threads');
const chokidar = require('chokidar');
const system = require('../engine/system');

// Worker scripts are unpacked from app.asar (see build.asarUnpack) so worker_threads can load them.
const enginePath = (f) => path.join(__dirname, '..', 'engine', f).replace(`app.asar${path.sep}`, `app.asar.unpacked${path.sep}`);
const { SMART_EXT } = require('../engine/scanner');

class Protection {
  constructor({ store, quarantine, defsPaths, onThreat, onEvent, quarantineDir }) {
    this.store = store;
    this.quarantine = quarantine;
    this.defsPaths = defsPaths;
    this.onThreat = onThreat;
    this.onEvent = onEvent;
    this.quarantineDir = quarantineDir;
    this.pending = new Map();
    this.seq = 0;
    this.watcher = null;
    this.ransomWatcher = null;
    this.timers = [];
    this.knownAutoruns = null;
    this.knownPids = new Set();
    this.recentlyScanned = new Map();
    this.stats = { filesScanned: 0, blocked: 0 };
    this.startWorker();
  }

  startWorker() {
    this.worker = new Worker(enginePath('rt-worker.js'), { workerData: { ...this.defsPaths, settings: this.scanSettings() } });
    this.worker.on('message', (m) => {
      const p = this.pending.get(m.id);
      if (!p) return;
      this.pending.delete(m.id);
      m.error ? p.reject(new Error(m.error)) : p.resolve(m.result);
    });
    this.worker.on('error', () => {});
    this.worker.on('exit', () => {
      for (const p of this.pending.values()) p.reject(new Error('worker exited'));
      this.pending.clear();
      if (!this.disposed) setTimeout(() => this.startWorker(), 1000);
    });
  }

  scanSettings() {
    const s = this.store.all();
    return { sensitivity: s.sensitivity, scanArchives: s.scanArchives };
  }

  reloadDefinitions() { this.worker.postMessage({ type: 'reload', settings: this.scanSettings() }); }

  call(msg) {
    return new Promise((resolve, reject) => {
      const id = ++this.seq;
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage({ ...msg, id });
      setTimeout(() => { if (this.pending.delete(id)) reject(new Error('timeout')); }, 120000);
    });
  }

  isExcluded(p) {
    const n = system.isWin ? p.toLowerCase() : p;
    return (this.store.get('exclusions') || []).some((e) => {
      const x = system.isWin ? path.resolve(e).toLowerCase() : path.resolve(e);
      return n === x || n.startsWith(x + path.sep);
    });
  }

  apply() {
    const s = this.store.all();
    s.realtime ? this.startFileShield() : this.stopFileShield();
    s.ransomwareShield ? this.startRansomShield() : this.stopRansomShield();
    this.timers.forEach(clearInterval);
    this.timers = [];
    if (s.startupGuard) { this.checkAutoruns(); this.timers.push(setInterval(() => this.checkAutoruns(), 45000)); }
    if (s.processGuard) { this.checkProcesses(true); this.timers.push(setInterval(() => this.checkProcesses(false), 10000)); }
  }

  // ---------- On-access file shield ----------
  startFileShield() {
    if (this.watcher) return;
    const dirs = system.realtimeLocations();
    this.watcher = chokidar.watch(dirs, {
      ignoreInitial: true, persistent: true, depth: 6, ignorePermissionErrors: true,
      awaitWriteFinish: { stabilityThreshold: 700, pollInterval: 150 },
      ignored: (p) => p.startsWith(this.quarantineDir) || /[\\/](node_modules|\.git)[\\/]/.test(p),
    });
    const handler = (p) => this.onFileActivity(p);
    this.watcher.on('add', handler).on('change', handler).on('error', () => {});
  }

  stopFileShield() { if (this.watcher) { this.watcher.close().catch(() => {}); this.watcher = null; } }

  async onFileActivity(p) {
    if (this.isExcluded(p)) return;
    if (!SMART_EXT.has(path.extname(p).toLowerCase()) && !this.store.get('realtimeAllFiles')) return;
    const last = this.recentlyScanned.get(p);
    if (last && Date.now() - last < 3000) return;
    this.recentlyScanned.set(p, Date.now());
    if (this.recentlyScanned.size > 5000) this.recentlyScanned.clear();
    let r;
    try { r = await this.call({ type: 'file', path: p }); } catch (_) { return; }
    this.stats.filesScanned++;
    if (r && r.threats && r.threats.length) await this.handleThreats(r.threats.map((t) => ({ ...t, file: p, sha256: r.sha256 })), 'Real-time Protection');
  }

  async handleThreats(threats, source, extra = {}) {
    const auto = this.store.get('autoAction');
    for (const t of threats) {
      let action = 'detected';
      if (extra.pid && auto !== 'report') { await system.killProcess(extra.pid); action = 'process terminated'; }
      if (t.autorun && auto !== 'report' && await system.removeAutorun(t.autorun)) action = 'startup entry removed';
      if (!system.canAutoRemove(t)) { /* never auto-remove OS files on heuristics alone */ }
      else if (auto === 'quarantine' && t.file && fs.existsSync(t.file)) {
        try { await this.quarantine.add(t.file, t); action = extra.pid ? 'terminated & quarantined' : 'quarantined'; this.stats.blocked++; } catch (e) { action = `could not quarantine (${e.code || e.message})`; }
      } else if (auto === 'delete' && t.file && fs.existsSync(t.file)) {
        try { await fs.promises.unlink(t.file); action = 'deleted'; this.stats.blocked++; } catch (_) { action = 'could not delete'; }
      }
      this.onThreat({ ...t, source, action, ...extra });
    }
  }

  // ---------- Ransomware shield ----------
  startRansomShield() {
    if (this.ransomWatcher) return;
    const dirs = system.protectedFolders();
    if (!dirs.length) return;
    this.ransomEvents = [];
    this.ransomCooldown = 0;
    this.ransomWatcher = chokidar.watch(dirs, { ignoreInitial: true, depth: 8, ignorePermissionErrors: true, ignored: /[\\/](node_modules|\.git)[\\/]/ });
    const push = (kind) => (p) => this.onProtectedChange(kind, p);
    this.ransomWatcher.on('add', push('add')).on('change', push('change')).on('unlink', push('unlink')).on('error', () => {});
  }

  stopRansomShield() { if (this.ransomWatcher) { this.ransomWatcher.close().catch(() => {}); this.ransomWatcher = null; } }

  onProtectedChange(kind, p) {
    const now = Date.now();
    this.ransomEvents.push({ kind, p, t: now });
    this.ransomEvents = this.ransomEvents.filter((e) => now - e.t < 8000);
    if (now < this.ransomCooldown) return;
    const ev = this.ransomEvents;
    const modified = ev.filter((e) => e.kind !== 'add').length;
    const added = ev.filter((e) => e.kind === 'add');
    const exts = new Set(added.map((e) => path.extname(e.p).toLowerCase()));
    const unknownExt = added.filter((e) => /\.(locked|encrypted|crypt\w*|enc|lockbit|ryk|wnry|wncry|\w{5,10})$/i.test(e.p) && !/\.(docx|xlsx|pptx|jpeg|torrent|backup|webp)$/i.test(e.p)).length;
    const notes = added.filter((e) => /(readme|decrypt|restore|how[_-]?to|recover)[^\\/]*\.(txt|html?|hta)$/i.test(path.basename(e.p))).length;
    const mass = modified >= 40 && (unknownExt >= 15 || (exts.size <= 2 && added.length >= 25));
    if (mass || notes >= 3) {
      this.ransomCooldown = now + 60000;
      this.ransomwareAlert({ modified, unknownExt, notes, sample: ev.slice(-5).map((e) => e.p) });
    }
  }

  async ransomwareAlert(info) {
    const writers = await system.topWriters();
    const suspect = writers.find((w) => !/^(System|svchost|MsMpEng|SearchIndexer|explorer|OneDrive|Dropbox|MothDefender|Moth Defender|electron|backgroundTaskHost|TiWorker|msiexec)/i.test(w.name) && w.writeRate > 0);
    const evt = {
      name: 'Behavior.Moth.Ransomware', severity: 'critical', category: 'ransomware', engine: 'Ransomware Shield',
      details: [`${info.modified} protected files modified in seconds`, info.unknownExt ? `${info.unknownExt} files renamed to unusual extensions` : null, info.notes ? `${info.notes} ransom notes dropped` : null, suspect ? `Top disk writer: ${suspect.name} (PID ${suspect.pid})` : null].filter(Boolean),
      path: info.sample[0] || 'Protected folders', file: null,
    };
    if (suspect && this.store.get('autoAction') !== 'report') {
      const procs = await system.listProcesses();
      const proc = procs.find((p) => p.pid === suspect.pid);
      await system.killProcess(suspect.pid);
      let action = 'process terminated';
      if (proc && proc.path && fs.existsSync(proc.path)) {
        try { await this.quarantine.add(proc.path, evt); action = 'terminated & quarantined'; } catch (_) { /* in use */ }
      }
      this.onThreat({ ...evt, file: proc && proc.path, source: 'Ransomware Shield', action, pid: suspect.pid });
    } else {
      this.onThreat({ ...evt, source: 'Ransomware Shield', action: 'detected' });
    }
  }

  // ---------- Startup guard ----------
  async checkAutoruns() {
    let items;
    try { items = await system.listAutoruns(); } catch (_) { return; }
    const key = (a) => `${a.source}|${a.name}|${a.command}`;
    if (!this.knownAutoruns) { this.knownAutoruns = new Set(items.map(key)); return; }
    for (const a of items) {
      const k = key(a);
      if (this.knownAutoruns.has(k)) continue;
      this.knownAutoruns.add(k);
      let threats = [];
      try { threats = (await this.call({ type: 'cmd', cmd: a.command, label: `Autorun: ${a.name}` })).threats.map((t) => ({ ...t, file: null, autorun: a })); } catch (_) { /* ignore */ }
      if (a.path && fs.existsSync(a.path) && !this.isExcluded(a.path)) {
        try { const r = await this.call({ type: 'file', path: a.path }); threats.push(...r.threats.map((t) => ({ ...t, file: a.path }))); } catch (_) { /* ignore */ }
      }
      if (threats.length) await this.handleThreats(threats, 'Startup Guard');
      else this.onEvent({ level: 'info', title: 'New startup program', message: `"${a.name}" was added to Windows startup (${a.command}). It was scanned and looks clean.` });
    }
  }

  // ---------- Process guard ----------
  async checkProcesses(initial) {
    let procs;
    try { procs = await system.listProcesses(); } catch (_) { return; }
    const alive = new Set();
    for (const p of procs) {
      alive.add(p.pid);
      if (this.knownPids.has(p.pid)) continue;
      this.knownPids.add(p.pid);
      if (p.pid === process.pid) continue;
      let threats = [];
      try { threats = (await this.call({ type: 'cmd', cmd: p.cmd, label: `Process ${p.name} (PID ${p.pid})` })).threats.map((t) => ({ ...t, file: null, processPath: p.path })); } catch (_) { /* ignore */ }
      if (!threats.length && p.path && !initial && !this.isExcluded(p.path) && !this.recentlyScanned.has(p.path)) {
        this.recentlyScanned.set(p.path, Date.now());
        try { const r = await this.call({ type: 'file', path: p.path }); threats = r.threats.filter((t) => t.engine !== 'Heuristics').map((t) => ({ ...t, file: p.path })); } catch (_) { /* ignore */ }
      }
      if (threats.length) await this.handleThreats(threats, 'Process Guard', { pid: p.pid });
    }
    for (const pid of this.knownPids) if (!alive.has(pid)) this.knownPids.delete(pid);
  }

  dispose() {
    this.disposed = true;
    this.stopFileShield(); this.stopRansomShield();
    this.timers.forEach(clearInterval);
    this.worker.terminate();
  }
}

module.exports = { Protection };
