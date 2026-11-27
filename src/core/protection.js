'use strict';
// Always-on protection layers: on-access file shield, ransomware shield, startup guard, process guard.
// Every automatic action is gated by the trust layer (signatures + known-good hashes) and by
// system safety nets (critical processes, Windows directory, potentially-unwanted apps).
const path = require('path');
const fs = require('fs');
const { Worker } = require('worker_threads');
const { watchTree } = require('../engine/watch');
const system = require('../engine/system');
const trust = require('../engine/trust');
const { entropy } = require('../engine/pe');
const { SMART_EXT } = require('../engine/scanner');

// Worker scripts are unpacked from app.asar (see build.asarUnpack) so worker_threads can load them.
const enginePath = (f) => path.join(__dirname, '..', 'engine', f).replace(`app.asar${path.sep}`, `app.asar.unpacked${path.sep}`);

// File-type signatures used by the Ransomware Shield to prove a file was encrypted.
const MAGIC = {
  '.pdf': (b) => b.toString('latin1', 0, 5).includes('%PDF'),
  '.docx': (b) => b[0] === 0x50 && b[1] === 0x4b, '.xlsx': (b) => b[0] === 0x50 && b[1] === 0x4b, '.pptx': (b) => b[0] === 0x50 && b[1] === 0x4b,
  '.zip': (b) => b[0] === 0x50 && b[1] === 0x4b, '.odt': (b) => b[0] === 0x50 && b[1] === 0x4b,
  '.doc': (b) => b.readUInt32BE(0) === 0xd0cf11e0, '.xls': (b) => b.readUInt32BE(0) === 0xd0cf11e0, '.ppt': (b) => b.readUInt32BE(0) === 0xd0cf11e0,
  '.jpg': (b) => b[0] === 0xff && b[1] === 0xd8, '.jpeg': (b) => b[0] === 0xff && b[1] === 0xd8,
  '.png': (b) => b.readUInt32BE(0) === 0x89504e47, '.gif': (b) => b.toString('latin1', 0, 4) === 'GIF8',
  '.mp4': (b) => b.toString('latin1', 4, 8) === 'ftyp', '.mov': (b) => b.toString('latin1', 4, 8) === 'ftyp',
  '.mp3': (b) => b.toString('latin1', 0, 3) === 'ID3' || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0),
  '.txt': (b) => entropy(b) < 6.5, '.csv': (b) => entropy(b) < 6.5,
};

class Protection {
  constructor({ store, quarantine, defsPaths, onThreat, onEvent, quarantineDir, alwaysExcluded, vault }) {
    this.vault = vault || null;
    this.store = store;
    this.quarantine = quarantine;
    this.defsPaths = defsPaths;
    this.onThreat = onThreat;
    this.onEvent = onEvent;
    this.quarantineDir = quarantineDir;
    this.alwaysExcluded = alwaysExcluded || [];
    this.pending = new Map();
    this.seq = 0;
    this.watcher = null;
    this.ransomWatcher = null;
    this.timers = [];
    this.knownAutoruns = null;
    this.knownPids = new Set();
    this.recentlyScanned = new Map();
    this.reportedSuspicious = new Set();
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
    if (!p) return false;
    const norm = (x) => (system.isWin ? path.resolve(x).toLowerCase() : path.resolve(x));
    const n = norm(p);
    return [...(this.store.get('exclusions') || []), ...this.alwaysExcluded].some((e) => { const x = norm(e); return n === x || n.startsWith(x + path.sep); });
  }

  apply() {
    const s = this.store.all();
    s.realtime ? this.startFileShield() : this.stopFileShield();
    s.ransomwareShield ? this.startRansomShield() : this.stopRansomShield();
    this.timers.forEach(clearInterval);
    this.timers = [];
    if (s.startupGuard) { this.checkAutoruns(); this.timers.push(setInterval(() => this.checkAutoruns(), 45000)); }
    s.processGuard ? this.startProcessGuard() : this.stopProcessGuard();
  }

  // ---------- shared decision logic ----------
  // Vet detections, then act only on what survives. Suspicious items are logged, never acted on.
  async handleDetections({ threats = [], suspicious = [] }, source, extra = {}) {
    const verdict = await trust.adjudicate({ threats, suspicious }, { cloud: this.store.get('cloudCheck') !== false });
    const auto = this.store.get('autoAction');
    for (const t of verdict.threats) {
      let action = 'detected';
      if (auto !== 'report' && t.category !== 'pua') {
        if (extra.pid && !system.isCriticalProcess(extra.name, extra.pid)) { await system.killProcess(extra.pid); action = 'process terminated'; }
        if (t.autorun && await system.removeAutorun(t.autorun)) action = 'startup entry removed';
        if (system.canAutoRemove(t) && fs.existsSync(t.file)) {
          try {
            if (auto === 'delete') { await fs.promises.unlink(t.file); action = 'deleted'; }
            else { await this.quarantine.add(t.file, t); action = extra.pid ? 'terminated & quarantined' : 'quarantined'; }
            this.stats.blocked++;
          } catch (e) { action = `could not ${auto} (${e.code || e.message})`; }
        }
      }
      this.onThreat({ ...t, source, action, ...extra });
    }
    for (const s of verdict.suspicious) {
      const key = s.sha256 ? `${s.path}|${s.sha256}` : `${s.name}|${s.details.join('|')}`;
      if (this.reportedSuspicious.has(key)) continue;
      this.reportedSuspicious.add(key);
      this.onEvent({ level: 'info', title: `Suspicious item observed (no action taken)`, message: `${s.path}\n${s.details.slice(0, 3).join(' · ')}`, suspicious: s });
    }
  }

  // ---------- On-access file shield ----------
  startFileShield() {
    if (this.stopShield) return;
    const ignore = (p) => p.startsWith(this.quarantineDir) || /[\\/](node_modules|\.git)[\\/]/.test(p) || this.isExcluded(p);
    this.stopShield = watchTree(system.realtimeLocations(), { onFile: (p) => this.onFileActivity(p), ignore });
  }

  stopFileShield() { if (this.stopShield) { this.stopShield(); this.stopShield = null; } }

  async onFileActivity(p) {
    if (this.isExcluded(p)) return;
    if (!SMART_EXT.has(path.extname(p).toLowerCase()) && !this.store.get('realtimeAllFiles')) return;
    const last = this.recentlyScanned.get(p);
    if (last && Date.now() - last < 3000) return;
    this.recentlyScanned.set(p, Date.now());
    if (this.recentlyScanned.size > 5000) this.recentlyScanned.clear();
    let r;
    try { r = await this.call({ type: 'file', path: p }); } catch (_) { return; }
    if (!r) return;
    this.stats.filesScanned++;
    if (r.threats.length || r.suspicious.length) await this.handleDetections(r, 'Real-time Protection');
  }

  // ---------- Ransomware shield ----------
  // Triggers only on PROOF of encryption: files whose content no longer matches their type and
  // looks random, or several ransom notes. Bulk copies, syncs and photo imports do not qualify.
  startRansomShield() {
    if (this.stopRansom) return;
    const dirs = system.protectedFolders();
    if (!dirs.length) return;
    this.encrypted = [];
    this.notes = [];
    this.ransomCooldown = 0;
    this.stopRansom = watchTree(dirs, { onFile: (p) => this.onProtectedChange(p), ignore: (p) => /[\\/](node_modules|\.git)[\\/]/.test(p) });
  }

  stopRansomShield() { if (this.stopRansom) { this.stopRansom(); this.stopRansom = null; } }

  async encryptionEvidence(p) {
    const base = path.basename(p).toLowerCase();
    let ext = path.extname(base);
    if (!MAGIC[ext]) {
      const inner = path.extname(base.slice(0, -ext.length)); // photo.jpg.locked -> .jpg
      if (!MAGIC[inner]) return false;
      ext = inner;
    }
    let fh;
    try {
      fh = await fs.promises.open(p, 'r');
      const buf = Buffer.alloc(4096);
      const { bytesRead } = await fh.read(buf, 0, 4096, 0);
      if (bytesRead < 1024) return false;
      const b = buf.subarray(0, bytesRead);
      return !MAGIC[ext](b) && entropy(b) > 7.6;
    } catch (_) { return false; } finally { if (fh) await fh.close().catch(() => {}); }
  }

  async onProtectedChange(p) {
    const now = Date.now();
    if (this.isExcluded(p)) return;
    // During an active incident, keep collecting every file the attack encrypts for remediation.
    if (now < this.ransomCooldown) {
      if (this.incident && await this.encryptionEvidence(p)) this.incident.add(p);
      return;
    }
    const base = path.basename(p);
    if (/(readme|decrypt|restore|how[_-]?to|recover|ransom)[^\\/]*\.(txt|html?|hta)$/i.test(base)) {
      try {
        const txt = (await fs.promises.readFile(p)).toString('utf8', 0, 32768);
        if (/(files|data) (have been|are|were) (encrypted|locked)/i.test(txt) && /(bitcoin|\.onion|decrypt)/i.test(txt)) this.notes.push({ p, t: now });
      } catch (_) { /* ignore */ }
    } else if (await this.encryptionEvidence(p)) {
      if (this.incident) { this.incident.add(p); return; } // check finished after the alert fired
      this.encrypted.push({ p, t: now });
    } else if (this.vault && this.store.get('ransomwareRemediation')) {
      this.vault.backup(p).catch(() => {});
    }
    this.encrypted = this.encrypted.filter((e) => now - e.t < 30000);
    this.notes = this.notes.filter((e) => now - e.t < 60000);
    const enc = new Set(this.encrypted.map((e) => e.p)).size;
    if (enc >= 8 || (this.notes.length >= 2 && enc >= 2) || this.notes.length >= 4) {
      this.ransomCooldown = now + 60000;
      this.incident = new Set(this.encrypted.map((e) => e.p));
      const info = { enc, notes: this.notes.length, sample: this.encrypted.slice(-5).map((e) => e.p), files: this.incident };
      this.encrypted = []; this.notes = [];
      await this.ransomwareAlert(info);
    }
  }

  async ransomwareAlert(info) {
    const writers = await system.topWriters();
    const procs = await system.listProcesses();
    let suspect = null;
    for (const w of writers) {
      const proc = procs.find((x) => x.pid === w.pid);
      if (!proc || !proc.path || system.isCriticalProcess(proc.name, proc.pid) || this.isExcluded(proc.path) || !(w.writeRate > 0)) continue;
      const sig = system.isWin ? (await trust.signatures([proc.path]))[proc.path] : null;
      if (sig && sig.valid) continue; // never blame a signed application
      suspect = proc;
      break;
    }
    const evt = {
      name: 'Behavior.Moth.Ransomware', severity: 'critical', category: 'ransomware', engine: 'Ransomware Shield', confidence: 'high',
      details: [`${info.enc} protected files were overwritten with encrypted content`, info.notes ? `${info.notes} ransom notes dropped` : null, suspect ? `Responsible process: ${suspect.name} (PID ${suspect.pid})` : 'Responsible process could not be identified'].filter(Boolean),
      path: info.sample[0] || 'Protected folders', file: null,
    };
    if (suspect && this.store.get('autoAction') !== 'report') {
      await system.killProcess(suspect.pid);
      let action = 'process terminated';
      if (fs.existsSync(suspect.path)) {
        try { await this.quarantine.add(suspect.path, evt); action = 'terminated & quarantined'; } catch (_) { /* in use */ }
      }
      this.onThreat({ ...evt, file: suspect.path, source: 'Ransomware Shield', action, pid: suspect.pid });
    } else {
      this.onThreat({ ...evt, source: 'Ransomware Shield', action: 'detected' });
    }
    // Ransomware remediation: put back the clean copies of every file that was encrypted.
    // Several passes, because files encrypted after detection (before the process died) count too.
    if (this.vault && this.store.get('ransomwareRemediation')) {
      const restoredAll = new Set();
      const pass = async (final) => {
        const r = await this.vault.restoreEncrypted([...info.files], (f) => this.encryptionEvidence(f)).catch(() => null);
        if (r) r.restored.forEach((f) => restoredAll.add(f));
        if (final && restoredAll.size) this.onEvent({ level: 'success', title: `Ransomware remediation restored ${restoredAll.size} file(s)`, message: [...restoredAll].slice(0, 8).join('\n') });
        if (final) this.incident = null;
      };
      setTimeout(() => pass(false), 4000);
      setTimeout(() => pass(false), 15000);
      setTimeout(() => pass(true), 45000);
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
      const found = { threats: [], suspicious: [] };
      try {
        const c = await this.call({ type: 'cmd', cmd: a.command, label: `Autorun: ${a.name}` });
        found.threats.push(...c.threats.map((t) => ({ ...t, file: null, autorun: a })));
        found.suspicious.push(...c.suspicious);
      } catch (_) { /* ignore */ }
      if (a.path && fs.existsSync(a.path) && !this.isExcluded(a.path)) {
        try { const r = await this.call({ type: 'file', path: a.path }); found.threats.push(...r.threats); found.suspicious.push(...r.suspicious); } catch (_) { /* ignore */ }
      }
      if (found.threats.length || found.suspicious.length) await this.handleDetections(found, 'Startup Guard');
      else this.onEvent({ level: 'info', title: 'New startup program', message: `"${a.name}" was added to startup (${a.command}). It was scanned and looks clean.` });
    }
  }

  // ---------- Process guard ----------
  // Inspects every process the moment it starts. Acts only on rule matches (conclusive malicious
  // command lines) or known-malware binaries; heuristic findings are logged, never acted on.
  startProcessGuard() {
    if (this.stopProcWatch) return;
    this.stopProcWatch = system.watchProcesses((p) => this.inspectProcess(p).catch(() => {}));
  }

  stopProcessGuard() { if (this.stopProcWatch) { this.stopProcWatch(); this.stopProcWatch = null; } }

  async inspectProcess(p) {
    if (system.isCriticalProcess(p.name, p.pid) || (p.path && this.isExcluded(p.path))) return;
    const found = { threats: [], suspicious: [] };
    try {
      const c = await this.call({ type: 'cmd', cmd: p.cmd, label: `Process ${p.name} (PID ${p.pid})` });
      found.threats.push(...c.threats.map((t) => ({ ...t, file: null, processPath: p.path })));
      found.suspicious.push(...c.suspicious);
    } catch (_) { /* ignore */ }
    if (!found.threats.length && p.path) {
      const last = this.recentlyScanned.get(p.path);
      if (!last || Date.now() - last > 10 * 60 * 1000) {
        this.recentlyScanned.set(p.path, Date.now());
        try { const r = await this.call({ type: 'file', path: p.path }); found.threats.push(...r.threats); } catch (_) { /* ignore */ }
      }
    }
    if (found.threats.length || found.suspicious.length) await this.handleDetections(found, 'Process Guard', { pid: p.pid, name: p.name });
  }

  // ---------- AMSI (script content handed over by Windows before it runs) ----------
  // Returns true to block. Only conclusive rule matches block; anything else is allowed.
  async scanScript(content, appName) {
    if (!this.store.get('amsiProtection')) return false;
    let r;
    try { r = await this.call({ type: 'content', data: content, appName }); } catch (_) { return false; }
    if (!r || !r.threats.length) return false;
    const key = `${appName}|${r.threats[0].name}|${r.sha256}`;
    if (!this.recentlyScanned.has(key)) {
      this.recentlyScanned.set(key, Date.now());
      this.onThreat({ ...r.threats[0], path: `Script run by ${appName || 'unknown app'}`, file: null, source: 'Script Protection (AMSI)', action: 'blocked' });
    }
    return true;
  }

  dispose() {
    this.disposed = true;
    this.stopFileShield(); this.stopRansomShield(); this.stopProcessGuard();
    this.timers.forEach(clearInterval);
    this.worker.terminate();
  }
}

module.exports = { Protection };
