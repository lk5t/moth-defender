'use strict';
// Moth Defender core: hosts the engine, protection layers, scans, quarantine, remediation vault,
// web protection, scheduler and definition updates. Pure Node (no Electron UI), so it runs either
// inside the SYSTEM service or, as a fallback, inside the desktop app.
// UI talks to it via call(method, args); it reports back through 'push' events.
const { EventEmitter } = require('events');
const path = require('path');
const fs = require('fs');
const { Worker } = require('worker_threads');
const { Store } = require('../engine/store');
const { Quarantine, removeFile } = require('../engine/quarantine');
const { Vault } = require('../engine/vault');
const definitions = require('../engine/definitions');
const webguard = require('../engine/webguard');
const system = require('../engine/system');
const { Protection } = require('./protection');

const enginePath = (f) => path.join(__dirname, '..', 'engine', f).replace(`app.asar${path.sep}`, `app.asar.unpacked${path.sep}`);

class Core extends EventEmitter {
  /**
   * @param {object} o
   * @param {string} o.dataDir      settings, events, quarantine, vault, downloaded definitions
   * @param {string} o.bundledDefs  definitions shipped with the app
   * @param {string[]} o.selfDirs   Moth Defender's own install/source folders (never scanned)
   * @param {string} o.mode         'service' | 'local'
   * @param {string} o.version
   */
  constructor(o) {
    super();
    this.o = o;
    this.mode = o.mode;
    this.paths = {
      data: o.dataDir,
      bundledDefs: o.bundledDefs,
      userDefs: path.join(o.dataDir, 'definitions'),
      quarantine: path.join(o.dataDir, 'quarantine'),
      vault: path.join(o.dataDir, 'vault'),
    };
    this.store = new Store(o.dataDir);
    this.quarantine = new Quarantine(this.paths.quarantine);
    this.vault = new Vault(this.paths.vault, { capBytes: (this.store.get('vaultCapGB') || 5) * 1024 ** 3 });
    this.currentScan = null;
    this.web = { active: false, count: 0, reason: null };
    this.reloadDefs();
    this.protection = new Protection({
      store: this.store, quarantine: this.quarantine, vault: this.vault, quarantineDir: this.paths.quarantine,
      alwaysExcluded: this.alwaysExcluded(), defsPaths: { bundledDefs: this.paths.bundledDefs, userDefs: this.paths.userDefs },
      onThreat: (t) => {
        const ev = this.addEvent({ level: 'threat', title: `${t.source}: ${t.name}`, message: `${t.path}\nAction: ${t.action}`, threat: t, resolved: t.action !== 'detected' });
        this.push('rt-threat', { ...t, eventId: ev.id });
        this.push('notify', { title: `Threat ${t.action === 'detected' ? 'detected' : 'blocked'}`, body: `${t.name}\n${path.basename(t.file || t.path || '')}: ${t.action}`, urgent: true });
      },
      onEvent: (e) => this.addEvent(e),
    });
  }

  start() {
    this.protection.apply();
    this.applyWebProtection();
    if (this.store.get('ransomwareRemediation')) this.startVaultBaseline();
    setTimeout(() => { if (this.store.get('autoUpdateDefs')) this.updateDefinitions(false); }, 8000);
    this.timers = [
      setInterval(() => { if (this.store.get('autoUpdateDefs')) this.updateDefinitions(false); }, 3 * 60 * 60 * 1000),
      setInterval(() => this.tickScheduler(), 30000),
      setInterval(() => { if (this.store.get('ransomwareRemediation')) this.startVaultBaseline(); }, 24 * 60 * 60 * 1000),
    ];
  }

  stop() {
    (this.timers || []).forEach(clearInterval);
    this.protection.dispose();
    this.vault.flush();
  }

  push(channel, payload) { this.emit('push', { channel, payload }); }

  // Never scanned: Moth Defender itself (its definitions contain malware patterns by design),
  // its data folder, and other security products' data.
  alwaysExcluded() { return [this.paths.data, ...(this.o.selfDirs || []), ...system.securityProductDirs()]; }

  addEvent(ev) {
    const e = this.store.addEvent(ev);
    this.push('event', e);
    this.push('status', this.status());
    return e;
  }

  reloadDefs() {
    const d = definitions.load(this.paths.bundledDefs, this.paths.userDefs);
    this.defs = { version: d.version, date: d.date, signatures: d.signatureCount, rules: d.ruleCount, feed: d.feedCount };
    this.allowHosts = d.allowHosts;
    return this.defs;
  }

  status() {
    const s = this.store.all();
    const unresolved = this.store.events.filter((e) => e.level === 'threat' && !e.resolved).length;
    if (!s.realtime) return { level: 'danger', text: 'Real-time protection is off' };
    if (unresolved) return { level: 'warn', text: `${unresolved} issue(s) need attention` };
    return { level: 'safe', text: 'You are protected' };
  }

  // ---------------------------------------------------------------- web protection
  applyWebProtection() {
    if (!this.store.get('webProtection') || this.mode !== 'service') {
      if (this.web.active) webguard.remove();
      this.web = { active: false, count: 0, reason: this.mode !== 'service' ? 'Requires the Moth Defender service' : 'Turned off' };
      return;
    }
    const hosts = webguard.loadList(this.paths.bundledDefs, this.paths.userDefs, this.allowHosts);
    const r = webguard.apply(hosts);
    this.web = { active: r.ok && r.count > 0, count: r.count, reason: r.ok ? (r.count ? null : 'Waiting for the web threat feed') : r.reason };
  }

  startVaultBaseline() {
    if (this.baselineRunning) return;
    this.baselineRunning = true;
    this.vault.baseline(system.protectedFolders(), (f) => this.protection.encryptionEvidence(f))
      .finally(() => { this.baselineRunning = false; });
  }

  // ---------------------------------------------------------------- scanning
  scanJob(opts) {
    const s = this.store.all();
    let roots = []; let label = 'Custom Scan';
    let includeProcesses = false, includeAutoruns = false, smart = s.smartScan;
    switch (opts.type) {
      case 'quick': roots = system.quickScanLocations(); label = 'Quick Scan'; includeProcesses = true; includeAutoruns = true; smart = true; break;
      case 'full': roots = system.fullScanLocations(); label = 'System Scan'; includeProcesses = true; includeAutoruns = true; break;
      case 'memory': roots = []; label = 'Process Scan'; includeProcesses = true; includeAutoruns = true; break;
      default: roots = opts.paths || []; label = roots.length === 1 ? `Scan: ${path.basename(roots[0]) || roots[0]}` : 'Custom Scan'; smart = opts.smart !== undefined ? opts.smart : false;
    }
    return {
      type: opts.type, label, roots, smart, includeProcesses, includeAutoruns,
      settings: { sensitivity: s.sensitivity, scanArchives: s.scanArchives },
      exclusions: [...s.exclusions, ...this.alwaysExcluded()], cloudCheck: s.cloudCheck,
      bundledDefs: this.paths.bundledDefs, userDefs: this.paths.userDefs, skipPrefix: this.paths.quarantine,
    };
  }

  startScan(opts = {}) {
    if (this.currentScan) return { error: 'A scan is already running' };
    const job = this.scanJob(opts);
    const worker = new Worker(enginePath('scan-worker.js'), { workerData: job, env: { ...process.env } });
    this.currentScan = { worker, job, threats: [], stats: null, paused: false, scheduled: !!opts.scheduled };
    this.push('scan-started', { label: job.label, type: job.type });
    worker.on('message', async (m) => {
      if (!this.currentScan) return;
      if (m.type === 'progress') { this.currentScan.stats = m.stats; this.push('scan-progress', m.stats); }
      else if (m.type === 'threat') { this.currentScan.threats.push(m.threat); this.push('scan-threat', m.threat); }
      else if (m.type === 'done') await this.finishScan(m);
      else if (m.type === 'error') { this.push('scan-error', m.error); this.currentScan = null; }
    });
    worker.on('error', (e) => { this.push('scan-error', e.message); this.currentScan = null; });
    return { ok: true, label: job.label };
  }

  pauseScan() {
    const c = this.currentScan;
    if (!c) return false;
    c.paused = !c.paused;
    c.worker.postMessage(c.paused ? 'pause' : 'resume');
    return c.paused;
  }

  stopScan() { if (this.currentScan) this.currentScan.worker.postMessage('stop'); return true; }

  async finishScan(m) {
    const scan = this.currentScan;
    const auto = this.store.get('autoAction');
    const threats = m.threats.map((t, i) => ({ ...t, id: `${Date.now()}-${i}`, status: 'unresolved' }));
    if (auto !== 'report') {
      const done = new Map();
      for (const t of threats) {
        if (t.category === 'pua') continue; // potentially unwanted: the user decides
        if (t.pid) { await system.killProcess(t.pid); t.status = 'process terminated'; }
        if (t.autorun && await system.removeAutorun(t.autorun)) t.status = 'startup entry removed';
        if (!t.file || !system.canAutoRemove(t)) continue;
        if (done.has(t.file)) { t.status = done.get(t.file); continue; }
        if (!fs.existsSync(t.file)) continue;
        try {
          if (auto === 'delete') { await removeFile(t.file); t.status = 'deleted'; }
          else { await this.quarantine.add(t.file, t); t.status = 'quarantined'; }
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
    this.store.addHistory(summary);
    this.store.set({ lastScan: summary });
    this.currentScan = null;
    this.push('scan-done', { summary, threats, suspicious: m.suspicious, cleared: m.cleared || [] });
    if (threats.length) {
      this.addEvent({ level: 'threat', title: `${summary.label}: ${threats.length} threat(s) found`, message: threats.slice(0, 3).map((t) => `${t.name}: ${t.path}`).join('\n'), resolved: unresolved === 0 });
      this.push('notify', { title: 'Threats detected', body: `${summary.label} found ${threats.length} threat(s). ${unresolved ? 'Action required.' : 'All threats were neutralized.'}`, urgent: true });
    } else {
      this.addEvent({ level: 'success', title: `${summary.label} completed`, message: `${summary.scanned.toLocaleString()} items scanned. No threats found.` });
      if (scan.scheduled) this.push('notify', { title: 'Scan complete', body: `${summary.label}: no threats found.` });
    }
  }

  tickScheduler() {
    const sch = this.store.get('schedule');
    if (!sch || !sch.enabled || this.currentScan) return;
    const now = new Date();
    const [h, m] = (sch.time || '12:00').split(':').map(Number);
    const due = new Date(now); due.setHours(h, m, 0, 0);
    if (sch.frequency === 'weekly' && now.getDay() !== Number(sch.day)) return;
    const last = this.store.get('lastScheduled') ? new Date(this.store.get('lastScheduled')) : null;
    if (now >= due && (!last || last < due)) {
      this.store.set({ lastScheduled: now.toISOString() });
      this.startScan({ type: sch.type || 'quick', scheduled: true });
    }
  }

  // ---------------------------------------------------------------- definitions
  async updateDefinitions(manual) {
    this.push('defs-status', { status: 'updating' });
    const r = await definitions.update(this.paths.bundledDefs, this.paths.userDefs).catch((e) => ({ errors: [e.message] }));
    const info = this.reloadDefs();
    this.protection.reloadDefinitions();
    if (r.webUpdated || r.rulesUpdated) this.applyWebProtection();
    this.store.set({ lastDefsUpdate: new Date().toISOString() });
    const ok = !r.errors || r.errors.length < 3;
    this.push('defs-status', { status: ok ? 'done' : 'error', info, result: r });
    if (manual) this.addEvent({ level: ok ? 'success' : 'warn', title: ok ? 'Threat definitions updated' : 'Definitions update failed', message: ok ? `${info.signatures.toLocaleString()} signatures and ${info.rules} rules loaded.` : (r.errors || []).join('\n') });
    return { info, result: r };
  }

  // ---------------------------------------------------------------- settings
  setSettings(patch) {
    const prev = { ...this.store.all() };
    const next = this.store.set(patch);
    if (['realtime', 'ransomwareShield', 'startupGuard', 'processGuard'].some((k) => k in patch)) {
      this.protection.apply();
      for (const k of ['realtime', 'ransomwareShield']) {
        if (k in patch && prev[k] && !patch[k]) this.addEvent({ level: 'warn', title: `${k === 'realtime' ? 'Real-time protection' : 'Ransomware Shield'} turned off`, message: 'Your device is more vulnerable while this is off.' });
      }
    }
    if ('sensitivity' in patch || 'scanArchives' in patch) this.protection.reloadDefinitions();
    if ('webProtection' in patch) this.applyWebProtection();
    if ('ransomwareRemediation' in patch && patch.ransomwareRemediation) this.startVaultBaseline();
    if ('vaultCapGB' in patch) { this.vault.capBytes = Number(patch.vaultCapGB) * 1024 ** 3; this.vault.enforceCap(); }
    this.push('settings', next);
    this.push('status', this.status());
    return next;
  }

  // ---------------------------------------------------------------- RPC surface
  state() {
    const c = this.currentScan;
    return {
      settings: this.store.all(), defs: this.defs, events: this.store.events, history: this.store.history, quarantine: this.quarantine.list(),
      status: this.status(), mode: this.mode, coreVersion: this.o.version,
      scan: c ? { label: c.job.label, stats: c.stats, threats: c.threats, paused: c.paused } : null,
      rtStats: this.protection.stats, web: this.web, vault: this.vault.stats(),
    };
  }

  async threatAction({ action, threat }) {
    try {
      if (action === 'quarantine') await this.quarantine.add(threat.file, { name: threat.name || 'Suspicious', severity: threat.severity || 'low' });
      else if (action === 'delete') await removeFile(threat.file);
      else if (action === 'exclude') { const ex = new Set(this.store.get('exclusions')); ex.add(threat.file); this.setSettings({ exclusions: [...ex] }); }
      else if (action === 'kill' && threat.pid) { if (system.isCriticalProcess(null, threat.pid)) throw new Error('Protected system process'); await system.killProcess(threat.pid); }
      return { ok: true, status: { quarantine: 'quarantined', delete: 'deleted', exclude: 'excluded', ignore: 'ignored', kill: 'process terminated' }[action] };
    } catch (e) { return { ok: false, error: e.code === 'ENOENT' ? 'File no longer exists' : e.message }; }
  }

  async call(method, args) {
    const s = this.store;
    switch (method) {
      case 'state': return this.state();
      case 'settings:set': return this.setSettings(args || {});
      case 'scan:start': return this.startScan(args || {});
      case 'scan:pause': return this.pauseScan();
      case 'scan:stop': return this.stopScan();
      case 'threat:action': return this.threatAction(args || {});
      case 'quarantine:list': return this.quarantine.list();
      case 'quarantine:restore': { const r = await this.quarantine.restore(args); this.addEvent({ level: 'info', title: 'File restored from quarantine', message: r.restoredTo }); return this.quarantine.list(); }
      case 'quarantine:delete': await this.quarantine.remove(args); return this.quarantine.list();
      case 'events:read': s.markEventsRead(); return s.events;
      case 'events:clear': s.clearEvents(); this.push('status', this.status()); return [];
      case 'events:resolve': s.events.forEach((e) => { e.resolved = true; }); s.markEventsRead(); this.push('status', this.status()); return s.events;
      case 'defs:update': return this.updateDefinitions(true);
      case 'vault:list': return { stats: this.vault.stats(), files: this.vault.list() };
      case 'vault:restore': { const to = await this.vault.restore(args.path, args.hash); this.addEvent({ level: 'info', title: 'File restored from Safe Files', message: to }); return to; }
      case 'web:status': return this.web;
      default: throw new Error(`Unknown method ${method}`);
    }
  }
}

module.exports = { Core };
