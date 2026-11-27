'use strict';
const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  realtime: true,
  ransomwareShield: true,
  startupGuard: true,
  processGuard: true,
  scanArchives: true,
  cloudCheck: true,
  ransomwareRemediation: true,
  amsiProtection: true,
  webProtection: true,
  smartScan: true,
  sensitivity: 'normal',
  autoAction: 'quarantine',
  notifications: true,
  launchAtStartup: true,
  minimizeToTray: true,
  autoUpdateApp: true,
  autoUpdateDefs: true,
  schedule: { enabled: true, type: 'quick', frequency: 'daily', time: '12:00', day: 1 },
  exclusions: [],
  lastScan: null,
  lastDefsUpdate: null,
  lastScheduled: null,
};

class Store {
  constructor(dir) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'settings.json');
    this.eventsFile = path.join(dir, 'events.json');
    this.historyFile = path.join(dir, 'history.json');
    let saved = {};
    try { saved = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch (_) { /* first run */ }
    this.data = { ...DEFAULTS, ...saved, schedule: { ...DEFAULTS.schedule, ...(saved.schedule || {}) } };
    this.events = readArr(this.eventsFile);
    this.history = readArr(this.historyFile);
  }
  get(k) { return this.data[k]; }
  all() { return this.data; }
  set(patch) { Object.assign(this.data, patch); this.flush(); return this.data; }
  flush() { fs.writeFileSync(this.file, JSON.stringify(this.data, null, 2)); }
  addEvent(ev) {
    const e = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), date: new Date().toISOString(), read: false, ...ev };
    this.events.unshift(e);
    this.events = this.events.slice(0, 500);
    fs.writeFileSync(this.eventsFile, JSON.stringify(this.events));
    return e;
  }
  markEventsRead() { this.events.forEach((e) => { e.read = true; }); fs.writeFileSync(this.eventsFile, JSON.stringify(this.events)); }
  clearEvents() { this.events = []; fs.writeFileSync(this.eventsFile, '[]'); }
  addHistory(h) {
    this.history.unshift(h);
    this.history = this.history.slice(0, 100);
    fs.writeFileSync(this.historyFile, JSON.stringify(this.history));
  }
}

function readArr(f) { try { const v = JSON.parse(fs.readFileSync(f, 'utf8')); return Array.isArray(v) ? v : []; } catch (_) { return []; } }

module.exports = { Store, DEFAULTS };
