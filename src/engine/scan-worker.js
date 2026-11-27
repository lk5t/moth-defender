'use strict';
// Background scan thread. Receives a scan job, streams progress and detections back.
const { parentPort, workerData } = require('worker_threads');
const fs = require('fs');
const path = require('path');
const { Scanner } = require('./scanner');
const definitions = require('./definitions');
const system = require('./system');
const trust = require('./trust');

const job = workerData;
let paused = false;
let stopped = false;
parentPort.on('message', (m) => {
  if (m === 'pause') paused = true;
  else if (m === 'resume') paused = false;
  else if (m === 'stop') { stopped = true; paused = false; }
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const norm = (p) => (system.isWin ? p.toLowerCase() : p);
const exclusions = (job.exclusions || []).map((e) => norm(path.resolve(e)));
const SKIP_DIRS = new Set(['/proc', '/sys', '/dev', '/run', '/snap'].map(norm));
const isExcluded = (p) => { const n = norm(p); return exclusions.some((e) => n === e || n.startsWith(e + path.sep)); };

async function* walk(root) {
  const stack = [root];
  while (stack.length) {
    if (stopped) return;
    const dir = stack.pop();
    if (SKIP_DIRS.has(norm(dir)) || isExcluded(dir)) continue;
    let handle;
    try { handle = await fs.promises.opendir(dir); } catch (_) { continue; }
    try {
      for await (const ent of handle) {
        const full = path.join(dir, ent.name);
        if (ent.isSymbolicLink()) continue;
        if (ent.isDirectory()) stack.push(full);
        else if (ent.isFile()) yield full;
      }
    } catch (_) { /* access denied mid-iteration */ }
  }
}

async function main() {
  const defs = definitions.load(job.bundledDefs, job.userDefs);
  const scanner = new Scanner(defs, job.settings);
  const stats = { scanned: 0, discovered: 0, skipped: 0, threats: 0, suspicious: 0, bytes: 0, current: '', phase: 'Preparing' };
  const found = [];
  const suspicious = [];
  const started = Date.now();

  const post = () => parentPort.postMessage({ type: 'progress', stats: { ...stats, elapsed: Date.now() - started } });
  const timer = setInterval(post, 200);

  const report = (r) => {
    for (const t of r.threats) { found.push(t); stats.threats++; parentPort.postMessage({ type: 'threat', threat: t }); }
    for (const x of r.suspicious) { suspicious.push(x); stats.suspicious++; }
  };

  const scanOne = async (file) => {
    while (paused) await sleep(150);
    if (stopped) return;
    stats.current = file;
    try {
      const r = await scanner.scanFile(file);
      if (r) { stats.scanned++; stats.bytes += r.size; report(r); }
    } catch (_) { stats.skipped++; }
  };

  // Phase 1: memory — running processes and their command lines.
  if (job.includeProcesses && !stopped) {
    stats.phase = 'Scanning running processes';
    post();
    const procs = await system.listProcesses();
    const exes = new Set();
    for (const p of procs) {
      const c = scanner.scanCommandLine(p.cmd, `Process ${p.name} (PID ${p.pid})`);
      for (const t of c.threats) {
        t.file = null; t.processPath = p.path || null;
        if (!system.isCriticalProcess(p.name, p.pid)) t.pid = p.pid;
        found.push(t); stats.threats++; parentPort.postMessage({ type: 'threat', threat: t });
      }
      suspicious.push(...c.suspicious);
      if (p.path && !isExcluded(p.path)) exes.add(p.path);
    }
    stats.discovered += exes.size;
    for (const exe of exes) { if (stopped) break; await scanOne(exe); }
  }

  // Phase 2: persistence — autorun registry keys & startup folders.
  if (job.includeAutoruns && !stopped) {
    stats.phase = 'Scanning startup items';
    post();
    const autoruns = await system.listAutoruns();
    for (const a of autoruns) {
      const c = scanner.scanCommandLine(a.command, `Autorun: ${a.name}`);
      for (const t of c.threats) {
        t.file = null; t.autorun = a; found.push(t); stats.threats++; parentPort.postMessage({ type: 'threat', threat: t });
      }
      suspicious.push(...c.suspicious);
      if (a.path && fs.existsSync(a.path) && !isExcluded(a.path)) { stats.discovered++; await scanOne(a.path); }
    }
  }

  // Phase 3: file system.
  stats.phase = job.roots.length === 1 ? `Scanning ${job.roots[0]}` : 'Scanning files';
  stats.walking = true;
  const CONCURRENCY = 6;
  const inflight = new Set();
  for (const root of job.roots) {
    if (stopped) break;
    let st; try { st = await fs.promises.stat(root); } catch (_) { continue; }
    const iter = st.isFile() ? (async function* () { yield root; })() : walk(root);
    for await (const file of iter) {
      if (stopped) break;
      if (isExcluded(file) || (job.skipPrefix && norm(file).startsWith(norm(job.skipPrefix)))) continue;
      if (!st.isFile() && !scanner.shouldScan(file, job.smart)) continue;
      stats.discovered++;
      const p = scanOne(file).finally(() => inflight.delete(p));
      inflight.add(p);
      if (inflight.size >= CONCURRENCY) await Promise.race(inflight);
    }
  }
  stats.walking = false;
  await Promise.all(inflight);

  // Phase 4: false-positive elimination. Every non-confirmed detection is checked against
  // digital signatures and the known-good software hash database before it is reported.
  stats.phase = 'Verifying results';
  post();
  const verdict = await trust.adjudicate({ threats: found, suspicious }, { cloud: job.cloudCheck !== false });
  const finalThreats = verdict.threats;
  const cleared = verdict.cleared;

  clearInterval(timer);
  stats.phase = stopped ? 'Stopped' : 'Complete';
  stats.threats = finalThreats.length;
  stats.suspicious = verdict.suspicious.length;
  parentPort.postMessage({ type: 'done', stopped, stats: { ...stats, elapsed: Date.now() - started }, threats: finalThreats, suspicious: verdict.suspicious, cleared });
}

main().catch((e) => parentPort.postMessage({ type: 'error', error: e.message }));
