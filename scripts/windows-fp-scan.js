'use strict';
// CI false-positive gate (Windows): scans the operating system and installed software with the
// real engine, including Authenticode verification and the known-good hash check. Every file on a
// clean CI machine is legitimate, so ANY remaining threat is a false positive and fails the build.
const path = require('path');
const { Worker } = require('worker_threads');

const BUDGET_MIN = Number(process.env.FP_SCAN_MINUTES || 30);
const roots = process.argv.slice(2).length ? process.argv.slice(2) : [
  'C:\\Windows\\System32', 'C:\\Windows\\SysWOW64', 'C:\\Program Files', 'C:\\Program Files (x86)',
];

const job = {
  type: 'custom', label: 'CI false-positive scan', roots, smart: true, includeProcesses: true, includeAutoruns: true,
  settings: { sensitivity: 'normal', scanArchives: true }, exclusions: [], cloudCheck: true,
  bundledDefs: path.join(__dirname, '..', 'definitions'), userDefs: path.join(__dirname, '..', '.ci-defs'), skipPrefix: null,
};

const raw = [];
const worker = new Worker(path.join(__dirname, '..', 'src', 'engine', 'scan-worker.js'), { workerData: job });
const timer = setTimeout(() => { console.log(`Time budget of ${BUDGET_MIN} min reached; finishing with what was scanned.`); worker.postMessage('stop'); }, BUDGET_MIN * 60000);
let last = 0;
worker.on('message', (m) => {
  if (m.type === 'threat') raw.push(m.threat);
  if (m.type === 'progress' && Date.now() - last > 60000) { last = Date.now(); console.log(`  ${m.stats.phase}: ${m.stats.scanned} scanned, ${raw.length} raw hits`); }
  if (m.type === 'error') { console.error('Scan error:', m.error); process.exit(1); }
  if (m.type !== 'done') return;
  clearTimeout(timer);
  console.log(`\nScanned ${m.stats.scanned} files (${(m.stats.bytes / 1e9).toFixed(1)} GB) in ${Math.round(m.stats.elapsed / 1000)}s.`);
  console.log(`Raw engine hits before the trust layer: ${raw.length}`);
  for (const t of raw.slice(0, 50)) console.log(`  raw: ${t.name}  ${t.path}`);
  console.log(`Cleared by trust layer: ${m.cleared.length}`);
  for (const c of m.cleared.slice(0, 50)) console.log(`  cleared: ${c.name}  ${c.path}  (${c.reason})`);
  console.log(`Suspicious (report-only): ${m.suspicious.length}`);
  for (const s of m.suspicious.slice(0, 30)) console.log(`  suspicious: ${s.name}  ${s.path}  [${s.details.slice(0, 3).join('; ')}]`);
  if (m.threats.length) {
    console.log(`\nFALSE POSITIVES: ${m.threats.length}`);
    for (const t of m.threats) console.log(`  FALSE+ ${t.name}  ${t.path}  [${(t.details || []).join('; ')}]  sha256=${t.sha256}`);
    process.exit(1);
  }
  console.log('\nPASSED: 0 false positives on a clean Windows installation.');
  process.exit(0);
});
