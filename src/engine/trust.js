'use strict';
// Trust layer: the last line of defence against false positives.
// Before Moth Defender acts on a detection, it is vetted here:
//   1. Valid Authenticode signature (Windows)  -> cleared (except curated confirmed malware hashes)
//   2. Known-good hash (CIRCL hashlookup / NIST NSRL database of legitimate software) -> cleared
// Heuristic "suspicious" items are vetted the same way to keep the report free of noise.
const https = require('https');
const fs = require('fs');
const system = require('./system');

const sigCache = new Map(); // "path|size|mtime" -> { valid, signer }
const goodCache = new Map(); // sha256 -> true|false

function sigKey(p) {
  try { const st = fs.statSync(p); return `${p}|${st.size}|${st.mtimeMs}`; } catch (_) { return null; }
}

async function signatures(files) {
  const out = {};
  const todo = [];
  for (const f of new Set(files)) {
    const k = sigKey(f);
    if (!k) continue;
    if (sigCache.has(k)) out[f] = sigCache.get(k); else todo.push(f);
  }
  for (let i = 0; i < todo.length; i += 100) {
    const batch = todo.slice(i, i + 100);
    const res = await system.verifySignatures(batch).catch(() => ({}));
    for (const f of batch) {
      const r = res[f];
      const v = { valid: !!r && r.status === 'Valid', signer: r ? (r.signer.match(/CN=("[^"]+"|[^,]+)/) || [])[1] || '' : '' };
      const k = sigKey(f);
      if (k) sigCache.set(k, v);
      out[f] = v;
    }
  }
  return out;
}

function lookup(hash) {
  return new Promise((resolve) => {
    const req = https.get(`https://hashlookup.circl.lu/lookup/sha256/${hash}`, { headers: { 'User-Agent': 'MothDefender', Accept: 'application/json' }, timeout: 6000 }, (res) => {
      res.resume();
      resolve(res.statusCode === 200 ? true : res.statusCode === 404 ? false : null);
    });
    req.on('timeout', () => { req.destroy(); resolve(null); });
    req.on('error', () => resolve(null));
  });
}

async function knownGood(hashes) {
  const out = {};
  const todo = [...new Set(hashes.filter((h) => /^[0-9a-f]{64}$/.test(h || '')))];
  const queue = todo.filter((h) => { if (goodCache.has(h)) { out[h] = goodCache.get(h); return false; } return true; });
  const worker = async () => {
    while (queue.length) {
      const h = queue.shift();
      const r = await lookup(h);
      if (r !== null) goodCache.set(h, r);
      out[h] = r === true;
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, queue.length) }, worker));
  return out;
}

const isOuterFile = (t) => t.file && !String(t.path || '').includes(' > ');

/**
 * Vet detections. Returns { threats, suspicious, cleared: [{ path, name, reason }] }.
 * options.cloud: allow known-good hash lookups (hash only, never file contents).
 */
async function adjudicate({ threats = [], suspicious = [] }, options = {}) {
  const cleared = [];
  const vettable = (t) => t.confidence !== 'confirmed' && t.category !== 'test';

  const sigFiles = [...threats.filter((t) => vettable(t) && isOuterFile(t)), ...suspicious.filter(isOuterFile)].map((t) => t.file);
  const sigs = system.isWin && sigFiles.length ? await signatures(sigFiles) : {};

  const needLookup = [...threats.filter(vettable), ...suspicious]
    .filter((t) => !(isOuterFile(t) && sigs[t.file] && sigs[t.file].valid))
    .map((t) => t.sha256);
  const good = options.cloud !== false && needLookup.length ? await knownGood(needLookup) : {};

  const verdict = (t) => {
    if (isOuterFile(t) && sigs[t.file] && sigs[t.file].valid) return `Valid digital signature${sigs[t.file].signer ? ` (${sigs[t.file].signer})` : ''}`;
    if (t.sha256 && good[t.sha256]) return 'Known legitimate software (NSRL hash database)';
    return null;
  };

  const keptThreats = threats.filter((t) => {
    if (!vettable(t)) return true;
    const reason = verdict(t);
    if (reason) { cleared.push({ path: t.path, name: t.name, reason }); return false; }
    return true;
  });
  const keptSuspicious = suspicious.filter((s) => !verdict(s));
  return { threats: keptThreats, suspicious: keptSuspicious, cleared };
}

module.exports = { adjudicate, signatures, knownGood };
