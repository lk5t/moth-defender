'use strict';
// Threat definition storage: bundled definitions + downloaded updates + accumulated cloud hash feed.
const fs = require('fs');
const path = require('path');
const https = require('https');
const zlib = require('zlib');
const rules = require('./rules');

const REPO_RAW = 'https://raw.githubusercontent.com/lk5t/moth-defender/main/definitions';

function readJSON(p, fallback) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (_) { return fallback; }
}

function pickDir(bundledDir, userDir) {
  const b = readJSON(path.join(bundledDir, 'version.json'), { version: 0 });
  const u = readJSON(path.join(userDir, 'version.json'), { version: 0 });
  return u.version > b.version && fs.existsSync(path.join(userDir, 'rules.json')) ? userDir : bundledDir;
}

function load(bundledDir, userDir) {
  const dir = pickDir(bundledDir, userDir);
  const version = readJSON(path.join(dir, 'version.json'), { version: 0, date: null });
  const sigs = readJSON(path.join(dir, 'signatures.json'), { hashes: {} });
  const ruleList = readJSON(path.join(dir, 'rules.json'), { rules: [] });
  const allow = readJSON(path.join(dir, 'allowlist.json'), {});
  const allowHashes = new Set(Object.keys(allow.hashes || {}).map((h) => h.toLowerCase()));
  const disabled = new Set(allow.disabledRules || []);
  const activeRules = (ruleList.rules || []).filter((r) => !disabled.has(r.name));
  const hashes = new Map(Object.entries(sigs.hashes || {}).map(([h, n]) => [h.toLowerCase(), n]));

  // Threat-intel feed (hash,family per line), shipped gzipped; the newest copy wins.
  let feedCount = 0;
  for (const f of [path.join(userDir, 'feed.txt.gz'), path.join(bundledDir, 'feed.txt.gz')]) {
    let text;
    try { text = zlib.gunzipSync(fs.readFileSync(f)).toString('utf8'); } catch (_) { continue; }
    for (const line of text.split('\n')) {
      const [hRaw, fam] = line.trim().split(',');
      const h = (hRaw || '').toLowerCase();
      if (h.length === 64 && !hashes.has(h)) { hashes.set(h, fam ? `Gen:Moth.${fam}` : 'Gen:Moth.Cloud.Malware'); feedCount++; }
    }
    break;
  }

  return {
    version: version.version,
    date: version.date,
    hashes,
    compiledRules: rules.compile(activeRules),
    ruleCount: activeRules.length,
    allowHashes,
    allowHosts: allow.hosts || [],
    signatureCount: hashes.size,
    feedCount,
  };
}

function get(url, { maxBytes = 64 * 1024 * 1024, timeout = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': 'MothDefender-Updater' }, timeout }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolve(get(new URL(res.headers.location, url).toString(), { maxBytes, timeout }));
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode} for ${url}`)); }
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > maxBytes) { req.destroy(new Error('Response too large')); } else chunks.push(c); });
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', reject);
  });
}

async function update(bundledDir, userDir) {
  fs.mkdirSync(userDir, { recursive: true });
  const result = { rulesUpdated: false, feedAdded: 0, errors: [] };

  // 1) Moth definitions (rules + curated signatures) from the project repository.
  try {
    const remoteVer = JSON.parse((await get(`${REPO_RAW}/version.json`)).toString('utf8'));
    const current = readJSON(path.join(pickDir(bundledDir, userDir), 'version.json'), { version: 0 });
    if (remoteVer.version > current.version) {
      const [r, s, a] = await Promise.all([get(`${REPO_RAW}/rules.json`), get(`${REPO_RAW}/signatures.json`), get(`${REPO_RAW}/allowlist.json`)]);
      const parsedRules = JSON.parse(r.toString('utf8'));
      JSON.parse(s.toString('utf8'));
      JSON.parse(a.toString('utf8'));
      rules.compile(parsedRules.rules); // validate
      fs.writeFileSync(path.join(userDir, 'rules.json'), r);
      fs.writeFileSync(path.join(userDir, 'signatures.json'), s);
      fs.writeFileSync(path.join(userDir, 'allowlist.json'), a);
      fs.writeFileSync(path.join(userDir, 'version.json'), JSON.stringify(remoteVer));
      result.rulesUpdated = true;
    }
  } catch (e) { result.errors.push('Moth definitions: ' + e.message); }

  // 2) Threat-intel hash feed (built server-side from abuse.ch MalwareBazaar by the Threat feed workflow).
  try {
    const meta = JSON.parse((await get(`${REPO_RAW}/feed-meta.json`)).toString('utf8'));
    const local = readJSON(path.join(userDir, 'feed-meta.json'), { updated: null, count: 0 });
    if (meta.updated && meta.updated !== local.updated) {
      const gz = await get(`${REPO_RAW}/feed.txt.gz`);
      const lines = zlib.gunzipSync(gz).toString('utf8').split('\n').length;
      fs.writeFileSync(path.join(userDir, 'feed.txt.gz'), gz);
      fs.writeFileSync(path.join(userDir, 'feed-meta.json'), JSON.stringify(meta));
      result.feedAdded = Math.max(0, lines - (local.count || 0));
    }
  } catch (e) { result.errors.push('Threat feed: ' + e.message); }

  // 3) Web protection host list (built server-side from abuse.ch URLhaus by the Threat feed workflow).
  try {
    const meta = JSON.parse((await get(`${REPO_RAW}/web-meta.json`)).toString('utf8'));
    const local = readJSON(path.join(userDir, 'web-meta.json'), { updated: null });
    if (meta.updated && meta.updated !== local.updated) {
      const gz = await get(`${REPO_RAW}/web-hosts.txt.gz`);
      zlib.gunzipSync(gz);
      fs.writeFileSync(path.join(userDir, 'web-hosts.txt.gz'), gz);
      fs.writeFileSync(path.join(userDir, 'web-meta.json'), JSON.stringify(meta));
      result.webUpdated = true;
    }
  } catch (e) { result.errors.push('Web feed: ' + e.message); }

  return result;
}

module.exports = { load, update, get };
