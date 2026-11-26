'use strict';
// Server-side threat feed builder (runs in GitHub Actions on a schedule).
// Pulls recent malware hashes + family names from abuse.ch MalwareBazaar using the
// ABUSECH_AUTH_KEY repository secret, merges them into definitions/feed.txt.gz and
// writes definitions/feed-meta.json. Installed apps download these files.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const KEY = process.env.ABUSECH_AUTH_KEY;
const DIR = path.join(__dirname, '..', 'definitions');
const FEED = path.join(DIR, 'feed.txt.gz');
const META = path.join(DIR, 'feed-meta.json');
const MAX = 200000;

function splitCSV(line) {
  const cells = []; let cur = ''; let q = false;
  for (const ch of line) {
    if (ch === '"') q = !q;
    else if (ch === ',' && !q) { cells.push(cur.trim()); cur = ''; }
    else cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function parseCSV(text) {
  const out = [];
  let cols = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      if (/sha256_hash/.test(line)) cols = line.replace(/^#\s*/, '').split(',').map((c) => c.replace(/"/g, '').trim());
      continue;
    }
    const cells = splitCSV(line);
    const iHash = cols ? cols.indexOf('sha256_hash') : -1;
    const iSig = cols ? cols.indexOf('signature') : -1;
    const hash = (iHash >= 0 ? cells[iHash] : cells.find((c) => /^[0-9a-f]{64}$/i.test(c)) || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) continue;
    const sig = iSig >= 0 ? cells[iSig] : '';
    out.push([hash, sig && sig !== 'n/a' ? sig.replace(/[^\w.\-]/g, '') : '']);
  }
  return out;
}

(async () => {
  if (!KEY) { console.log('ABUSECH_AUTH_KEY not set — skipping feed update.'); return; }
  const res = await fetch(`https://mb-api.abuse.ch/v2/files/exports/${KEY}/recent.csv`, { headers: { 'User-Agent': 'MothDefender-FeedBuilder' } });
  if (!res.ok) throw new Error(`MalwareBazaar export failed: HTTP ${res.status}`);
  const fresh = parseCSV(await res.text());
  if (!fresh.length) throw new Error('No hashes parsed from export');

  const map = new Map();
  try { for (const l of zlib.gunzipSync(fs.readFileSync(FEED)).toString('utf8').split('\n')) { const [h, f] = l.split(','); if (h) map.set(h, f || ''); } } catch (_) { /* first run */ }
  const before = map.size;
  for (const [h, f] of fresh) { map.delete(h); map.set(h, f || map.get(h) || ''); }
  let entries = [...map.entries()];
  if (entries.length > MAX) entries = entries.slice(entries.length - MAX);
  if (entries.length === before && before) { console.log('No new hashes.'); return; }

  fs.writeFileSync(FEED, zlib.gzipSync(entries.map(([h, f]) => `${h},${f}`).join('\n'), { level: 9 }));
  fs.writeFileSync(META, JSON.stringify({ updated: new Date().toISOString(), count: entries.length }, null, 2) + '\n');
  console.log(`Feed: ${entries.length} hashes (+${entries.length - before}).`);
})().catch((e) => { console.error(e.message); process.exit(1); });
