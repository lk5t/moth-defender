'use strict';
// Server-side web-protection feed builder (runs in GitHub Actions on a schedule).
// Pulls malware-distribution URLs from abuse.ch URLhaus (ABUSECH_AUTH_KEY secret) and keeps
// only hosts that are SAFE TO BLOCK ENTIRELY:
//   - not an IP address (hosts files block names only)
//   - neither the host nor its registrable domain is in the Tranco top-100k popular sites
//     (shared hosting such as github.com, discord CDN, google drive is never blocked)
//   - not in definitions/allowlist.json "hosts"
// Hosts not reported again within 30 days expire.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const zip = require('../src/engine/zip');

const KEY = process.env.ABUSECH_AUTH_KEY;
const DIR = path.join(__dirname, '..', 'definitions');
const FEED = path.join(DIR, 'web-hosts.txt.gz');
const META = path.join(DIR, 'web-meta.json');
const TTL_DAYS = 30;
const TOP_N = 100000;
const MULTI_TLD = /\.(co|com|net|org|gov|edu|ac|or|ne|go)\.[a-z]{2}$/;

const registrable = (h) => { const p = h.split('.'); return p.slice(MULTI_TLD.test(h) ? -3 : -2).join('.'); };

async function popularDomains() {
  const res = await fetch('https://tranco-list.eu/top-1m.csv.zip');
  if (!res.ok) throw new Error(`Tranco download failed: HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const entry = zip.listEntries(buf).find((e) => e.name.endsWith('.csv'));
  const csv = zip.readEntry(buf, entry).toString('utf8');
  const set = new Set();
  for (const line of csv.split('\n')) {
    const d = line.split(',')[1];
    if (d) set.add(d.trim().toLowerCase());
    if (set.size >= TOP_N) break;
  }
  if (set.size < TOP_N / 2) throw new Error('Tranco list looks incomplete; refusing to build feed without the safety filter');
  return set;
}

function filterHosts(candidates, popular, allow) {
  const ok = [];
  for (const raw of candidates) {
    const h = raw.toLowerCase().replace(/\.$/, '');
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(h)) continue; // IPs and junk
    const reg = registrable(h);
    if (popular.has(h) || popular.has(reg) || allow.has(h) || allow.has(reg)) continue;
    ok.push(h);
  }
  return ok;
}

(async () => {
  if (!KEY) { console.log('ABUSECH_AUTH_KEY not set; skipping web feed update.'); return; }
  const res = await fetch('https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/', { headers: { 'Auth-Key': KEY, 'User-Agent': 'MothDefender-FeedBuilder' } });
  if (!res.ok) throw new Error(`URLhaus API failed: HTTP ${res.status}`);
  const data = await res.json();
  const urls = (data.urls || []).filter((u) => u.url_status === 'online' && u.threat === 'malware_download');
  const popular = await popularDomains();
  const allowJson = JSON.parse(fs.readFileSync(path.join(DIR, 'allowlist.json'), 'utf8'));
  const allow = new Set((allowJson.hosts || []).map((h) => h.toLowerCase()));
  const fresh = filterHosts(urls.map((u) => u.host), popular, allow);

  const state = new Map();
  try { for (const l of zlib.gunzipSync(fs.readFileSync(FEED)).toString('utf8').split('\n')) { const [h, d] = l.split(','); if (h) state.set(h, d); } } catch (_) { /* first run */ }
  const today = new Date().toISOString().slice(0, 10);
  for (const h of fresh) state.set(h, today);
  const cutoff = new Date(Date.now() - TTL_DAYS * 86400000).toISOString().slice(0, 10);
  // Re-apply the safety filters to existing entries too (popular list and allowlist change over time).
  const keep = new Set(filterHosts([...state.keys()], popular, allow));
  const lines = [...state.entries()].filter(([h, d]) => keep.has(h) && d >= cutoff).map(([h, d]) => `${h},${d}`);

  fs.writeFileSync(FEED, zlib.gzipSync(lines.join('\n'), { level: 9 }));
  fs.writeFileSync(META, JSON.stringify({ updated: new Date().toISOString(), count: lines.length }, null, 2) + '\n');
  console.log(`Web feed: ${lines.length} hosts (${fresh.length} from this run, ${urls.length} online URLs considered).`);
})().catch((e) => { console.error(e.message); process.exit(1); });

module.exports = { filterHosts, registrable };
