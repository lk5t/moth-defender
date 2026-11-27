'use strict';
// Web protection: blocks connections to known malware-distribution hosts through a managed
// section of the Windows hosts file (requires the SYSTEM service).
// FALSE-POSITIVE POLICY: the host list is built server-side from abuse.ch URLhaus and excludes
// every domain in the Tranco top-sites list (so shared/legitimate hosting such as github.com or
// discord's CDN is never blocked), plus anything in definitions/allowlist.json "hosts".
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { execFile } = require('child_process');

const BEGIN = '# >>> Moth Defender web protection (managed automatically, do not edit) >>>';
const END = '# <<< Moth Defender web protection <<<';
const MAX_HOSTS = 25000;

function hostsPath() { return path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts'); }

function loadList(bundledDir, userDir, allowHosts = []) {
  const allow = new Set(allowHosts.map((h) => h.toLowerCase()));
  const allowed = (h) => { for (let d = h; d.includes('.'); d = d.slice(d.indexOf('.') + 1)) if (allow.has(d)) return true; return false; };
  for (const dir of [userDir, bundledDir]) {
    try {
      const txt = zlib.gunzipSync(fs.readFileSync(path.join(dir, 'web-hosts.txt.gz'))).toString('utf8');
      return txt.split('\n').map((l) => l.split(',')[0].trim().toLowerCase()).filter((h) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(h) && !allowed(h)).slice(0, MAX_HOSTS);
    } catch (_) { /* try next */ }
  }
  return [];
}

function stripBlock(text) {
  const a = text.indexOf(BEGIN);
  const b = text.indexOf(END);
  if (a === -1 || b === -1 || b < a) return text;
  return (text.slice(0, a) + text.slice(b + END.length)).replace(/\n{3,}/g, '\n\n');
}

function apply(hosts) {
  if (process.platform !== 'win32') return { ok: false, reason: 'Windows only', count: 0 };
  const file = hostsPath();
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch (_) { /* missing hosts file */ }
  const base = stripBlock(text).replace(/\s+$/, '');
  const block = hosts.length ? `\r\n\r\n${BEGIN}\r\n${hosts.map((h) => `0.0.0.0 ${h}`).join('\r\n')}\r\n${END}\r\n` : '\r\n';
  try {
    fs.writeFileSync(file, base + block);
    execFile('ipconfig.exe', ['/flushdns'], { windowsHide: true }, () => {});
    return { ok: true, count: hosts.length };
  } catch (e) {
    return { ok: false, reason: e.code === 'EPERM' || e.code === 'EACCES' ? 'Requires the Moth Defender service (administrator)' : e.message, count: 0 };
  }
}

function remove() { return apply([]); }

module.exports = { loadList, apply, remove, BEGIN, END, stripBlock };
