'use strict';
// Moth scan core: multi-layer detection for a single file.
//   Layer 1: SHA-256 signatures: curated list (confirmed) + threat-intel feed (intel)
//   Layer 2: Moth pattern rules (multi-indicator, YARA-style)
//   Layer 3: Static heuristics, REPORT-ONLY ("suspicious") except decisive disguise tricks
//   Layer 4: Recursive archive / Office container unpacking
//
// False-positive policy: a "threat" (which may be acted on automatically) needs conclusive
// evidence. Anything weaker is returned as "suspicious" and is never removed automatically.
// Threats are further vetted by trust.js (digital signatures, known-good hash lookups).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { parsePE } = require('./pe');
const zip = require('./zip');
const rules = require('./rules');
const heur = require('./heuristics');

const CONTENT_LIMIT = 32 * 1024 * 1024;
const HASH_LIMIT = 768 * 1024 * 1024;
// EICAR test string, assembled at runtime so this source file is not itself an EICAR match.
const EICAR = ['X5O!P%@AP[4\\PZX54(P^)7CC)7}$', 'EICAR-STANDARD-ANTIVIRUS', '-TEST-FILE!$H+H*'].join('');

// Minimum heuristic score for an item to be listed as "suspicious" (never auto-actioned).
const SUSPICIOUS_AT = { low: 85, normal: 60, aggressive: 40 };

const SMART_EXT = new Set([
  '.exe', '.dll', '.sys', '.scr', '.com', '.pif', '.cpl', '.ocx', '.drv', '.efi', '.msi', '.msp', '.mst', '.appx', '.msix',
  '.bat', '.cmd', '.ps1', '.psm1', '.psd1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.lnk', '.url', '.scf', '.inf', '.reg',
  '.jar', '.zip', '.docm', '.xlsm', '.pptm', '.dotm', '.xlam', '.doc', '.xls', '.ppt', '.docx', '.xlsx', '.pptx', '.rtf', '.pdf',
  '.iso', '.img', '.vhd', '.one', '.chm', '.xll', '.application', '.gadget', '.msc', '.py', '.pyw', '.sh', '.elf', '.bin', '.tmp', '.dat', '',
]);
const SCRIPT_EXT = new Set(['.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.sh', '.py', '.pyw', '.reg', '.inf', '.url', '.scf', '.html', '.htm', '.svg']);
const OFFICE_EXT = new Set(['.docm', '.xlsm', '.pptm', '.dotm', '.xlam', '.doc', '.xls', '.ppt', '.docx', '.xlsx', '.pptx', '.rtf', '.one']);

function detectKind(buf, ext) {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return 'pe';
  if (buf.length >= 6 && buf.readUInt32LE(0) === 0x0000004c && buf[4] === 0x01 && buf[5] === 0x14) return 'lnk';
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0xd0cf11e0) return 'office';
  if (buf.length >= 5 && buf.toString('latin1', 0, 5) === '{\\rtf') return 'office';
  if (buf.length >= 4 && buf.toString('latin1', 0, 4) === '%PDF') return 'pdf';
  if (zip.isZip(buf)) return OFFICE_EXT.has(ext) ? 'office' : 'archive';
  if (buf.length >= 4 && buf.readUInt32BE(0) === 0x7f454c46) return 'elf';
  if (SCRIPT_EXT.has(ext) || (buf.length > 2 && buf[0] === 0x23 && buf[1] === 0x21)) return 'script';
  return 'data';
}

function toText(buf) {
  // Fold UTF-16LE content into a JS string so patterns match either encoding.
  if (buf.length > 3 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[1] === 0 && buf[3] === 0 && buf[0] !== 0))) {
    return Buffer.from(buf).toString('utf16le');
  }
  return buf.toString('latin1');
}

// Official EICAR rule: the file STARTS with the string and is at most 128 bytes, padded only with whitespace.
function isEicar(buf) {
  if (buf.length < EICAR.length || buf.length > 128) return false;
  const s = buf.toString('latin1');
  return s.startsWith(EICAR) && /^[\s\x1a]*$/.test(s.slice(EICAR.length));
}

// Decode `powershell -EncodedCommand <base64>` payloads so they are judged on what they DO,
// not on the fact that they are encoded (plenty of legitimate tools use -EncodedCommand).
const ENC_RE = /-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+["']?([A-Za-z0-9+/]{20,}={0,2})/gi;
function decodeEncodedCommands(text) {
  const decoded = [];
  let m;
  ENC_RE.lastIndex = 0;
  while ((m = ENC_RE.exec(text)) && decoded.length < 8) {
    try {
      const d = Buffer.from(m[1], 'base64').toString('utf16le');
      const printable = d.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, '').length;
      if (d.length > 4 && printable / d.length > 0.9) decoded.push(d);
    } catch (_) { /* not base64 */ }
  }
  return decoded;
}

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const s = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    s.on('data', (d) => h.update(d));
    s.on('end', () => resolve(h.digest('hex')));
    s.on('error', reject);
  });
}

const IP_HOST = /^https?:\/\/(\d{1,3}\.){3}\d{1,3}([:/]|$)|^\\\\(\d{1,3}\.){3}\d{1,3}\\/i;

class Scanner {
  constructor(defs, settings = {}) {
    this.defs = defs;
    this.settings = { sensitivity: 'normal', scanArchives: true, archiveDepth: 3, ...settings };
  }

  shouldScan(filePath, smart) {
    if (!smart) return true;
    return SMART_EXT.has(path.extname(filePath).toLowerCase());
  }

  suspiciousThreshold() { return SUSPICIOUS_AT[this.settings.sensitivity] || SUSPICIOUS_AT.normal; }

  // Analyse an in-memory object (file or archive member).
  // Returns { threats: [...], suspicious: [{ path, score, details }] }
  analyzeBuffer(buf, displayPath, hash, depth = 0) {
    const threats = [];
    const suspicious = [];
    const name = path.basename(displayPath.split(' > ').pop());
    const ext = path.extname(name).toLowerCase();
    const add = (t) => threats.push({ path: displayPath, sha256: hash, ...t });
    // Remote false-positive allowlist overrides every engine.
    if (hash && this.defs.allowHashes && this.defs.allowHashes.has(hash)) return { threats, suspicious };

    if (isEicar(buf)) {
      add({ name: 'EICAR-Test-File (not a virus)', severity: 'low', category: 'test', confidence: 'confirmed', engine: 'Signature', details: ['EICAR anti-malware test file'] });
      return { threats, suspicious };
    }

    const known = this.defs.hashes.get(hash);
    if (known) {
      const intel = known.startsWith('Gen:Moth.');
      const test = /EICAR/i.test(known);
      add({ name: known, severity: test ? 'low' : 'critical', category: test ? 'test' : 'malware', confidence: intel ? 'intel' : 'confirmed', engine: intel ? 'Threat Intel' : 'Signature', details: [intel ? 'SHA-256 listed in the malware threat-intelligence feed' : 'SHA-256 matches known malware'] });
      return { threats, suspicious };
    }

    const kind = detectKind(buf, ext);
    const slice = buf.length > CONTENT_LIMIT ? buf.subarray(0, CONTENT_LIMIT) : buf;
    let text = toText(slice);
    if (kind === 'script' || kind === 'lnk' || kind === 'office') {
      const decoded = decodeEncodedCommands(text);
      if (decoded.length) text += '\n' + decoded.join('\n');
    }

    const ctx = { buf: slice, latin1: text, lower: text.toLowerCase(), kind, name, size: buf.length };
    for (const m of rules.match(this.defs.compiledRules, ctx)) {
      add({ name: m.name, severity: m.severity, category: m.category, confidence: 'high', engine: 'Moth Rules', details: [m.description] });
    }

    let pe = null;
    if (kind === 'pe') { try { pe = parsePE(slice); } catch (_) { pe = null; } }

    if (!threats.length && kind !== 'data') {
      const { score, indicators } = heur.analyze({ filePath: name, buf: slice, text, kind, pe });
      const decisive = indicators.filter((i) => i.decisive);
      if (decisive.length) {
        add({ name: heur.classify(score, indicators, kind), severity: 'high', category: 'heuristic', confidence: 'high', engine: 'Heuristics', score, details: indicators.map((i) => i.label) });
      } else if (score >= this.suspiciousThreshold()) {
        suspicious.push({ path: displayPath, sha256: hash, name: heur.classify(score, indicators, kind), score, details: indicators.map((i) => i.label) });
      }
    }

    // Containers: zip archives and OOXML documents.
    if (this.settings.scanArchives && (kind === 'archive' || kind === 'office') && zip.isZip(buf) && depth < this.settings.archiveDepth) {
      let entries = [];
      try { entries = zip.listEntries(buf); } catch (_) { entries = []; }
      const rels = [];
      for (const e of entries.slice(0, 2000)) {
        if (e.name.endsWith('/')) continue;
        const lname = e.name.toLowerCase();
        if (kind === 'office' && !(lname.endsWith('.bin') || lname.endsWith('.rels') || /\.(exe|dll|js|vbs|ps1|bat|cmd|hta|lnk|scr)$/.test(lname))) continue;
        const data = zip.readEntry(buf, e);
        if (!data) continue;
        if (lname.endsWith('.rels')) { rels.push(data.toString('utf8')); continue; }
        const inner = this.analyzeBuffer(data, `${displayPath} > ${e.name}`, sha256(data), depth + 1);
        threats.push(...inner.threats);
        suspicious.push(...inner.suspicious);
        if (lname.endsWith('vbaproject.bin') && !inner.threats.length) {
          const { score, indicators } = heur.analyze({ filePath: e.name, buf: data, text: toText(data), kind: 'office', pe: null });
          if (score >= this.suspiciousThreshold()) suspicious.push({ path: `${displayPath} > ${e.name}`, name: 'Heur.Moth.Macro', score, details: indicators.map((i) => i.label) });
        }
      }
      const relText = rels.join('\n');
      // Follina: legitimate documents never reference the ms-msdt / search-ms protocol handlers.
      if (/Target="[^"]*(ms-msdt:|search-ms:)/i.test(relText)) {
        add({ name: 'Exploit.CVE-2022-30190.Follina', severity: 'critical', category: 'exploit', confidence: 'high', engine: 'Moth Rules', details: ['Office document abuses the ms-msdt / search-ms protocol handler'] });
      }
      // Remote templates / OLE objects are common in corporate documents (SharePoint templates),
      // so they are only a threat when they point at a raw IP address; otherwise just suspicious.
      for (const m of relText.matchAll(/<Relationship\b[^>]*>/gi)) {
        const rel = m[0];
        if (!/TargetMode="External"/i.test(rel) || !/(attachedTemplate|oleObject|frame)"/i.test(rel)) continue;
        const target = (rel.match(/Target="([^"]+)"/i) || [])[1] || '';
        if (!/^(https?:|\\\\|file:)/i.test(target)) continue;
        const label = /oleObject/i.test(rel) ? 'Remote OLE object' : 'Remote template';
        if (IP_HOST.test(target)) add({ name: 'Exploit.Office.RemoteTemplateInjection', severity: 'high', category: 'exploit', confidence: 'high', engine: 'Moth Rules', details: [`${label} loaded from a raw IP address (${target.slice(0, 80)})`] });
        else suspicious.push({ path: displayPath, name: 'Heur.Moth.RemoteContent', score: 50, details: [`${label} loaded from ${target.slice(0, 100)}`] });
      }
    }

    return { threats, suspicious };
  }

  async scanFile(filePath) {
    const st = await fs.promises.stat(filePath);
    if (!st.isFile()) return null;
    const result = { path: filePath, size: st.size, sha256: null, threats: [], suspicious: [] };
    if (st.size === 0) return result;

    let buf;
    if (st.size <= CONTENT_LIMIT) {
      buf = await fs.promises.readFile(filePath);
      result.sha256 = sha256(buf);
    } else {
      if (st.size <= HASH_LIMIT) result.sha256 = await sha256File(filePath);
      const fh = await fs.promises.open(filePath, 'r');
      try {
        buf = Buffer.alloc(CONTENT_LIMIT);
        const { bytesRead } = await fh.read(buf, 0, CONTENT_LIMIT, 0);
        buf = buf.subarray(0, bytesRead);
      } finally { await fh.close(); }
    }

    const r = this.analyzeBuffer(buf, filePath, result.sha256 || '', 0);
    result.threats = dedupe(r.threats).map((t) => ({ ...t, file: filePath }));
    result.suspicious = r.suspicious.map((s) => ({ ...s, file: filePath }));
    return result;
  }

  // Scan a process / autorun command line (fileless attacks: hidden PowerShell, LOLBins).
  // Only rule matches are threats; heuristic findings are suspicious and never acted on.
  scanCommandLine(cmd, displayPath) {
    const out = { threats: [], suspicious: [] };
    if (!cmd) return out;
    let text = String(cmd);
    const decoded = decodeEncodedCommands(text);
    if (decoded.length) text += '\n' + decoded.join('\n');
    const ctx = { buf: Buffer.from(text, 'latin1'), latin1: text, lower: text.toLowerCase(), kind: 'script', name: '', size: text.length };
    out.threats = rules.match(this.defs.compiledRules, ctx).map((m) => ({ name: m.name, severity: m.severity, category: m.category, confidence: 'high', engine: 'Moth Rules', details: [m.description], path: displayPath }));
    if (!out.threats.length) {
      const { score, indicators } = heur.analyze({ filePath: '', buf: ctx.buf, text, kind: 'script', pe: null });
      if (score >= this.suspiciousThreshold()) out.suspicious.push({ path: displayPath, name: 'Heur.Moth.Fileless', score, details: indicators.map((i) => i.label) });
    }
    return out;
  }
}

function dedupe(threats) {
  const seen = new Set();
  return threats.filter((t) => { const k = t.name + '|' + t.path; if (seen.has(k)) return false; seen.add(k); return true; });
}

module.exports = { Scanner, detectKind, SMART_EXT, EICAR, decodeEncodedCommands };
