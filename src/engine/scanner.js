'use strict';
// Moth scan core: multi-layer detection for a single file.
//   Layer 1: SHA-256 signature database (curated + cloud feed)
//   Layer 2: Moth pattern rules (YARA-style)
//   Layer 3: Static heuristics (PE structure, APIs, script behaviour, disguise tricks)
//   Layer 4: Recursive archive / Office container unpacking
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { parsePE } = require('./pe');
const zip = require('./zip');
const rules = require('./rules');
const heur = require('./heuristics');

const CONTENT_LIMIT = 32 * 1024 * 1024;
const HASH_LIMIT = 768 * 1024 * 1024;
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

const THRESHOLDS = { low: { threat: 95, warn: 75 }, normal: { threat: 70, warn: 50 }, aggressive: { threat: 50, warn: 35 } };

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
  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x0000004c && buf[4] === 0x01 && buf[5] === 0x14) return 'lnk';
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0xd0cf11e0) return 'office';
  if (buf.length >= 5 && buf.toString('latin1', 0, 5) === '{\\rtf') return 'office';
  if (buf.length >= 4 && buf.toString('latin1', 0, 4) === '%PDF') return 'pdf';
  if (zip.isZip(buf)) return OFFICE_EXT.has(ext) ? 'office' : 'archive';
  if (buf.length >= 4 && buf.readUInt32BE(0) === 0x7f454c46) return 'elf';
  if (SCRIPT_EXT.has(ext) || (buf.length > 2 && buf[0] === 0x23 && buf[1] === 0x21)) return 'script';
  return 'data';
}

function toText(buf) {
  // Fold UTF-16LE scripts into latin1 so patterns match either encoding.
  if (buf.length > 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[1] === 0 && buf[3] === 0 && buf[0] !== 0))) {
    return Buffer.from(buf).toString('utf16le');
  }
  return buf.toString('latin1');
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const s = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    s.on('data', (d) => h.update(d));
    s.on('end', () => resolve(h.digest('hex')));
    s.on('error', reject);
  });
}

class Scanner {
  constructor(defs, settings = {}) {
    this.defs = defs;
    this.settings = { sensitivity: 'normal', scanArchives: true, archiveDepth: 3, ...settings };
  }

  shouldScan(filePath, smart) {
    if (!smart) return true;
    return SMART_EXT.has(path.extname(filePath).toLowerCase());
  }

  // Analyse an in-memory object (file or archive member).
  analyzeBuffer(buf, displayPath, sha256, depth = 0) {
    const threats = [];
    const ext = path.extname(displayPath).toLowerCase();

    const known = this.defs.hashes.get(sha256);
    if (known) {
      const test = /EICAR/i.test(known);
      threats.push({ name: known, severity: test ? 'low' : 'critical', category: test ? 'test' : 'malware', engine: 'Signature', details: [test ? 'EICAR anti-malware test file' : 'SHA-256 matches known malware'], path: displayPath });
      return { threats, suspicious: null };
    }

    const kind = detectKind(buf, ext);
    const slice = buf.length > CONTENT_LIMIT ? buf.subarray(0, CONTENT_LIMIT) : buf;
    const text = toText(slice);

    if (text.includes(EICAR)) {
      threats.push({ name: 'EICAR-Test-File (not a virus)', severity: 'low', category: 'test', engine: 'Signature', details: ['EICAR anti-malware test signature'], path: displayPath });
      return { threats, suspicious: null };
    }

    const ctx = { buf: slice, latin1: text, lower: text.toLowerCase(), kind };
    for (const m of rules.match(this.defs.compiledRules, ctx)) {
      threats.push({ name: m.name, severity: m.severity, category: m.category, engine: 'Moth Rules', details: [m.description || `Matched rule patterns: ${m.matched.join(', ')}`], path: displayPath });
    }

    let pe = null;
    if (kind === 'pe') { try { pe = parsePE(slice); } catch (_) { pe = null; } }

    let suspicious = null;
    if (!threats.length && kind !== 'data') {
      const { score, indicators } = heur.analyze({ filePath: displayPath, buf: slice, text, kind, pe });
      const adjusted = pe && pe.hasSignature ? score - 30 : score;
      const t = THRESHOLDS[this.settings.sensitivity] || THRESHOLDS.normal;
      if (adjusted >= t.threat) {
        threats.push({ name: heur.classify(score, indicators, kind), severity: adjusted >= t.threat + 40 ? 'high' : 'medium', category: 'heuristic', engine: 'Heuristics', score: adjusted, signed: !!(pe && pe.hasSignature), details: indicators.map((i) => i.label), path: displayPath });
      } else if (adjusted >= t.warn) {
        suspicious = { score: adjusted, details: indicators.map((i) => i.label) };
      }
    }

    // Containers: zip archives and OOXML documents.
    if (this.settings.scanArchives && (kind === 'archive' || kind === 'office') && zip.isZip(buf) && depth < this.settings.archiveDepth) {
      let entries = [];
      try { entries = zip.listEntries(buf); } catch (_) { entries = []; }
      const relText = [];
      for (const e of entries.slice(0, 2000)) {
        if (e.name.endsWith('/')) continue;
        const lname = e.name.toLowerCase();
        if (kind === 'office' && !(lname.endsWith('.bin') || lname.endsWith('.rels') || /\.(exe|dll|js|vbs|ps1|bat|cmd|hta|lnk|scr)$/.test(lname))) continue;
        const data = zip.readEntry(buf, e);
        if (!data) continue;
        if (lname.endsWith('.rels')) { relText.push(data.toString('utf8')); continue; }
        const innerHash = crypto.createHash('sha256').update(data).digest('hex');
        const inner = this.analyzeBuffer(data, `${displayPath} > ${e.name}`, innerHash, depth + 1);
        threats.push(...inner.threats);
        if (lname.endsWith('vbaproject.bin') && !inner.threats.length) {
          const vt = toText(data);
          const { score, indicators } = heur.analyze({ filePath: e.name, buf: data, text: vt, kind: 'office', pe: null });
          const t = THRESHOLDS[this.settings.sensitivity] || THRESHOLDS.normal;
          if (score >= t.threat) threats.push({ name: 'Heur.Moth.Macro', severity: 'high', category: 'heuristic', engine: 'Heuristics', score, details: indicators.map((i) => i.label), path: `${displayPath} > ${e.name}` });
        }
      }
      const rels = relText.join('\n');
      if (/ms-msdt:|search-ms:/i.test(rels)) threats.push({ name: 'Exploit.CVE-2022-30190.Follina', severity: 'critical', category: 'exploit', engine: 'Heuristics', details: ['Office document abuses ms-msdt/search-ms protocol handler'], path: displayPath });
      else if (/attachedTemplate[^>]+TargetMode="External"|Target="https?:[^"]+\.(dotm|docm)"/i.test(rels)) threats.push({ name: 'Exploit.Office.TemplateInjection', severity: 'high', category: 'exploit', engine: 'Heuristics', details: ['Document loads a remote macro template'], path: displayPath });
      else if (/oleObject[^>]+Target="https?:/i.test(rels)) threats.push({ name: 'Exploit.Office.RemoteOLE', severity: 'high', category: 'exploit', engine: 'Heuristics', details: ['Document references a remote OLE object'], path: displayPath });
    }

    return { threats, suspicious };
  }

  async scanFile(filePath) {
    const st = await fs.promises.stat(filePath);
    if (!st.isFile()) return null;
    const result = { path: filePath, size: st.size, sha256: null, threats: [], suspicious: null };
    if (st.size === 0) return result;

    let buf;
    if (st.size <= CONTENT_LIMIT) {
      buf = await fs.promises.readFile(filePath);
      result.sha256 = crypto.createHash('sha256').update(buf).digest('hex');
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
    result.threats = dedupe(r.threats);
    result.suspicious = r.suspicious;
    return result;
  }

  // Scan a process command line (fileless attacks: encoded PowerShell, LOLBins).
  scanCommandLine(cmd, displayPath) {
    if (!cmd) return [];
    const text = String(cmd);
    const ctx = { buf: Buffer.from(text, 'latin1'), latin1: text, lower: text.toLowerCase(), kind: 'script' };
    const out = rules.match(this.defs.compiledRules, ctx).map((m) => ({ name: m.name, severity: m.severity, category: m.category, engine: 'Moth Rules', details: [m.description || 'Malicious command line'], path: displayPath }));
    if (!out.length) {
      const { score, indicators } = heur.analyze({ filePath: '', buf: ctx.buf, text, kind: 'script', pe: null });
      const t = THRESHOLDS[this.settings.sensitivity] || THRESHOLDS.normal;
      if (score >= t.threat) out.push({ name: 'Heur.Moth.Fileless', severity: 'high', category: 'heuristic', engine: 'Heuristics', score, details: indicators.map((i) => i.label), path: displayPath });
    }
    return out;
  }
}

function dedupe(threats) {
  const seen = new Set();
  return threats.filter((t) => { const k = t.name + '|' + t.path; if (seen.has(k)) return false; seen.add(k); return true; });
}

module.exports = { Scanner, detectKind, SMART_EXT, EICAR };
