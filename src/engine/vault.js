'use strict';
// Ransomware remediation vault ("Safe Files").
// Keeps versioned, de-duplicated backups of documents in protected folders. Files are backed
// up only after they were verified NOT to be encrypted, so the vault never stores ransomware
// output. After a ransomware detection, encrypted files are restored from their last clean copy.
// In service mode the vault lives in a SYSTEM-only folder that user-level malware cannot touch.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DOC_EXT = new Set(['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.odt', '.ods', '.odp', '.rtf', '.txt', '.csv', '.md',
  '.jpg', '.jpeg', '.png', '.gif', '.heic', '.psd', '.ai', '.svg', '.mp3', '.wav', '.flac', '.mp4', '.mov', '.zip', '.7z', '.pst', '.one', '.accdb', '.sql', '.json', '.xml', '.dwg']);
const VERSIONS = 3;

class Vault {
  constructor(dir, { capBytes = 5 * 1024 ** 3, maxFile = 100 * 1024 ** 2 } = {}) {
    this.dir = dir;
    this.blobs = path.join(dir, 'blobs');
    this.indexFile = path.join(dir, 'index.json');
    this.capBytes = capBytes;
    this.maxFile = maxFile;
    fs.mkdirSync(this.blobs, { recursive: true });
    try { this.index = JSON.parse(fs.readFileSync(this.indexFile, 'utf8')); } catch (_) { this.index = { files: {} }; }
    this.dirty = false;
    this.queue = Promise.resolve();
    setInterval(() => this.flush(), 15000).unref();
  }

  static eligible(p) { return DOC_EXT.has(path.extname(p).toLowerCase()); }

  key(p) { return process.platform === 'win32' ? p.toLowerCase() : p; }

  flush() { if (this.dirty) { fs.writeFileSync(this.indexFile, JSON.stringify(this.index)); this.dirty = false; } }

  blobPath(hash) { return path.join(this.blobs, hash.slice(0, 2), hash); }

  stats() {
    const blobs = new Map();
    let files = 0;
    for (const e of Object.values(this.index.files)) { files++; for (const v of e.versions) blobs.set(v.hash, v.size); }
    return { files, bytes: [...blobs.values()].reduce((a, b) => a + b, 0), capBytes: this.capBytes };
  }

  // Serialised so concurrent events never race on the index.
  backup(p) { this.queue = this.queue.then(() => this._backup(p)).catch(() => {}); return this.queue; }

  async _backup(p) {
    if (!Vault.eligible(p)) return;
    const st = await fs.promises.stat(p).catch(() => null);
    if (!st || !st.isFile() || st.size === 0 || st.size > this.maxFile) return;
    const k = this.key(p);
    const entry = this.index.files[k] || { path: p, versions: [] };
    const last = entry.versions[0];
    if (last && last.mtime === st.mtimeMs && last.size === st.size) return;
    const data = await fs.promises.readFile(p);
    const hash = crypto.createHash('sha256').update(data).digest('hex');
    if (last && last.hash === hash) return;
    const bp = this.blobPath(hash);
    if (!fs.existsSync(bp)) {
      await fs.promises.mkdir(path.dirname(bp), { recursive: true });
      await fs.promises.writeFile(bp, data);
    }
    entry.path = p;
    entry.versions.unshift({ hash, size: st.size, mtime: st.mtimeMs, date: new Date().toISOString() });
    entry.versions = entry.versions.slice(0, VERSIONS);
    this.index.files[k] = entry;
    this.dirty = true;
    this.enforceCap();
  }

  enforceCap() {
    let { bytes } = this.stats();
    if (bytes <= this.capBytes) return;
    // Drop the oldest versions first until under the cap, then garbage-collect blobs.
    const all = [];
    for (const [k, e] of Object.entries(this.index.files)) e.versions.forEach((v, i) => all.push({ k, i, v }));
    all.sort((a, b) => (a.v.date < b.v.date ? -1 : 1));
    for (const x of all) {
      if (bytes <= this.capBytes * 0.9) break;
      const e = this.index.files[x.k];
      if (!e) continue;
      e.versions = e.versions.filter((v) => v !== x.v);
      if (!e.versions.length) delete this.index.files[x.k];
      bytes -= x.v.size;
    }
    this.gc();
  }

  gc() {
    const live = new Set();
    for (const e of Object.values(this.index.files)) for (const v of e.versions) live.add(v.hash);
    for (const d of fs.readdirSync(this.blobs)) {
      for (const f of fs.readdirSync(path.join(this.blobs, d))) if (!live.has(f)) fs.rmSync(path.join(this.blobs, d, f), { force: true });
    }
    this.dirty = true;
  }

  // Background sweep so documents that never change are protected too.
  async baseline(dirs, isEncrypted) {
    const stack = [...dirs];
    while (stack.length) {
      const d = stack.pop();
      let entries;
      try { entries = await fs.promises.readdir(d, { withFileTypes: true }); } catch (_) { continue; }
      for (const e of entries) {
        const f = path.join(d, e.name);
        if (e.isDirectory() && !/^(node_modules|\.git|AppData)$/i.test(e.name)) stack.push(f);
        else if (e.isFile() && Vault.eligible(f) && !(await isEncrypted(f))) { await this.backup(f); await new Promise((r) => setTimeout(r, 5)); }
      }
    }
    this.flush();
  }

  // Map an encrypted file to the original it replaced: "report.docx.locked" -> "report.docx".
  originalFor(p) {
    if (this.index.files[this.key(p)]) return p;
    const stripped = p.slice(0, -path.extname(p).length);
    if (Vault.eligible(stripped) && this.index.files[this.key(stripped)]) return stripped;
    return null;
  }

  async restoreEncrypted(files, isEncrypted) {
    await this.queue;
    const restored = []; const failed = [];
    for (const f of files) {
      const orig = this.originalFor(f);
      if (!orig) { failed.push(f); continue; }
      if (fs.existsSync(f) && !(await isEncrypted(f))) continue; // no longer encrypted: leave it
      const v = this.index.files[this.key(orig)].versions[0];
      try {
        await fs.promises.writeFile(orig, await fs.promises.readFile(this.blobPath(v.hash)));
        if (orig !== f) await fs.promises.unlink(f).catch(() => {});
        restored.push(orig);
      } catch (_) { failed.push(f); }
    }
    return { restored, failed };
  }

  list(limit = 500) {
    return Object.values(this.index.files).slice(-limit).reverse().map((e) => ({ path: e.path, versions: e.versions.map((v) => ({ date: v.date, size: v.size, hash: v.hash })) }));
  }

  async restore(p, hash) {
    const e = this.index.files[this.key(p)];
    const v = e && (e.versions.find((x) => x.hash === hash) || e.versions[0]);
    if (!v) throw new Error('No backup for this file');
    let target = e.path;
    if (fs.existsSync(target)) target = target.replace(/(\.[^.\\/]+)?$/, (m) => ` (restored)${m}`);
    await fs.promises.mkdir(path.dirname(target), { recursive: true });
    await fs.promises.writeFile(target, await fs.promises.readFile(this.blobPath(v.hash)));
    return target;
  }
}

module.exports = { Vault };
