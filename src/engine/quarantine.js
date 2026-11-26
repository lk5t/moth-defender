'use strict';
// Quarantine vault: files are AES-256 encrypted (rendering them inert) and moved into the vault.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class Quarantine {
  constructor(dir) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
    const keyFile = path.join(dir, '.vault.key');
    if (!fs.existsSync(keyFile)) fs.writeFileSync(keyFile, crypto.randomBytes(32));
    this.key = fs.readFileSync(keyFile);
    this.indexFile = path.join(dir, 'index.json');
  }

  list() {
    try { return JSON.parse(fs.readFileSync(this.indexFile, 'utf8')); } catch (_) { return []; }
  }

  save(items) { fs.writeFileSync(this.indexFile, JSON.stringify(items, null, 2)); }

  async add(filePath, threat) {
    const data = await fs.promises.readFile(filePath);
    const id = crypto.randomBytes(8).toString('hex');
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', this.key, iv);
    const enc = Buffer.concat([iv, cipher.update(data), cipher.final()]);
    await fs.promises.writeFile(path.join(this.dir, id + '.moth'), enc);
    await removeFile(filePath);
    const item = { id, originalPath: filePath, threat: threat.name, severity: threat.severity, size: data.length, sha256: crypto.createHash('sha256').update(data).digest('hex'), date: new Date().toISOString() };
    const items = this.list(); items.unshift(item); this.save(items);
    return item;
  }

  async restore(id) {
    const items = this.list();
    const item = items.find((i) => i.id === id);
    if (!item) throw new Error('Item not found');
    const enc = await fs.promises.readFile(path.join(this.dir, id + '.moth'));
    const decipher = crypto.createDecipheriv('aes-256-cbc', this.key, enc.subarray(0, 16));
    const data = Buffer.concat([decipher.update(enc.subarray(16)), decipher.final()]);
    let target = item.originalPath;
    if (fs.existsSync(target)) target = target + '.restored';
    await fs.promises.mkdir(path.dirname(target), { recursive: true });
    await fs.promises.writeFile(target, data);
    await fs.promises.unlink(path.join(this.dir, id + '.moth')).catch(() => {});
    this.save(items.filter((i) => i.id !== id));
    return { ...item, restoredTo: target };
  }

  async remove(id) {
    await fs.promises.unlink(path.join(this.dir, id + '.moth')).catch(() => {});
    this.save(this.list().filter((i) => i.id !== id));
  }
}

async function removeFile(p) {
  try { await fs.promises.unlink(p); }
  catch (e) {
    if (e.code === 'EPERM' || e.code === 'EACCES') {
      await fs.promises.chmod(p, 0o666).catch(() => {});
      await fs.promises.unlink(p);
    } else throw e;
  }
}

module.exports = { Quarantine, removeFile };
