'use strict';
// Local IPC between the SYSTEM service and the desktop UI(s).
//
// Control channel (newline-delimited JSON over 127.0.0.1 TCP):
//   client -> {auth: token}            first message; token is in ProgramData\MothDefender\service.json
//   client -> {id, method, args}       server -> {id, result} | {id, error}
//   server -> {push, payload}          live events (scan progress, threats, notifications...)
// On Windows the service additionally verifies that the connecting process is Moth Defender's
// own executable (same path as the service), so other local programs cannot control it.
//
// Script-scan channel (AMSI provider DLL -> service), binary, no auth (scan-only, can't change state):
//   request:  u32 LE total length | u16 LE appName length | appName (UTF-8) | content bytes
//   response: 1 byte (0 = allow, 1 = block)
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { EventEmitter } = require('events');

const MAX_SCRIPT = 16 * 1024 * 1024;

function ownerExe(remotePort, localPort) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve(null);
    const ps = `$c = Get-NetTCPConnection -LocalPort ${Number(remotePort)} -RemotePort ${Number(localPort)} -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { (Get-Process -Id $c.OwningProcess).Path }`;
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true, timeout: 15000 }, (err, out) => resolve(err ? null : String(out).trim()));
  });
}

class IpcServer {
  constructor(core, { infoFile, verifyCaller = true }) {
    this.core = core;
    this.infoFile = infoFile;
    this.verifyCaller = verifyCaller && process.platform === 'win32';
    this.token = crypto.randomBytes(32).toString('hex');
    this.clients = new Set();
    core.on('push', (m) => { const line = JSON.stringify({ push: m.channel, payload: m.payload }) + '\n'; for (const c of this.clients) c.write(line); });
  }

  async listen() {
    this.server = net.createServer((sock) => this.onConnection(sock));
    await new Promise((r) => this.server.listen(0, '127.0.0.1', r));
    this.amsi = net.createServer((sock) => this.onScan(sock));
    await new Promise((r) => this.amsi.listen(0, '127.0.0.1', r));
    const info = { port: this.server.address().port, amsiPort: this.amsi.address().port, token: this.token, pid: process.pid, version: this.core.o.version };
    fs.mkdirSync(path.dirname(this.infoFile), { recursive: true });
    fs.writeFileSync(this.infoFile, JSON.stringify(info));
    fs.writeFileSync(path.join(path.dirname(this.infoFile), 'amsi.port'), String(info.amsiPort));
    return info;
  }

  onConnection(sock) {
    let authed = false;
    let buf = '';
    sock.setEncoding('utf8');
    sock.on('error', () => {});
    sock.on('close', () => this.clients.delete(sock));
    sock.on('data', async (d) => {
      buf += d;
      if (buf.length > 4 * 1024 * 1024) { sock.destroy(); return; }
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        let msg; try { msg = JSON.parse(line); } catch (_) { sock.destroy(); return; }
        if (!authed) {
          const ok = typeof msg.auth === 'string' && msg.auth.length === this.token.length && crypto.timingSafeEqual(Buffer.from(msg.auth), Buffer.from(this.token));
          if (!ok) { sock.destroy(); return; }
          if (this.verifyCaller) {
            const exe = await ownerExe(sock.remotePort, sock.localPort);
            if (!exe || path.resolve(exe).toLowerCase() !== path.resolve(process.execPath).toLowerCase()) { sock.destroy(); return; }
          }
          authed = true;
          this.clients.add(sock);
          sock.write(JSON.stringify({ hello: true, mode: this.core.mode }) + '\n');
          continue;
        }
        try {
          const result = await this.core.call(msg.method, msg.args);
          sock.write(JSON.stringify({ id: msg.id, result: result === undefined ? null : result }) + '\n');
        } catch (e) {
          sock.write(JSON.stringify({ id: msg.id, error: e.message }) + '\n');
        }
      }
    });
  }

  onScan(sock) {
    let buf = Buffer.alloc(0);
    sock.on('error', () => {});
    sock.setTimeout(10000, () => sock.destroy());
    sock.on('data', async (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length < 4) return;
      const total = buf.readUInt32LE(0);
      if (total > MAX_SCRIPT + 1024) { sock.end(Buffer.from([0])); return; }
      if (buf.length < 4 + total) return;
      const nameLen = buf.readUInt16LE(4);
      const appName = buf.toString('utf8', 6, 6 + nameLen);
      const content = buf.subarray(6 + nameLen, 4 + total);
      let block = false;
      try { block = await this.core.protection.scanScript(content, appName); } catch (_) { block = false; }
      sock.end(Buffer.from([block ? 1 : 0]));
    });
  }

  close() { if (this.server) this.server.close(); if (this.amsi) this.amsi.close(); for (const c of this.clients) c.destroy(); }
}

// UI-side client with the same call()/'push' interface as Core, plus automatic reconnect.
class IpcClient extends EventEmitter {
  constructor(infoFile) {
    super();
    this.infoFile = infoFile;
    this.seq = 0;
    this.pending = new Map();
    this.connected = false;
  }

  connect(timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
      let info;
      try { info = JSON.parse(fs.readFileSync(this.infoFile, 'utf8')); } catch (e) { reject(new Error('Service not installed')); return; }
      const sock = net.connect(info.port, '127.0.0.1');
      let buf = '';
      const timer = setTimeout(() => { sock.destroy(); reject(new Error('Service did not answer')); }, timeoutMs);
      sock.setEncoding('utf8');
      sock.on('connect', () => sock.write(JSON.stringify({ auth: info.token }) + '\n'));
      sock.on('error', (e) => { clearTimeout(timer); if (!this.connected) reject(e); });
      sock.on('close', () => {
        clearTimeout(timer);
        const was = this.connected;
        this.connected = false;
        for (const p of this.pending.values()) p.reject(new Error('Service connection lost'));
        this.pending.clear();
        if (was) this.emit('disconnected');
        else reject(new Error('Service refused the connection'));
      });
      sock.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i); buf = buf.slice(i + 1);
          let msg; try { msg = JSON.parse(line); } catch (_) { continue; }
          if (msg.hello) { clearTimeout(timer); this.connected = true; this.sock = sock; this.mode = msg.mode; resolve(this); continue; }
          if (msg.push) { this.emit('push', { channel: msg.push, payload: msg.payload }); continue; }
          const p = this.pending.get(msg.id);
          if (!p) continue;
          this.pending.delete(msg.id);
          msg.error ? p.reject(new Error(msg.error)) : p.resolve(msg.result);
        }
      });
    });
  }

  call(method, args) {
    if (!this.connected) return Promise.reject(new Error('Moth Defender service is not running'));
    return new Promise((resolve, reject) => {
      const id = ++this.seq;
      this.pending.set(id, { resolve, reject });
      this.sock.write(JSON.stringify({ id, method, args }) + '\n');
    });
  }
}

// Helper used by tests and by the AMSI provider protocol documentation.
function scanViaService(port, appName, content) {
  return new Promise((resolve) => {
    const name = Buffer.from(appName, 'utf8');
    const head = Buffer.alloc(6);
    head.writeUInt32LE(2 + name.length + content.length, 0);
    head.writeUInt16LE(name.length, 4);
    const s = net.connect(port, '127.0.0.1', () => s.write(Buffer.concat([head, name, content])));
    s.on('data', (d) => { resolve(d[0] === 1); s.destroy(); });
    s.on('error', () => resolve(false));
  });
}

module.exports = { IpcServer, IpcClient, scanViaService };
