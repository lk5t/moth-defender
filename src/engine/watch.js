'use strict';
// Recursive file-system watcher with write-completion detection (no dependencies).
// Uses the OS's native recursive notifications (ReadDirectoryChangesW on Windows). A file is
// reported only once its size and mtime have stopped changing, so half-written downloads are
// never scanned (which could otherwise produce wrong verdicts).
const fs = require('fs');
const path = require('path');

const STABLE_MS = 700;
const MAX_WAIT_MS = 5 * 60 * 1000;

function watchTree(dirs, { onFile, filter = () => true, ignore = () => false }) {
  const watchers = [];
  const pending = new Map(); // path -> { timer, size, mtime, first }

  const settle = (full) => {
    const prev = pending.get(full);
    fs.stat(full, (err, st) => {
      if (err || !st.isFile()) { pending.delete(full); return; }
      if (prev && prev.size === st.size && prev.mtime === st.mtimeMs) { pending.delete(full); onFile(full); return; }
      if (prev && Date.now() - prev.first > MAX_WAIT_MS) { pending.delete(full); onFile(full); return; }
      const entry = { size: st.size, mtime: st.mtimeMs, first: prev ? prev.first : Date.now() };
      entry.timer = setTimeout(() => settle(full), STABLE_MS);
      pending.set(full, entry);
    });
  };

  const handle = (dir) => (event, name) => {
    if (!name) return;
    const full = path.join(dir, name.toString());
    if (ignore(full) || !filter(full)) return;
    const p = pending.get(full);
    if (p) { clearTimeout(p.timer); p.timer = setTimeout(() => settle(full), STABLE_MS); return; }
    pending.set(full, { size: -1, mtime: -1, first: Date.now(), timer: setTimeout(() => settle(full), STABLE_MS) });
  };

  for (const dir of dirs) {
    try {
      const w = fs.watch(dir, { recursive: true, persistent: true }, handle(dir));
      w.on('error', () => {});
      watchers.push(w);
    } catch (_) { /* directory missing or unsupported */ }
  }
  return () => { watchers.forEach((w) => w.close()); for (const p of pending.values()) clearTimeout(p.timer); pending.clear(); };
}

module.exports = { watchTree };
