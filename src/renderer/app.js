'use strict';
/* global icon, MOTH_LOGO */
const api = window.moth;
const S = {
  page: 'dashboard', settings: {}, defs: {}, events: [], history: [], quarantine: [], version: '', update: {}, platform: '',
  scan: null, scanResult: null, defsUpdating: false, settingsTab: 'general', notifFilter: 'all', rtStats: {}, showSuspicious: false,
  connected: true, mode: 'local', web: {}, vault: {}, vuln: null, vaultFiles: null, appUpdating: {},
};

// ------------------------------------------------------------ helpers
const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (n) => Number(n || 0).toLocaleString();
function bytes(b) { if (!b) return '0 B'; const u = ['B', 'KB', 'MB', 'GB', 'TB']; const i = Math.min(Math.floor(Math.log(b) / Math.log(1024)), 4); return `${(b / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`; }
function dur(ms) { const s = Math.floor((ms || 0) / 1000); const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60; return h ? `${h}h ${m}m` : m ? `${m}m ${x}s` : `${x}s`; }
function ago(d) {
  if (!d) return 'Never';
  const s = (Date.now() - new Date(d).getTime()) / 1000;
  if (s < 60) return 'Just now'; if (s < 3600) return `${Math.floor(s / 60)} min ago`; if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 7) return `${Math.floor(s / 86400)} day${s >= 172800 ? 's' : ''} ago`;
  return new Date(d).toLocaleDateString();
}
const sevPill = (s) => `<span class="pill cap ${esc(s)}">${esc(s)}</span>`;
const toggle = (key, on) => `<label class="toggle"><input type="checkbox" data-setting="${key}" ${on ? 'checked' : ''}><span></span></label>`;
const unread = () => S.events.filter((e) => !e.read).length;

function status() {
  const st = S.settings;
  const openThreats = S.events.filter((e) => e.level === 'threat' && !e.resolved).length;
  const defsAge = S.settings.lastDefsUpdate ? (Date.now() - new Date(S.settings.lastDefsUpdate)) / 86400000 : 0;
  if (!S.connected) return { level: 'danger', title: 'Protection service stopped', text: 'The Moth Defender service is not running, so your device is not protected. It normally restarts by itself within seconds.', fix: null };
  if (!st.realtime) return { level: 'danger', title: 'You are at risk', text: 'Real-time protection is turned off. Malware can run on your device without being stopped.', fix: { label: 'Turn on protection', action: 'enable-realtime' } };
  if (openThreats) return { level: 'warn', title: 'Attention needed', text: `${openThreats} security event${openThreats > 1 ? 's' : ''} need${openThreats > 1 ? '' : 's'} your review.`, fix: { label: 'Review issues', action: 'nav', arg: 'notifications' } };
  const off = [['ransomwareShield', 'Ransomware Shield'], ['startupGuard', 'Startup Guard'], ['processGuard', 'Process Guard'], ['amsiProtection', 'Script Protection']].filter(([k]) => !st[k]).map(([, n]) => n);
  if (off.length) return { level: 'warn', title: 'Protection is reduced', text: `${off.join(', ')} ${off.length > 1 ? 'are' : 'is'} turned off.`, fix: { label: 'Turn on all', action: 'enable-all' } };
  if (defsAge > 3) return { level: 'warn', title: 'Definitions are out of date', text: `Threat definitions were last updated ${ago(S.settings.lastDefsUpdate || S.defs.date)}.`, fix: { label: 'Update now', action: 'update-defs' } };
  return { level: 'safe', title: 'You are protected', text: 'Moth Defender is actively guarding your files, processes and startup against threats.' };
}

function toast(level, title, text, ms = 5000) {
  const el = document.createElement('div');
  el.className = `toast ${level}`;
  const ic = { threat: 'shieldAlert', success: 'check', warn: 'alert', info: 'info' }[level] || 'info';
  el.innerHTML = `${icon(ic)}<div><b>${esc(title)}</b>${text ? `<span>${esc(text)}</span>` : ''}</div>`;
  $('#toasts').appendChild(el);
  setTimeout(() => { el.style.transition = 'opacity .3s'; el.style.opacity = '0'; setTimeout(() => el.remove(), 300); }, ms);
}

function confirmBox(title, text, okLabel = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    const root = $('#modal');
    root.innerHTML = `<div class="modal"><h3>${esc(title)}</h3><p>${esc(text)}</p><div class="btns"><button class="btn ghost" data-m="0">Cancel</button><button class="btn ${danger ? 'danger' : 'primary'}" data-m="1">${esc(okLabel)}</button></div></div>`;
    root.onclick = (e) => { const b = e.target.closest('[data-m]'); if (b || e.target === root) { root.innerHTML = ''; root.onclick = null; resolve(b ? b.dataset.m === '1' : false); } };
  });
}

// ------------------------------------------------------------ sidebar
const NAV = [
  ['dashboard', 'Dashboard', 'home'], ['protection', 'Protection', 'shield'], ['scan', 'Scans', 'radar'],
  ['vulnerabilities', 'Vulnerabilities', 'wrench'], ['quarantine', 'Quarantine', 'box'], ['notifications', 'Notifications', 'bell'], ['settings', 'Settings', 'gear'],
];
function renderSidebar() {
  const d = S.defs || {};
  const badge = unread();
  $('#sidebar').innerHTML = `
    <div class="side-brand"><span class="logo">${MOTH_LOGO('sb')}</span><div class="name">Moth Defender<small>Total Security</small></div></div>
    <div class="nav">${NAV.map(([id, label, ic]) => `<button class="${S.page === id || (id === 'protection' && S.page === 'safefiles') ? 'active' : ''}" data-action="nav" data-arg="${id}">${icon(ic)}${label}${id === 'notifications' && badge ? `<span class="badge">${badge > 99 ? '99+' : badge}</span>` : ''}${id === 'scan' && S.scan ? '<span class="badge" style="background:var(--accent)">•</span>' : ''}</button>`).join('')}</div>
    <div class="side-foot"><div class="defs-card">
      <div class="row"><span class="dot ${S.defsUpdating ? 'spin' : ''}"></span>${S.defsUpdating ? 'Updating definitions…' : 'Definitions up to date'}</div>
      <div>${num(d.signatures)} signatures · ${num(d.rules)} rules</div>
      <div>Updated ${ago(S.settings.lastDefsUpdate || S.defs.date)}</div>
    </div></div>`;
}

// ------------------------------------------------------------ pages
const PAGES = {};

PAGES.dashboard = () => {
  const st = status();
  const ls = S.settings.lastScan;
  const orbIcon = st.level === 'safe' ? 'shieldCheck' : st.level === 'warn' ? 'shieldAlert' : 'shieldOff';
  const blocked = S.events.filter((e) => e.level === 'threat').length;
  return `<div class="page">
    ${!S.connected ? `<div class="result-banner bad" style="margin-bottom:16px"><div class="big">${icon('alert')}</div><div><h2>Protection service is not running</h2><p>Reconnecting automatically… If this persists, restart your PC or reinstall Moth Defender.</p></div></div>` : ''}
    <div class="hero ${st.level}">
      <div class="status-orb"><div class="ring"></div><div class="ring r2"></div><div class="core">${icon(orbIcon)}</div></div>
      <div class="hero-text">
        <h2>${esc(st.title)}</h2><p>${esc(st.text)}</p>
        <div class="hero-actions">
          ${st.fix ? `<button class="btn primary lg" data-action="${st.fix.action}" data-arg="${st.fix.arg || ''}">${esc(st.fix.label)}</button>` : `<button class="btn primary lg" data-action="scan" data-arg="quick">${icon('zap')}Quick Scan</button>`}
          <button class="btn lg" data-action="scan" data-arg="full">${icon('hdd')}System Scan</button>
        </div>
      </div>
      <div class="hero-stats">
        <div class="hstat"><div class="ico">${icon('history')}</div><div><b>${ls ? esc(ls.label) : 'No scans yet'}</b><small>${ls ? `${ago(ls.date)} · ${ls.threats} threat${ls.threats === 1 ? '' : 's'}` : 'Run your first scan'}</small></div></div>
        <div class="hstat"><div class="ico">${icon('shield')}</div><div><b>${num(blocked)} threats handled</b><small>${num(S.rtStats.filesScanned)} files checked on-access this session</small></div></div>
        <div class="hstat"><div class="ico">${icon('layers')}</div><div><b>${num(S.defs.signatures)} signatures</b><small>Updated ${ago(S.settings.lastDefsUpdate || S.defs.date)}</small></div></div>
      </div>
    </div>

    <div class="section-title">Quick actions</div>
    <div class="grid g4">
      ${tile('zap', 'Quick Scan', 'Checks memory, startup items and the locations malware targets most.', 'scan', 'quick')}
      ${tile('hdd', 'System Scan', 'Deep scan of every drive, archive and running process.', 'scan', 'full')}
      ${tile('folderSearch', 'Custom Scan', 'Choose the files or folders you want to scan.', 'custom-scan', '')}
      ${tile('cpu', 'Process Scan', 'Inspect running processes and autoruns for fileless threats.', 'scan', 'memory')}
    </div>

    <div class="section-title">Protection modules <a data-action="nav" data-arg="protection">Manage</a></div>
    <div class="grid g2">
      ${moduleRow('shield', 'Real-time Protection', 'On-access scanning of new and changed files', 'realtime')}
      ${moduleRow('lock', 'Ransomware Shield', 'Detects mass encryption in your personal folders', 'ransomwareShield')}
      ${moduleRow('rocket', 'Startup Guard', 'Inspects every new program added to startup', 'startupGuard')}
      ${moduleRow('activity', 'Process Guard', 'Checks every program the moment it starts', 'processGuard')}
      ${moduleRow('code', 'Script Protection', 'Scans PowerShell, VBScript and macros before they run', 'amsiProtection')}
      ${moduleRow('globe', 'Web Protection', S.web.active ? `Blocking ${num(S.web.count)} malware sites` : (S.web.reason || 'Blocks known malware download sites'), 'webProtection')}
    </div>

    <div class="section-title">Recent activity <a data-action="nav" data-arg="notifications">View all</a></div>
    ${eventList(S.events.slice(0, 5))}
  </div>`;
};

const tile = (ic, title, text, action, arg) => `<button class="tile" data-action="${action}" data-arg="${arg}"><span class="go">${icon('chevron')}</span><div class="ico">${icon(ic)}</div><h3>${title}</h3><p>${text}</p></button>`;
const moduleRow = (ic, title, text, key) => `<div class="module-row"><div class="ico">${icon(ic)}</div><div><b>${title}</b><small>${text}</small></div>${toggle(key, S.settings[key])}</div>`;

function eventList(events) {
  if (!events.length) return `<div class="list"><div class="empty">${icon('bell')}<div>No activity yet. Events from scans and real-time protection appear here.</div></div></div>`;
  const ic = { threat: 'shieldAlert', warn: 'alert', success: 'check', info: 'info' };
  return `<div class="list">${events.map((e) => `<div class="list-item ${e.read ? '' : 'unread'}"><div class="ico ${esc(e.level)}">${icon(ic[e.level] || 'info')}</div><div class="main"><b>${esc(e.title)}</b><span>${esc(e.message)}</span></div><div class="meta">${ago(e.date)}</div></div>`).join('')}</div>`;
}

PAGES.protection = () => {
  const s = S.settings;
  // A module that is switched on but cannot run (e.g. web protection without the service) must not claim to be on.
  const idle = (key) => key === 'webProtection' && s[key] && !S.web.active;
  const feat = (ic, title, text, key, extra = '') => `<div class="feature ${key ? (idle(key) ? '' : s[key] ? 'on' : 'off') : ''}"><div class="top"><div class="ico">${icon(ic)}</div><div><h3>${title}</h3>${key ? `<div class="state">${idle(key) ? 'On · not active yet' : s[key] ? 'On' : 'Off'}</div>` : ''}</div>${key ? toggle(key, s[key]) : ''}</div><p>${text}</p>${extra ? `<div class="foot">${extra}</div>` : ''}</div>`;
  return `<div class="page">
    <div class="page-head"><div><h1>Protection</h1><p>Multi-layer defense: signatures, behavioral rules, heuristics and real-time guards.</p></div></div>
    <div class="grid g3">
      ${feat('radar', 'Antivirus', 'Run on-demand scans of your whole system, specific folders or running processes.', null, `<button class="btn sm primary" data-action="nav" data-arg="scan">Open</button><span class="pill">${S.history.length} scans</span>`)}
      ${feat('wrench', 'Vulnerability Scan', 'Finds outdated apps, missing Windows updates and risky settings that attackers exploit.', null, `<button class="btn sm" data-action="nav" data-arg="vulnerabilities">Open</button>`)}
      ${feat('shield', 'Real-time Protection', 'Every file that lands in Downloads, Desktop, Documents, Temp or Startup is scanned the moment it is written.', 'realtime')}
      ${feat('lock', 'Ransomware Shield', 'Watches Documents, Pictures, Desktop, Videos and Music for mass-encryption behavior and stops the offending process.', 'ransomwareShield')}
      ${feat('rocket', 'Startup Guard', 'Monitors registry Run keys and startup folders. New autostart entries are scanned and malicious ones removed.', 'startupGuard')}
      ${feat('activity', 'Process Guard', 'Inspects every process the instant it starts, including decoded PowerShell, to stop fileless attacks and LOLBin abuse.', 'processGuard')}
      ${feat('code', 'Script Protection', 'Windows hands every PowerShell, VBScript/JScript and Office macro script to Moth Defender after de-obfuscation and before it runs (AMSI).', 'amsiProtection')}
      ${feat('archive', 'Ransomware Remediation', 'Keeps protected backups of your documents. If ransomware strikes, encrypted files are restored automatically.', 'ransomwareRemediation', `<button class="btn sm" data-action="nav" data-arg="safefiles">Safe Files</button><span class="pill">${num(S.vault.files)} files · ${bytes(S.vault.bytes)}</span>`)}
      ${feat('globe', 'Web Protection', 'Blocks connections to known malware download sites. Popular and shared sites are never blocked.', 'webProtection', `<span class="pill ${S.web.active ? 'ok' : ''}">${S.web.active ? `${num(S.web.count)} sites blocked` : esc(S.web.reason || 'Inactive')}</span>`)}
      ${feat('brain', 'Advanced Heuristics', 'Spots never-seen-before threats by their traits. Findings are reported for review and never removed automatically, so legitimate software is never touched.', null, `<div class="seg">${['low', 'normal', 'aggressive'].map((l) => `<button class="${s.sensitivity === l ? 'active' : ''}" data-action="set" data-key="sensitivity" data-arg="${l}">${l[0].toUpperCase() + l.slice(1)}</button>`).join('')}</div>`)}
      ${feat('box', 'Quarantine', 'Detected files are encrypted and isolated so they can never run. Restore them if needed.', null, `<button class="btn sm" data-action="nav" data-arg="quarantine">Open</button><span class="pill">${S.quarantine.length} items</span>`)}
      ${feat('ban', 'Exceptions', 'Files and folders you trust are skipped by all scans and real-time protection.', null, `<button class="btn sm" data-action="settings-tab" data-arg="exclusions">Manage</button><span class="pill">${(s.exclusions || []).length} items</span>`)}
      ${feat('refresh', 'Threat Intelligence', 'Moth rules and a live malware hash feed (abuse.ch MalwareBazaar) are refreshed every few hours.', null, `<button class="btn sm" data-action="update-defs" ${S.defsUpdating ? 'disabled' : ''}>${S.defsUpdating ? 'Updating…' : 'Update now'}</button><span class="pill">${ago(s.lastDefsUpdate || S.defs.date)}</span>`)}
    </div>
  </div>`;
};

PAGES.scan = () => {
  if (S.scan) return scanLive();
  if (S.scanResult) return scanResult();
  return `<div class="page">
    <div class="page-head"><div><h1>Scans</h1><p>Choose a scan type, or drop files and folders anywhere on this page to scan them.</p></div></div>
    <div class="grid g4">
      ${tile('zap', 'Quick Scan', 'Memory, startup items, Downloads, Desktop and temp folders. Takes a minute or two.', 'scan', 'quick')}
      ${tile('hdd', 'System Scan', 'Every file on every drive plus archives and processes. Can take a while.', 'scan', 'full')}
      ${tile('folderSearch', 'Custom Scan', 'Scan a specific folder in depth, including every file type.', 'custom-scan', '')}
      ${tile('cpu', 'Process Scan', 'Running processes, command lines and autorun entries.', 'scan', 'memory')}
    </div>
    <div class="section-title">Scan history</div>
    ${historyTable()}
  </div>`;
};

function historyTable() {
  if (!S.history.length) return `<div class="list"><div class="empty">${icon('history')}<div>No scans yet.</div></div></div>`;
  return `<div class="list"><table class="tbl"><thead><tr><th>Scan</th><th>Date</th><th>Items</th><th>Duration</th><th>Result</th></tr></thead><tbody>
    ${S.history.slice(0, 15).map((h) => `<tr><td><b>${esc(h.label)}</b>${h.stopped ? ' <span class="pill">stopped</span>' : ''}</td><td>${new Date(h.date).toLocaleString()}</td><td>${num(h.scanned)} · ${bytes(h.bytes)}</td><td>${dur(h.duration)}</td><td>${h.threats ? `<span class="pill high">${h.threats} threat${h.threats > 1 ? 's' : ''}</span>` : '<span class="pill ok">Clean</span>'}</td></tr>`).join('')}
  </tbody></table></div>`;
}

function scanPct(st) {
  if (!st || !st.discovered || st.walking || /process|startup|Preparing|Verifying/i.test(st.phase)) return null;
  return Math.min(99, Math.floor((st.scanned / st.discovered) * 100));
}

const ringText = (st, pct) => (pct === null ? `<span style="font-size:${st.scanned > 99999 ? 30 : 36}px">${num(st.scanned)}</span>` : `${pct}<small>%</small>`);
const shortPath = (p) => (!p ? '' : p.length > 88 ? '…' + p.slice(-87) : p);

function scanLive() {
  const st = S.scan.stats || { scanned: 0, discovered: 0, threats: 0, phase: 'Preparing', elapsed: 0, bytes: 0 };
  const pct = scanPct(st);
  const C = 2 * Math.PI * 96;
  return `<div class="page">
    <div class="page-head"><div><h1>${esc(S.scan.label)}</h1><p>Scanning with signatures, Moth rules and heuristics.</p></div></div>
    <div class="scan-wrap">
      <div class="scan-ring-card">
        <div class="ring-box ${pct === null ? 'indeterminate' : ''}" id="ringBox">
          <svg viewBox="0 0 220 220"><defs><linearGradient id="ringGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffc864"/><stop offset="1" stop-color="#ff4f3b"/></linearGradient></defs>
            <circle class="track" cx="110" cy="110" r="96" fill="none" stroke-width="12"/>
            <circle class="bar" id="ringBar" cx="110" cy="110" r="96" fill="none" stroke-width="12" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${pct === null ? C * 0.75 : C * (1 - pct / 100)}"/></svg>
          <div class="ring-center"><div class="pct" id="ringPct">${ringText(st, pct)}</div><div class="lbl" id="ringLbl">${S.scan.paused ? 'Paused' : pct === null ? 'items scanned' : 'complete'}</div></div>
        </div>
        <div class="scan-phase" id="scanPhase">${esc(st.phase)}</div>
        <div class="scan-controls">
          <button class="btn" data-action="scan-pause">${icon(S.scan.paused ? 'play' : 'pause')}${S.scan.paused ? 'Resume' : 'Pause'}</button>
          <button class="btn danger" data-action="scan-stop">${icon('stop')}Stop</button>
        </div>
      </div>
      <div>
        <div class="scan-current" id="scanCurrent">${esc(shortPath(st.current) || 'Starting…')}</div>
        <div class="stat-grid">
          <div class="stat"><small>Items scanned</small><b id="stScanned">${num(st.scanned)}</b></div>
          <div class="stat ${st.threats ? 'bad' : ''}" id="stThreatsBox"><small>Threats found</small><b id="stThreats">${num(st.threats)}</b></div>
          <div class="stat"><small>Data analyzed</small><b id="stBytes">${bytes(st.bytes)}</b></div>
          <div class="stat"><small>Elapsed</small><b id="stElapsed">${dur(st.elapsed)}</b></div>
        </div>
        <div class="section-title" style="margin-top:18px">Detections</div>
        <div id="liveThreats">${liveThreats()}</div>
      </div>
    </div>
  </div>`;
}

function liveThreats() {
  const t = S.scan ? S.scan.threats : [];
  if (!t.length) return `<div class="list"><div class="empty">${icon('shieldCheck')}<div>No threats detected so far.</div></div></div>`;
  return `<div class="list">${t.slice(-50).reverse().map((x) => `<div class="list-item"><div class="ico threat">${icon('bug')}</div><div class="main"><b>${esc(x.name)}</b><span>${esc(x.path)}</span></div>${sevPill(x.severity)}</div>`).join('')}</div>`;
}

function updateScanDom() {
  if (S.page !== 'scan' || !S.scan || !$('#ringBar')) return;
  const st = S.scan.stats; if (!st) return;
  const pct = scanPct(st);
  const C = 2 * Math.PI * 96;
  $('#ringBox').classList.toggle('indeterminate', pct === null);
  $('#ringBar').setAttribute('stroke-dashoffset', pct === null ? C * 0.75 : C * (1 - pct / 100));
  $('#ringPct').innerHTML = ringText(st, pct);
  $('#ringLbl').textContent = S.scan.paused ? 'Paused' : pct === null ? 'items scanned' : 'complete';
  $('#scanPhase').textContent = st.phase;
  $('#scanCurrent').textContent = shortPath(st.current);
  $('#stScanned').textContent = num(st.scanned);
  $('#stThreats').textContent = num(st.threats);
  $('#stThreatsBox').classList.toggle('bad', st.threats > 0);
  $('#stBytes').textContent = bytes(st.bytes);
  $('#stElapsed').textContent = dur(st.elapsed);
}

function scanResult() {
  const { summary, threats, suspicious, cleared } = S.scanResult;
  const open = threats.filter((t) => t.status === 'unresolved');
  const cls = !threats.length ? 'clean' : open.length ? 'bad' : 'fixed';
  const title = !threats.length ? (summary.stopped ? 'Scan stopped — no threats found so far' : 'No threats found') : open.length ? `${open.length} threat${open.length > 1 ? 's' : ''} require${open.length > 1 ? '' : 's'} action` : `${threats.length} threat${threats.length > 1 ? 's' : ''} neutralized`;
  const actionable = (t) => t.status === 'unresolved';
  return `<div class="page">
    <div class="page-head"><div><h1>${esc(summary.label)} results</h1><p>${num(summary.scanned)} items · ${bytes(summary.bytes)} analyzed in ${dur(summary.duration)}</p></div></div>
    <div class="result-banner ${cls}">
      <div class="big">${icon(cls === 'clean' ? 'check' : cls === 'bad' ? 'alert' : 'shieldCheck')}</div>
      <div><h2>${title}</h2><p>${cls === 'clean' ? `Your device is clean.${cleared && cleared.length ? ` ${cleared.length} detection${cleared.length > 1 ? 's were' : ' was'} verified as legitimate software.` : ''}` : cls === 'fixed' ? 'All detected threats were quarantined or removed automatically.' : 'Choose what to do with the items below.'}</p></div>
      <div class="btns">${open.some((t) => t.file) ? '<button class="btn primary" data-action="resolve-all">Quarantine all</button>' : ''}<button class="btn" data-action="scan-close">Done</button></div>
    </div>
    ${threats.length ? `<div class="list"><table class="tbl"><thead><tr><th>Threat</th><th>Location</th><th>Status</th><th></th></tr></thead><tbody>
      ${threats.map((t, i) => `<tr><td><div class="threat-name">${esc(t.name)} ${sevPill(t.severity)}</div><div class="threat-details">${esc(t.engine)} · ${esc((t.details || []).slice(0, 3).join(' · '))}</div></td>
        <td class="path">${esc(t.path)}</td>
        <td>${t.status === 'unresolved' ? `<span class="pill ${t.category === 'pua' ? 'medium' : 'high'}">${t.category === 'pua' ? 'Your decision' : 'Action needed'}</span>` : `<span class="pill ok">${esc(t.status)}</span>`}${t.error ? `<div class="threat-details">${esc(t.error)}</div>` : ''}</td>
        <td><div class="actions">${actionable(t) ? `${t.file ? `<button class="btn sm primary" data-action="threat" data-arg="quarantine" data-i="${i}">Quarantine</button><button class="btn sm" data-action="threat" data-arg="delete" data-i="${i}">Delete</button>` : ''}${t.pid ? `<button class="btn sm danger" data-action="threat" data-arg="kill" data-i="${i}">Kill process</button>` : ''}${t.file ? `<button class="btn sm ghost" data-action="threat" data-arg="exclude" data-i="${i}" title="Add to exceptions">Trust</button>` : ''}<button class="btn sm ghost" data-action="threat" data-arg="ignore" data-i="${i}">Ignore</button>` : ''}</div></td></tr>`).join('')}
    </tbody></table></div>` : ''}
    ${suspicious && suspicious.length ? `<div class="section-title">Suspicious — reported only (${suspicious.length})${suspicious.length > 5 ? ` <a data-action="toggle-susp">${S.showSuspicious ? 'Hide' : 'Show all'}</a>` : ''}</div>
      <p style="color:var(--muted);margin:-4px 0 12px">These items have unusual traits but no conclusive evidence of malware, so Moth Defender has not touched them. Review them only if you don't recognise them.</p>
      <div class="list">${suspicious.slice(0, S.showSuspicious ? 200 : 5).map((x, i) => `<div class="list-item"><div class="ico warn">${icon('eye')}</div><div class="main"><b>${esc(x.path)}</b><span>${esc(x.name || 'Suspicious')} · ${esc((x.details || []).slice(0, 4).join(' · '))}</span></div>
        <div class="actions" style="display:flex;gap:6px">${x.file && x.status !== 'done' ? `<button class="btn sm" data-action="susp" data-arg="quarantine" data-i="${i}">Quarantine</button><button class="btn sm ghost" data-action="susp" data-arg="exclude" data-i="${i}">Trust</button><button class="btn sm ghost" data-action="reveal" data-arg="${esc(x.file)}">Show</button>` : x.status === 'done' ? `<span class="pill ok">${esc(x.result)}</span>` : ''}</div></div>`).join('')}</div>` : ''}
    ${cleared && cleared.length ? `<div class="section-title">Verified safe (${cleared.length})</div>
      <div class="list">${cleared.slice(0, 20).map((c) => `<div class="list-item"><div class="ico success">${icon('shieldCheck')}</div><div class="main"><b>${esc(c.path)}</b><span>Matched ${esc(c.name)}, but cleared: ${esc(c.reason)}</span></div></div>`).join('')}</div>` : ''}
  </div>`;
}

PAGES.quarantine = () => `<div class="page">
  <div class="page-head"><div><h1>Quarantine</h1><p>Isolated items are encrypted and cannot run. Restore only items you are sure are safe.</p></div>
  ${S.quarantine.length ? '<button class="btn danger" data-action="q-clear">Delete all</button>' : ''}</div>
  ${S.quarantine.length ? `<div class="list"><table class="tbl"><thead><tr><th>Threat</th><th>Original location</th><th>Size</th><th>Date</th><th></th></tr></thead><tbody>
    ${S.quarantine.map((q) => `<tr><td><div class="threat-name">${esc(q.threat)} ${sevPill(q.severity)}</div></td><td class="path">${esc(q.originalPath)}</td><td>${bytes(q.size)}</td><td>${ago(q.date)}</td>
      <td><div class="actions"><button class="btn sm" data-action="q-restore" data-arg="${q.id}">${icon('undo')}Restore</button><button class="btn sm danger" data-action="q-delete" data-arg="${q.id}">${icon('trash')}</button></div></td></tr>`).join('')}
  </tbody></table></div>` : `<div class="list"><div class="empty">${icon('box')}<div>Quarantine is empty.</div></div></div>`}
</div>`;

PAGES.notifications = () => {
  const f = S.notifFilter;
  const list = S.events.filter((e) => f === 'all' || (f === 'threat' ? e.level === 'threat' : f === 'warn' ? e.level === 'warn' : !['threat', 'warn'].includes(e.level)));
  return `<div class="page">
    <div class="page-head"><div><h1>Notifications</h1><p>Everything Moth Defender has detected and done.</p></div>
      <div style="display:flex;gap:8px"><button class="btn sm" data-action="events-resolve">${icon('check')}Mark all reviewed</button><button class="btn sm ghost" data-action="events-clear">${icon('trash')}Clear</button></div></div>
    <div class="settings-nav">${[['all', 'All'], ['threat', 'Threats'], ['warn', 'Warnings'], ['info', 'Info']].map(([k, l]) => `<button class="${f === k ? 'active' : ''}" data-action="notif-filter" data-arg="${k}">${l}</button>`).join('')}</div>
    ${eventList(list)}
  </div>`;
};

PAGES.settings = () => {
  const s = S.settings; const t = S.settingsTab;
  const row = (title, text, control) => `<div class="set-row"><div class="txt"><b>${title}</b><small>${text}</small></div>${control}</div>`;
  const sel = (key, opts, val, attr = 'data-setting') => `<select class="select" ${attr}="${key}">${opts.map(([v, l]) => `<option value="${v}" ${String(val) === String(v) ? 'selected' : ''}>${l}</option>`).join('')}</select>`;
  let body = '';
  if (t === 'general') body = `<div class="list">
    ${row('Launch at Windows startup', 'Start protection automatically when you sign in.', toggle('launchAtStartup', s.launchAtStartup))}
    ${row('Keep running in the system tray', 'Closing the window keeps protection active in the background.', toggle('minimizeToTray', s.minimizeToTray))}
    ${row('Desktop notifications', 'Show alerts when threats are blocked or scans complete.', toggle('notifications', s.notifications))}
  </div>`;
  else if (t === 'antivirus') body = `<div class="list">
    ${row('Automatic action on threats', 'What to do when a threat is found (applies to scans and real-time protection).', sel('autoAction', [['quarantine', 'Quarantine (recommended)'], ['delete', 'Delete permanently'], ['report', 'Only report']], s.autoAction))}
    ${row('Heuristic reporting', 'How many unconfirmed "suspicious" items to list. Heuristic findings are only reported — never removed automatically.', sel('sensitivity', [['low', 'Fewer reports'], ['normal', 'Normal (recommended)'], ['aggressive', 'More reports']], s.sensitivity))}
    ${row('False-positive protection (cloud)', 'Before acting, check detected files against a database of known legitimate software (NIST NSRL via CIRCL). Only the file hash is sent, never the file.', toggle('cloudCheck', s.cloudCheck))}
    ${row('Smart scan', 'Full scans focus on file types that can contain malware. Turn off to scan every file.', toggle('smartScan', s.smartScan))}
    ${row('Scan inside archives', 'Unpack ZIP archives and Office documents to look for hidden threats.', toggle('scanArchives', s.scanArchives))}
    ${row('Real-time: scan all file types', 'By default only risky file types are scanned on-access.', toggle('realtimeAllFiles', s.realtimeAllFiles))}
    ${row('Safe Files storage limit', 'Maximum disk space for ransomware-remediation backups. Oldest versions are removed first.', sel('vaultCapGB', [[1, '1 GB'], [5, '5 GB'], [10, '10 GB'], [25, '25 GB'], [50, '50 GB']], s.vaultCapGB || 5))}
  </div>`;
  else if (t === 'schedule') body = `<div class="list">
    ${row('Scheduled scan', 'Run a scan automatically in the background.', `<label class="toggle"><input type="checkbox" data-schedule="enabled" ${s.schedule.enabled ? 'checked' : ''}><span></span></label>`)}
    ${row('Scan type', '', sel('type', [['quick', 'Quick Scan'], ['full', 'System Scan']], s.schedule.type, 'data-schedule'))}
    ${row('Frequency', '', sel('frequency', [['daily', 'Every day'], ['weekly', 'Every week']], s.schedule.frequency, 'data-schedule'))}
    ${s.schedule.frequency === 'weekly' ? row('Day', '', sel('day', ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'].map((d, i) => [i, d]), s.schedule.day, 'data-schedule')) : ''}
    ${row('Time', 'Missed scans run as soon as your PC is on.', `<input type="time" class="input" data-schedule="time" value="${esc(s.schedule.time)}">`)}
  </div>`;
  else if (t === 'exclusions') body = `<div style="display:flex;gap:8px;margin-bottom:12px"><button class="btn sm" data-action="add-excl" data-arg="folder">${icon('folder')}Add folder</button><button class="btn sm" data-action="add-excl" data-arg="file">${icon('file')}Add file</button></div>
    ${(s.exclusions || []).length ? `<div class="list">${s.exclusions.map((e, i) => `<div class="list-item"><div class="ico">${icon('ban')}</div><div class="main"><b>${esc(e)}</b></div><button class="btn sm ghost" data-action="rm-excl" data-arg="${i}">${icon('x')}Remove</button></div>`).join('')}</div>` : `<div class="list"><div class="empty">${icon('ban')}<div>No exceptions. All files are scanned.</div></div></div>`}`;
  else if (t === 'updates') {
    const u = S.update || {};
    const txt = { idle: 'Not checked yet', checking: 'Checking for updates…', downloading: `Downloading version ${u.version || ''}… ${u.progress || 0}%`, latest: 'You have the latest version', ready: `Version ${u.version} is ready to install`, error: `Update check failed: ${u.error || ''}`, dev: 'Updates are disabled in development builds' }[u.status || 'idle'];
    body = `<div class="card update-box" style="margin-bottom:14px"><div class="ico">${icon('download')}</div><div style="flex:1"><b style="font-size:16px">Moth Defender ${esc(S.version)}</b><div style="color:var(--muted);font-size:13px">${esc(txt)}</div>${u.status === 'downloading' ? `<div class="progress"><div style="width:${u.progress || 0}%"></div></div>` : ''}</div>
      ${u.status === 'ready' ? '<button class="btn primary" data-action="install-update">Restart & update</button>' : `<button class="btn" data-action="check-update" ${u.status === 'checking' || u.status === 'downloading' ? 'disabled' : ''}>Check for updates</button>`}</div>
      <div class="card update-box" style="margin-bottom:14px"><div class="ico">${icon('layers')}</div><div style="flex:1"><b style="font-size:16px">Threat definitions v${esc(S.defs.version)}</b><div style="color:var(--muted);font-size:13px">${num(S.defs.signatures)} signatures (${num(S.defs.feed)} from live feed) · ${num(S.defs.rules)} detection rules · updated ${ago(s.lastDefsUpdate || S.defs.date)}</div></div>
      <button class="btn" data-action="update-defs" ${S.defsUpdating ? 'disabled' : ''}>${S.defsUpdating ? 'Updating…' : 'Update now'}</button></div>
      <div class="list">${row('Update Moth Defender automatically', 'New versions download in the background and install on restart.', toggle('autoUpdateApp', s.autoUpdateApp))}${row('Update threat definitions automatically', 'Checks for new signatures every 3 hours.', toggle('autoUpdateDefs', s.autoUpdateDefs))}</div>`;
  } else if (t === 'about') body = `<div class="card" style="display:flex;gap:22px;align-items:center"><div style="width:84px;height:84px">${MOTH_LOGO('ab')}</div><div><h2 style="margin:0">Moth Defender</h2><div style="color:var(--muted)">Version ${esc(S.version)} · Definitions v${esc(S.defs.version)} · ${S.mode === 'service' ? 'Protection service (SYSTEM)' : 'In-app engine'}</div>
    <p style="color:var(--muted);max-width:560px">A protection service running as SYSTEM: signature, rule and heuristic engines, AMSI script scanning, instant process inspection, real-time file and startup guards, ransomware detection with automatic file remediation, web protection and vulnerability assessment, all governed by a strict false-positive policy.</p>
    <button class="btn sm" data-action="open-url" data-arg="https://github.com/lk5t/moth-defender">GitHub</button> <button class="btn sm" data-action="open-url" data-arg="https://github.com/lk5t/moth-defender/releases">Release notes</button></div></div>`;
  return `<div class="page">
    <div class="page-head"><div><h1>Settings</h1><p>Configure how Moth Defender protects your device.</p></div></div>
    <div class="settings-nav">${[['general', 'General'], ['antivirus', 'Antivirus'], ['schedule', 'Schedule'], ['exclusions', 'Exceptions'], ['updates', 'Updates'], ['about', 'About']].map(([k, l]) => `<button class="${t === k ? 'active' : ''}" data-action="settings-tab" data-arg="${k}">${l}</button>`).join('')}</div>
    ${body}
  </div>`;
};

PAGES.vulnerabilities = () => {
  const v = S.vuln;
  const sevIcon = { high: 'alert', medium: 'alert', low: 'info' };
  const head = `<div class="page-head"><div><h1>Vulnerabilities</h1><p>Outdated software, missing Windows updates and weak settings that attackers exploit.</p></div>
    <button class="btn primary" data-action="vuln-scan" ${v && v.running ? 'disabled' : ''}>${icon(v && v.running ? 'refresh' : 'radar', v && v.running ? 'spinning' : '')}${v && v.running ? 'Scanning…' : v ? 'Scan again' : 'Scan now'}</button></div>`;
  if (!v) return `<div class="page">${head}<div class="list"><div class="empty">${icon('wrench')}<div>Run a scan to check your PC for security weaknesses. It takes about a minute.</div></div></div></div>`;
  if (v.running) return `<div class="page">${head}<div class="list"><div class="empty">${icon('refresh', 'spinning')}<div>Checking installed apps, Windows Update and security settings…</div></div></div></div>`;
  if (!v.supported) return `<div class="page">${head}<div class="list"><div class="empty">${icon('info')}<div>Vulnerability scanning is available on Windows.</div></div></div></div>`;
  const issues = v.items.filter((i) => i.id !== 'apps');
  return `<div class="page">${head}
    <div class="result-banner ${v.items.length ? (v.items.some((i) => i.severity === 'high') ? 'bad' : 'fixed') : 'clean'}">
      <div class="big">${icon(v.items.length ? 'alert' : 'check')}</div>
      <div><h2>${v.items.length ? `${v.items.length} weakness${v.items.length > 1 ? 'es' : ''} found` : 'No vulnerabilities found'}</h2><p>Checked ${ago(v.date).toLowerCase()}.</p></div>
    </div>
    ${issues.length ? `<div class="section-title">Security settings</div><div class="list">${issues.map((i) => `<div class="list-item"><div class="ico ${i.severity === 'low' ? 'info' : i.severity === 'medium' ? 'warn' : 'threat'}">${icon(sevIcon[i.severity])}</div><div class="main"><b>${esc(i.title)}</b><span>${esc(i.detail)}</span></div>${sevPill(i.severity)}${i.fix && i.fix.type === 'open' ? `<button class="btn sm" data-action="open-url" data-arg="${esc(i.fix.arg)}">Fix</button>` : ''}</div>`).join('')}</div>` : ''}
    ${v.apps.length ? `<div class="section-title">Outdated apps (${v.apps.length}) <a data-action="vuln-update-all">Update all</a></div>
      <div class="list"><table class="tbl"><thead><tr><th>App</th><th>Installed</th><th>Available</th><th></th></tr></thead><tbody>
      ${v.apps.map((a) => { const u = S.appUpdating[a.id]; return `<tr><td><b>${esc(a.name)}</b><div class="threat-details">${esc(a.id)}</div></td><td>${esc(a.version)}</td><td>${esc(a.available)}</td><td><div class="actions">${u === 'busy' ? `<span class="pill">${icon('refresh', 'spinning')}Updating…</span>` : u === 'done' ? '<span class="pill ok">Updated</span>' : u === 'failed' ? '<span class="pill high">Failed</span>' : `<button class="btn sm primary" data-action="vuln-update" data-arg="${esc(a.id)}">Update</button>`}</div></td></tr>`; }).join('')}
      </tbody></table></div>` : ''}
  </div>`;
};

PAGES.safefiles = () => {
  const vf = S.vaultFiles;
  if (!vf) { api.invoke('vault:list').then((r) => { S.vaultFiles = r; render(); }).catch(() => {}); }
  const st = (vf && vf.stats) || S.vault || {};
  return `<div class="page">
    <div class="page-head"><div><h1>Safe Files</h1><p>Protected backups of your documents, kept by Ransomware Remediation. Ransomware running on your account cannot reach them.</p></div></div>
    <div class="grid g3" style="margin-bottom:16px">
      <div class="stat"><small>Files protected</small><b>${num(st.files)}</b></div>
      <div class="stat"><small>Backup size</small><b>${bytes(st.bytes)}</b></div>
      <div class="stat"><small>Storage limit</small><b>${bytes(st.capBytes)}</b></div>
    </div>
    ${!vf ? `<div class="list"><div class="empty">${icon('refresh', 'spinning')}<div>Loading…</div></div></div>` : vf.files.length ? `<div class="list"><table class="tbl"><thead><tr><th>File</th><th>Versions</th><th>Last backup</th><th></th></tr></thead><tbody>
      ${vf.files.slice(0, 300).map((f, i) => `<tr><td class="path" style="color:var(--text)">${esc(f.path)}</td><td>${f.versions.length}</td><td>${ago(f.versions[0].date)}</td><td><div class="actions"><button class="btn sm" data-action="vault-restore" data-i="${i}">${icon('undo')}Restore copy</button></div></td></tr>`).join('')}
    </tbody></table></div>` : `<div class="list"><div class="empty">${icon('archive')}<div>No backups yet. Documents in Documents, Desktop, Pictures, Videos and Music are backed up automatically.</div></div></div>`}
  </div>`;
};

function render() {
  renderSidebar();
  const c = $('#content');
  const top = c.scrollTop;
  c.innerHTML = (PAGES[S.page] || PAGES.dashboard)();
  c.scrollTop = top;
}
function nav(page) { if (page === 'safefiles') S.vaultFiles = null; if (S.page !== page) { S.page = page; $('#content').scrollTop = 0; } render(); if (page === 'notifications') setTimeout(async () => { S.events = await api.invoke('events:read'); renderSidebar(); }, 1500); }

// ------------------------------------------------------------ actions
async function setSetting(patch) { S.settings = await api.invoke('settings:set', patch); render(); }
async function startScan(opts) {
  const r = await api.invoke('scan:start', opts);
  if (r && r.error) { toast('warn', r.error); nav('scan'); }
}

const ACTIONS = {
  nav: (el) => nav(el.dataset.arg),
  scan: (el) => startScan({ type: el.dataset.arg }),
  'custom-scan': async () => { const p = await api.invoke('pick', 'folder'); if (p.length) startScan({ type: 'custom', paths: p }); },
  'scan-pause': async () => { S.scan.paused = await api.invoke('scan:pause'); render(); },
  'scan-stop': async () => { if (await confirmBox('Stop scan?', 'The scan will stop and you will see the results found so far.', 'Stop scan', true)) api.invoke('scan:stop'); },
  'scan-close': () => { S.scanResult = null; render(); },
  'toggle-susp': () => { S.showSuspicious = !S.showSuspicious; render(); },
  susp: async (el) => {
    const x = S.scanResult.suspicious[+el.dataset.i];
    const r = await api.invoke('threat:action', { action: el.dataset.arg, threat: { ...x, severity: 'low', name: x.name || 'Suspicious' } });
    if (r.ok) { x.status = 'done'; x.result = r.status; toast('success', `Item ${r.status}`, x.file); refreshLists(); } else toast('warn', 'Action failed', r.error);
    render();
  },
  reveal: (el) => api.invoke('app:reveal', el.dataset.arg),
  threat: async (el) => {
    const t = S.scanResult.threats[+el.dataset.i];
    const action = el.dataset.arg;
    if (action === 'delete' && !(await confirmBox('Delete file permanently?', t.file, 'Delete', true))) return;
    const r = await api.invoke('threat:action', { action, threat: t });
    if (r.ok) { t.status = r.status; toast('success', `Threat ${r.status}`, t.name); refreshLists(); } else toast('warn', 'Action failed', r.error);
    render();
  },
  'resolve-all': async () => {
    for (const t of S.scanResult.threats.filter((x) => x.status === 'unresolved')) {
      if (t.pid) { const k = await api.invoke('threat:action', { action: 'kill', threat: t }); if (k.ok) t.status = k.status; }
      if (!t.file) continue;
      const r = await api.invoke('threat:action', { action: 'quarantine', threat: t });
      if (r.ok) t.status = 'quarantined'; else t.error = r.error;
    }
    await refreshLists(); render();
  },
  'q-restore': async (el) => { if (await confirmBox('Restore this file?', 'Only restore files you are sure are safe. The file will be returned to its original location.', 'Restore')) { S.quarantine = await api.invoke('quarantine:restore', el.dataset.arg); toast('info', 'File restored'); render(); } },
  'q-delete': async (el) => { S.quarantine = await api.invoke('quarantine:delete', el.dataset.arg); render(); },
  'q-clear': async () => { if (await confirmBox('Delete all quarantined items?', 'This permanently deletes every item in quarantine.', 'Delete all', true)) { for (const q of [...S.quarantine]) S.quarantine = await api.invoke('quarantine:delete', q.id); render(); } },
  'events-clear': async () => { S.events = await api.invoke('events:clear'); render(); },
  'events-resolve': async () => { S.events = await api.invoke('events:resolve'); render(); },
  'notif-filter': (el) => { S.notifFilter = el.dataset.arg; render(); },
  'settings-tab': (el) => { S.settingsTab = el.dataset.arg; nav('settings'); },
  set: (el) => setSetting({ [el.dataset.key]: el.dataset.arg }),
  'enable-realtime': () => setSetting({ realtime: true }),
  'enable-all': () => setSetting({ realtime: true, ransomwareShield: true, startupGuard: true, processGuard: true, amsiProtection: true }),
  'update-defs': async () => { S.defsUpdating = true; render(); await api.invoke('defs:update'); },
  'check-update': async () => { S.update = await api.invoke('app:checkUpdate'); render(); },
  'install-update': () => api.invoke('app:installUpdate'),
  'open-url': (el) => api.invoke('app:openExternal', el.dataset.arg),
  'vuln-scan': async () => { S.vuln = { running: true }; render(); try { S.vuln = await api.invoke('vuln:scan'); } catch (e) { S.vuln = null; toast('warn', 'Scan failed', e.message); } render(); },
  'vuln-update': async (el) => {
    const id = el.dataset.arg; S.appUpdating[id] = 'busy'; render();
    const r = await api.invoke('vuln:update', id).catch(() => ({ ok: false }));
    S.appUpdating[id] = r.ok ? 'done' : 'failed'; render();
  },
  'vuln-update-all': async () => { for (const a of (S.vuln.apps || [])) if (!S.appUpdating[a.id]) await ACTIONS['vuln-update']({ dataset: { arg: a.id } }); },
  'vault-restore': async (el) => {
    const f = S.vaultFiles.files[+el.dataset.i];
    try { const to = await api.invoke('vault:restore', { path: f.path }); toast('success', 'Backup restored', to); } catch (e) { toast('warn', 'Restore failed', e.message); }
  },
  'add-excl': async (el) => { const p = await api.invoke('pick', el.dataset.arg); if (p.length) setSetting({ exclusions: [...new Set([...(S.settings.exclusions || []), ...p])] }); },
  'rm-excl': (el) => { const ex = [...S.settings.exclusions]; ex.splice(+el.dataset.arg, 1); setSetting({ exclusions: ex }); },
};

document.addEventListener('click', (e) => {
  const w = e.target.closest('[data-win]');
  if (w) { api.invoke('win', w.dataset.win); return; }
  const el = e.target.closest('[data-action]');
  if (el && ACTIONS[el.dataset.action]) ACTIONS[el.dataset.action](el);
});

document.addEventListener('change', async (e) => {
  const el = e.target;
  if (el.dataset.setting) {
    let v = el.type === 'checkbox' ? el.checked : el.value;
    if (el.dataset.setting === 'vaultCapGB') v = Number(v);
    if (el.type === 'checkbox' && !v && ['realtime', 'ransomwareShield', 'amsiProtection', 'processGuard'].includes(el.dataset.setting)) {
      if (!(await confirmBox('Turn off protection?', 'Your device will be more vulnerable to threats while this is off.', 'Turn off', true))) { el.checked = true; return; }
    }
    setSetting({ [el.dataset.setting]: v });
  } else if (el.dataset.schedule) {
    const k = el.dataset.schedule;
    const v = el.type === 'checkbox' ? el.checked : k === 'day' ? Number(el.value) : el.value;
    setSetting({ schedule: { ...S.settings.schedule, [k]: v } });
  }
});

// Drag & drop scanning
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('drop', (e) => {
  e.preventDefault();
  const paths = [...(e.dataTransfer.files || [])].map((f) => api.pathForFile && api.pathForFile(f)).filter(Boolean);
  if (paths.length) startScan({ type: 'custom', paths });
});

async function refreshLists() {
  const st = await api.invoke('state');
  Object.assign(S, { settings: st.settings, events: st.events, history: st.history, quarantine: st.quarantine, defs: st.defs, rtStats: st.rtStats || {}, connected: st.connected !== false, web: st.web || {}, vault: st.vault || {} });
}

// ------------------------------------------------------------ live events
api.on('scan-started', (p) => { S.scan = { label: p.label, stats: null, threats: [], paused: false }; S.scanResult = null; S.showSuspicious = false; nav('scan'); });
api.on('scan-progress', (st) => { if (!S.scan) return; S.scan.stats = st; updateScanDom(); });
api.on('scan-threat', (t) => { if (!S.scan) return; S.scan.threats.push(t); if (S.page === 'scan' && $('#liveThreats')) $('#liveThreats').innerHTML = liveThreats(); });
api.on('scan-done', async (r) => { S.scan = null; S.scanResult = r; await refreshLists(); render(); });
api.on('scan-error', (e) => { S.scan = null; toast('warn', 'Scan failed', e); render(); });
api.on('event', (e) => { S.events.unshift(e); renderSidebar(); if (['dashboard', 'notifications'].includes(S.page)) render(); });
api.on('rt-threat', async (t) => { toast('threat', `Threat ${t.action === 'detected' ? 'detected' : 'blocked'}: ${t.name}`, `${t.file || t.path} — ${t.action}`, 9000); await refreshLists(); if (!S.scan) render(); });
api.on('defs-status', (d) => { S.defsUpdating = d.status === 'updating'; if (d.info) S.defs = d.info; if (d.status !== 'updating') refreshLists().then(() => !S.scan && render()); else renderSidebar(); });
api.on('update-status', (u) => { S.update = u; if (S.page === 'settings') render(); });
api.on('settings', (s) => { S.settings = s; if (!S.scan || S.page !== 'scan') render(); });
api.on('navigate', (p) => nav(p));
api.on('service', async (m) => { S.connected = m.connected; if (m.connected) await refreshLists(); render(); toast(m.connected ? 'success' : 'threat', m.connected ? 'Protection service reconnected' : 'Protection service stopped'); });
api.on('vuln', (v) => { S.vuln = v; if (S.page === 'vulnerabilities') render(); });
api.on('toast', (t) => toast(t.level, t.text));

// ------------------------------------------------------------ boot
(async () => {
  $('#tbLogo').innerHTML = MOTH_LOGO('tb');
  const st = await api.invoke('state');
  Object.assign(S, { settings: st.settings, defs: st.defs || {}, events: st.events || [], history: st.history || [], quarantine: st.quarantine || [], version: st.version, update: st.update, platform: st.platform, rtStats: st.rtStats || {},
    connected: st.connected !== false, mode: st.mode, web: st.web || {}, vault: st.vault || {}, vuln: st.vuln });
  if (st.scan) { S.scan = { label: st.scan.label, stats: st.scan.stats, threats: st.scan.threats, paused: st.scan.paused }; S.page = 'scan'; }
  render();
  setInterval(() => { if (!S.scan && ['dashboard'].includes(S.page)) refreshLists().then(render); }, 30000);
})();
