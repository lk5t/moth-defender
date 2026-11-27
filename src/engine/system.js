'use strict';
// System inspection helpers: running processes, autorun entries, scan locations, Authenticode.
const { execFile } = require('child_process');
const os = require('os');
const path = require('path');
const fs = require('fs');

const isWin = process.platform === 'win32';

function run(cmd, args, timeout = 60000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { windowsHide: true, timeout, maxBuffer: 64 * 1024 * 1024 }, (err, stdout) => resolve(err && !stdout ? '' : String(stdout)));
  });
}

function ps(script, timeout) {
  return run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], timeout);
}

function parseJSONList(out) {
  try { const v = JSON.parse(out); return Array.isArray(v) ? v : v ? [v] : []; } catch (_) { return []; }
}

async function listProcesses() {
  if (isWin) {
    const out = await ps('Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress');
    return parseJSONList(out).map((p) => ({ pid: p.ProcessId, ppid: p.ParentProcessId, name: p.Name, path: p.ExecutablePath, cmd: p.CommandLine }));
  }
  const out = await run('ps', ['-eo', 'pid=,ppid=,comm=,args=']);
  return out.split('\n').filter(Boolean).map((l) => {
    const m = l.trim().match(/^(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/);
    if (!m) return null;
    let exe = null;
    try { exe = fs.readlinkSync(`/proc/${m[1]}/exe`); } catch (_) { /* no access */ }
    return { pid: +m[1], ppid: +m[2], name: m[3], path: exe, cmd: m[4] };
  }).filter(Boolean);
}

const RUN_KEYS = [
  'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
  'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
  'HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run',
];

// Extract an executable path from an autorun command string.
function exeFromCommand(cmd) {
  if (!cmd) return null;
  const expanded = cmd.replace(/%([^%]+)%/g, (_, v) => process.env[v] || process.env[v.toUpperCase()] || `%${v}%`);
  const q = expanded.match(/^\s*"([^"]+)"/);
  if (q) return q[1];
  const m = expanded.match(/^\s*(.+?\.(exe|bat|cmd|vbs|js|ps1|scr|com|dll))\b/i);
  return m ? m[1] : expanded.split(' ')[0];
}

async function listAutoruns() {
  const items = [];
  if (isWin) {
    for (const key of RUN_KEYS) {
      const out = await run('reg.exe', ['query', key], 15000);
      for (const line of out.split(/\r?\n/)) {
        const m = line.match(/^\s{4}(.+?)\s{4}REG_(?:EXPAND_)?SZ\s{4}(.*)$/);
        if (m) items.push({ source: key, name: m[1], command: m[2], path: exeFromCommand(m[2]) });
      }
    }
  }
  for (const dir of startupFolders()) {
    try {
      for (const f of fs.readdirSync(dir)) {
        if (f.toLowerCase() === 'desktop.ini') continue;
        items.push({ source: dir, name: f, command: path.join(dir, f), path: path.join(dir, f) });
      }
    } catch (_) { /* missing */ }
  }
  return items;
}

function startupFolders() {
  if (!isWin) return [path.join(os.homedir(), '.config', 'autostart')];
  return [
    path.join(process.env.APPDATA || '', 'Microsoft\\Windows\\Start Menu\\Programs\\Startup'),
    path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft\\Windows\\Start Menu\\Programs\\Startup'),
  ];
}

function quickScanLocations() {
  const home = os.homedir();
  const list = [
    path.join(home, 'Downloads'), path.join(home, 'Desktop'), os.tmpdir(), ...startupFolders(),
  ];
  if (isWin) {
    const appdata = process.env.APPDATA, local = process.env.LOCALAPPDATA, pd = process.env.ProgramData;
    if (appdata) list.push(path.join(appdata, 'Microsoft\\Windows\\Start Menu'), appdata);
    if (local) list.push(path.join(local, 'Temp'));
    if (pd) list.push(path.join(pd, 'Microsoft\\Windows\\Start Menu\\Programs'));
    list.push(path.join(process.env.windir || 'C:\\Windows', 'Tasks'));
    list.push(path.join(process.env.PUBLIC || 'C:\\Users\\Public'));
  }
  return [...new Set(list)].filter((p) => { try { return fs.statSync(p).isDirectory(); } catch (_) { return false; } });
}

function fullScanLocations() {
  if (!isWin) return ['/'];
  const drives = [];
  for (let c = 67; c <= 90; c++) {
    const d = String.fromCharCode(c) + ':\\';
    try { fs.accessSync(d); drives.push(d); } catch (_) { /* no drive */ }
  }
  return drives.length ? drives : ['C:\\'];
}

function realtimeLocations() {
  const home = os.homedir();
  const list = [path.join(home, 'Downloads'), path.join(home, 'Desktop'), path.join(home, 'Documents'), ...startupFolders()];
  if (isWin && process.env.LOCALAPPDATA) list.push(path.join(process.env.LOCALAPPDATA, 'Temp'));
  if (!isWin) list.push(os.tmpdir());
  return [...new Set(list)].filter((p) => { try { return fs.statSync(p).isDirectory(); } catch (_) { return false; } });
}

function protectedFolders() {
  const home = os.homedir();
  return ['Documents', 'Pictures', 'Desktop', 'Videos', 'Music'].map((d) => path.join(home, d)).filter((p) => fs.existsSync(p));
}

// Verify Authenticode signatures for a batch of files (Windows). Returns { path: {status, signer} }.
async function verifySignatures(files) {
  const res = {};
  if (!isWin || !files.length) return res;
  const list = files.map((f) => `'${f.replace(/'/g, "''")}'`).join(',');
  const out = await ps(`@(${list}) | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_; [pscustomobject]@{ P = $_; S = [string]$s.Status; N = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' } } } | ConvertTo-Json -Compress`, 120000);
  for (const r of parseJSONList(out)) res[r.P] = { status: r.S, signer: r.N };
  return res;
}

async function killProcess(pid) {
  if (isWin) await run('taskkill.exe', ['/PID', String(pid), '/T', '/F']);
  else { try { process.kill(pid, 'SIGKILL'); } catch (_) { /* gone */ } }
}

async function topWriters() {
  if (!isWin) return [];
  const out = await ps('Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.IDProcess -gt 4 -and $_.Name -ne "_Total" -and $_.Name -ne "Idle" } | Sort-Object IOWriteBytesPersec -Descending | Select-Object -First 8 IDProcess,Name,IOWriteBytesPersec | ConvertTo-Json -Compress', 20000);
  return parseJSONList(out).map((p) => ({ pid: p.IDProcess, name: p.Name, writeRate: p.IOWriteBytesPersec }));
}

// Remove a malicious autorun registry value (startup-folder items are handled as files).
async function removeAutorun(a) {
  if (!isWin || !a || !/^HK(CU|LM)\\/.test(a.source)) return false;
  const out = await run('reg.exe', ['delete', a.source, '/v', a.name, '/f'], 15000);
  return /success/i.test(out);
}

// Processes that must never be terminated, whatever a detection says.
const CRITICAL_PROCESSES = new Set(['system', 'idle', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe',
  'svchost.exe', 'explorer.exe', 'dwm.exe', 'fontdrvhost.exe', 'sihost.exe', 'ctfmon.exe', 'taskhostw.exe', 'msmpeng.exe', 'nissrv.exe', 'securityhealthservice.exe',
  'spoolsv.exe', 'searchindexer.exe', 'runtimebroker.exe', 'startmenuexperiencehost.exe', 'shellexperiencehost.exe', 'textinputhost.exe', 'conhost.exe',
  'audiodg.exe', 'wudfhost.exe', 'memory compression', 'moth defender.exe', 'mothdefender.exe']);
function isCriticalProcess(name, pid) {
  if (!pid || pid <= 4 || pid === process.pid || pid === process.ppid) return true;
  return CRITICAL_PROCESSES.has(String(name || '').toLowerCase());
}

// Safety net for automatic actions (manual actions by the user are always allowed):
//  - potentially unwanted apps are only reported
//  - inside the Windows directory only confirmed (curated hash) malware is auto-removed
function canAutoRemove(t) {
  if (!t.file) return false;
  if (t.category === 'pua') return false;
  if (t.confidence === 'confirmed' || t.category === 'test') return true;
  const win = (process.env.windir || process.env.SystemRoot || 'C:\\Windows').toLowerCase();
  return !(isWin && t.file.toLowerCase().startsWith(win + '\\'));
}

// Folders that are never scanned: other security products' data (their quarantines and
// signature databases contain malware patterns by design).
function securityProductDirs() {
  if (!isWin) return [];
  const pd = process.env.ProgramData || 'C:\\ProgramData';
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  return [path.join(pd, 'Microsoft\\Windows Defender'), path.join(pf, 'Windows Defender'), path.join(pd, 'Malwarebytes'),
    path.join(pd, 'Bitdefender'), path.join(pd, 'Kaspersky Lab'), path.join(pd, 'ESET'), path.join(pd, 'Avast Software'), path.join(pd, 'AVG'),
    path.join(pd, 'Norton'), path.join(pd, 'Sophos'), path.join(pd, 'CrowdStrike')];
}

module.exports = { removeAutorun, canAutoRemove, isCriticalProcess, securityProductDirs, listProcesses, listAutoruns, quickScanLocations, fullScanLocations, realtimeLocations, protectedFolders, verifySignatures, killProcess, topWriters, startupFolders, isWin };
