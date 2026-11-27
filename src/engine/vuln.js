'use strict';
// Vulnerability assessment: outdated software, missing Windows updates and risky settings.
// Read-only checks; fixes run only when the user clicks them.
const os = require('os');
const { execFile } = require('child_process');

const isWin = process.platform === 'win32';

function run(cmd, args, timeout = 120000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { windowsHide: true, timeout, maxBuffer: 32 * 1024 * 1024 }, (err, stdout) => resolve(String(stdout || '')));
  });
}
const ps = (script, timeout) => run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], timeout);
async function regValue(key, name) {
  const out = await run('reg.exe', ['query', key, '/v', name], 15000);
  const m = out.match(new RegExp(`${name}\\s+REG_\\w+\\s+(\\S+)`, 'i'));
  if (!m) return null;
  return m[1].startsWith('0x') ? parseInt(m[1], 16) : m[1];
}

// Parse `winget upgrade` table output using the header's column positions.
function parseWinget(out) {
  // winget draws a spinner using carriage returns; keep only what remains visible on each line.
  const lines = out.split('\n').map((l) => l.replace(/\r$/, '')).map((l) => l.slice(l.lastIndexOf('\r') + 1));
  const hi = lines.findIndex((l) => /\bName\b/.test(l) && /\bId\b/.test(l) && /\bVersion\b/.test(l) && /\bAvailable\b/.test(l));
  if (hi === -1) return [];
  const h = lines[hi];
  const col = { id: h.indexOf('Id'), ver: h.indexOf('Version'), avail: h.indexOf('Available'), src: h.indexOf('Source') };
  const apps = [];
  for (const l of lines.slice(hi + 2)) {
    if (!l.trim() || /upgrades? available|package\(s\) have version numbers|explicit targeting/i.test(l)) break;
    if (l.length < col.avail) continue;
    const name = l.slice(0, col.id).trim();
    const id = l.slice(col.id, col.ver).trim();
    const version = l.slice(col.ver, col.avail).trim();
    const available = l.slice(col.avail, col.src > 0 ? col.src : undefined).trim();
    if (id && available && !/\s/.test(id)) apps.push({ name, id, version, available });
  }
  return apps;
}

async function scan() {
  if (!isWin) return { supported: false, items: [], apps: [] };
  const items = [];
  const add = (severity, id, title, detail, fix) => items.push({ id, severity, title, detail, fix });

  const [wingetOut, hotfix, fw] = await Promise.all([
    run('winget', ['upgrade', '--include-unknown', '--accept-source-agreements', '--disable-interactivity'], 180000),
    ps('$h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($h) { [int]((Get-Date) - $h.InstalledOn).TotalDays }', 60000),
    ps('Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress', 30000),
  ]);

  const apps = parseWinget(wingetOut);
  if (apps.length) add(apps.length > 5 ? 'high' : 'medium', 'apps', `${apps.length} app${apps.length > 1 ? 's are' : ' is'} out of date`, 'Outdated software is the most common way attackers get in. Update to get the latest security fixes.', { type: 'apps' });

  const build = Number(os.release().split('.')[2] || 0);
  if (build && build < 22000) add('high', 'win10', 'Windows 10 no longer receives security updates', 'Microsoft ended Windows 10 support in October 2025. Upgrade to Windows 11 or enrol in Extended Security Updates.', { type: 'open', arg: 'ms-settings:windowsupdate' });

  const days = parseInt(hotfix, 10);
  if (!Number.isNaN(days) && days > 45) add('high', 'updates', `Windows hasn't installed an update in ${days} days`, 'Security patches are released monthly. Check Windows Update.', { type: 'open', arg: 'ms-settings:windowsupdate' });

  try {
    const profiles = JSON.parse(fw);
    const off = (Array.isArray(profiles) ? profiles : [profiles]).filter((p) => p.Enabled === false || p.Enabled === 0).map((p) => p.Name);
    if (off.length) add('high', 'firewall', `Windows Firewall is off (${off.join(', ')})`, 'The firewall blocks unsolicited network connections to your PC.', { type: 'open', arg: 'windowsdefender://network' });
  } catch (_) { /* unknown */ }

  const sysPol = 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';
  const [lua, consent, smb1, rdp, guestOut] = await Promise.all([
    regValue(sysPol, 'EnableLUA'), regValue(sysPol, 'ConsentPromptBehaviorAdmin'),
    regValue('HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10', 'Start'),
    regValue('HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server', 'fDenyTSConnections'),
    run('net.exe', ['user', 'guest'], 15000),
  ]);
  if (lua === 0) add('high', 'uac', 'User Account Control is disabled', 'Without UAC every program runs with full administrator rights.', { type: 'open', arg: 'UserAccountControlSettings.exe' });
  else if (consent === 0) add('medium', 'uac-prompt', 'Administrator actions run without asking', 'UAC is set to never notify, so malware can elevate silently.', { type: 'open', arg: 'UserAccountControlSettings.exe' });
  if (smb1 !== null && smb1 !== 4) add('high', 'smb1', 'The outdated SMBv1 protocol is enabled', 'SMBv1 was exploited by WannaCry and NotPetya. Turn it off in Windows Features.', { type: 'open', arg: 'optionalfeatures.exe' });
  if (rdp === 0) add('low', 'rdp', 'Remote Desktop is enabled', 'Only keep Remote Desktop on if you use it. Exposed RDP is a common ransomware entry point.', { type: 'open', arg: 'ms-settings:remotedesktop' });
  if (/Account active\s+Yes/i.test(guestOut)) add('medium', 'guest', 'The Guest account is enabled', 'Anyone can sign in to this PC without a password.', { type: 'open', arg: 'lusrmgr.msc' });

  const rank = { high: 0, medium: 1, low: 2 };
  items.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return { supported: true, items, apps, date: new Date().toISOString() };
}

async function updateApp(id) {
  if (!/^[\w.+-]+$/.test(id)) throw new Error('Invalid package id');
  const out = await run('winget', ['upgrade', '--id', id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'], 15 * 60 * 1000);
  return { ok: /Successfully installed|No applicable update|No newer package/i.test(out), output: out.split(/\r?\n/).filter((l) => l.trim()).slice(-3).join('\n') };
}

module.exports = { scan, updateApp, parseWinget };
