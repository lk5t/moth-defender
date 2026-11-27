'use strict';
// Static heuristic analysis. Each indicator adds weighted points; the total score
// is compared against the sensitivity threshold to produce a generic detection.
const path = require('path');
const { entropy } = require('./pe');

const EXEC_EXT = new Set(['.exe', '.scr', '.com', '.pif', '.cpl', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.ps1', '.lnk', '.msi', '.jar', '.dll', '.sys']);
const DOC_DECOY = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp4|mp3|rtf|csv)$/i;

const API_GROUPS = [
  { id: 'inject', label: 'Remote process injection APIs', points: 35, need: 3,
    apis: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'CreateRemoteThreadEx', 'NtCreateThreadEx', 'QueueUserAPC', 'NtWriteVirtualMemory', 'RtlCreateUserThread', 'SetThreadContext'] },
  { id: 'hollow', label: 'Process hollowing APIs', points: 30, need: 3,
    apis: ['NtUnmapViewOfSection', 'ZwUnmapViewOfSection', 'SetThreadContext', 'Wow64SetThreadContext', 'ResumeThread', 'GetThreadContext'] },
  { id: 'keylog', label: 'Keystroke capture APIs', points: 20, need: 2,
    apis: ['SetWindowsHookExA', 'SetWindowsHookExW', 'GetAsyncKeyState', 'GetKeyboardState', 'GetForegroundWindow', 'MapVirtualKeyA'] },
  { id: 'antidbg', label: 'Anti-debugging checks', points: 4, need: 3,
    apis: ['CheckRemoteDebuggerPresent', 'NtQueryInformationProcess', 'NtSetInformationThread', 'OutputDebugStringA'] },
  { id: 'crypto', label: 'Bulk file encryption capability', points: 12, need: 3,
    apis: ['CryptEncrypt', 'CryptGenKey', 'CryptImportKey', 'BCryptEncrypt', 'FindFirstFileW', 'FindNextFileW', 'MoveFileExW'] },
  { id: 'priv', label: 'Privilege escalation / token manipulation', points: 10, need: 2,
    apis: ['AdjustTokenPrivileges', 'OpenProcessToken', 'LookupPrivilegeValueA', 'LookupPrivilegeValueW', 'ImpersonateLoggedOnUser', 'DuplicateTokenEx'] },
  { id: 'net', label: 'Raw network download', points: 6, need: 2,
    apis: ['URLDownloadToFileA', 'URLDownloadToFileW', 'InternetOpenUrlA', 'InternetReadFile', 'WinHttpOpen', 'WSAStartup'] },
];

const PACKER_SECTIONS = /^(upx\d?|\.aspack|\.adata|\.mpress\d|\.petite|\.nsp\d|\.themida|\.vmp\d|\.enigma\d?|\.packed|\.perplex|\.yp|pebundle|\.ccg|\.boom|kkrunchy)$/i;

const STRING_INDICATORS = [
  { re: /vssadmin(\.exe)?\s+delete\s+shadows/i, label: 'Deletes volume shadow copies', points: 45 },
  { re: /wmic\s+shadowcopy\s+delete/i, label: 'Deletes shadow copies via WMIC', points: 45 },
  { re: /bcdedit[^\n]{0,40}recoveryenabled\s+no/i, label: 'Disables Windows recovery', points: 35 },
  { re: /wbadmin\s+delete\s+(catalog|systemstatebackup)/i, label: 'Deletes backup catalog', points: 35 },
  { re: /your (important )?files (have been|are) encrypted/i, label: 'Ransom note text', points: 40 },
  { re: /Set-MpPreference\s+-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection)/i, label: 'Disables Microsoft Defender', points: 40 },
  { re: /Add-MpPreference\s+-Exclusion(Path|Process|Extension)/i, label: 'Adds antivirus exclusions', points: 35 },
  { re: /\\Google\\Chrome\\User Data\\[^\n]{0,30}Login Data/i, label: 'Accesses browser saved passwords', points: 20 },
  { re: /\\Local State[\s\S]{0,400}encrypted_key|encrypted_key[\s\S]{0,400}\\Local State/i, label: 'Extracts browser master key', points: 25 },
  { re: /wallet\.dat|\\Exodus\\exodus\.wallet|\\Electrum\\wallets/i, label: 'Targets cryptocurrency wallets', points: 20 },
  { re: /discord(app)?\.com\/api\/webhooks\//i, label: 'Discord webhook exfiltration', points: 20 },
  { re: /api\.telegram\.org\/bot/i, label: 'Telegram bot exfiltration', points: 15 },
  { re: /\\Microsoft\\Windows\\CurrentVersion\\Run\b/i, label: 'Registry autorun persistence', points: 8 },
  { re: /schtasks(\.exe)?\s+\/create/i, label: 'Creates scheduled tasks', points: 10 },
  { re: /[a-z2-7]{56}\.onion|[a-z2-7]{16}\.onion/i, label: 'Tor hidden-service address', points: 20 },
  { re: /\bxmrig\b|stratum\+tcp:\/\//i, label: 'Cryptocurrency miner', points: 30 },
  { re: /\bmimikatz\b|sekurlsa::/i, label: 'Credential dumping tool', points: 50 },
  { re: /netsh\s+advfirewall\s+set\s+\w+\s+state\s+off/i, label: 'Disables Windows firewall', points: 30 },
  { re: /reg(\.exe)?\s+add[^\n]{0,120}DisableTaskMgr/i, label: 'Disables Task Manager', points: 30 },
];

const SCRIPT_INDICATORS = [
  { re: /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}/i, label: 'Encoded PowerShell command', points: 35 },
  { re: /-w(indowstyle)?\s+h(idden)?\b/i, label: 'Hidden window execution', points: 15 },
  { re: /-ep\s+bypass|-executionpolicy\s+bypass/i, label: 'Execution policy bypass', points: 12 },
  { re: /\b(IEX|Invoke-Expression)\b/i, label: 'Dynamic code execution (IEX)', points: 15 },
  { re: /\[System\.Convert\]::FromBase64String|FromBase64String\(/i, label: 'Base64 payload decoding', points: 12 },
  { re: /(New-Object\s+(System\.)?Net\.WebClient|Invoke-WebRequest|\biwr\b|Start-BitsTransfer|DownloadString|DownloadFile|DownloadData)/i, label: 'Downloads remote content', points: 15 },
  { re: /\[Reflection\.Assembly\]::Load|Assembly\]::Load\(/i, label: 'In-memory .NET assembly loading', points: 25 },
  { re: /VirtualAlloc[\s\S]{0,300}(CreateThread|Marshal\]::Copy)/i, label: 'Shellcode loader pattern', points: 40 },
  { re: /AmsiUtils|amsiInitFailed|AmsiScanBuffer/i, label: 'AMSI bypass attempt', points: 45 },
  { re: /WScript\.Shell[\s\S]{0,800}\.Run\b/i, label: 'Executes commands via WScript.Shell', points: 15 },
  { re: /(MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP)[\s\S]{0,1500}ADODB\.Stream/i, label: 'Download-and-save dropper', points: 40 },
  { re: /certutil(\.exe)?\s+(-urlcache|-decode)/i, label: 'Abuses certutil (LOLBin)', points: 30 },
  { re: /bitsadmin(\.exe)?\s+\/transfer/i, label: 'Abuses bitsadmin (LOLBin)', points: 25 },
  { re: /mshta(\.exe)?\s+(https?:|vbscript:|javascript:)/i, label: 'Abuses mshta (LOLBin)', points: 30 },
  { re: /regsvr32(\.exe)?\s+[^\n]{0,40}\/i:https?:/i, label: 'Squiblydoo regsvr32 abuse', points: 40 },
  { re: /rundll32(\.exe)?\s+[^\n]{0,80}javascript:/i, label: 'rundll32 script execution', points: 40 },
  { re: /String\.fromCharCode\(([\d\s,]{200,})\)/i, label: 'Heavy char-code obfuscation', points: 20 },
  { re: /(Chr\(\d+\)\s*&\s*){15,}/i, label: 'Heavy Chr() obfuscation', points: 20 },
  { re: /\beval\s*\(\s*(unescape|atob|function\s*\(p,a,c,k,e)/i, label: 'Packed/obfuscated eval', points: 25 },
  { re: /Auto(Open|_Open|Exec)|Document_Open|Workbook_Open/i, label: 'Auto-executing macro', points: 12 },
  { re: /\bShell\s*\(|CreateObject\(\s*"(WScript\.Shell|Shell\.Application)"/i, label: 'Macro spawns shell', points: 18 },
];

function base64Blob(text) {
  const m = text.match(/[A-Za-z0-9+/]{2000,}={0,2}/);
  return !!m;
}

function nameIndicators(filePath) {
  const out = [];
  const base = path.basename(filePath);
  const ext = path.extname(base).toLowerCase();
  // "decisive" indicators are tricks with no legitimate use; they alone justify a detection.
  if (/[\u202E\u202D]/.test(base) && EXEC_EXT.has(ext)) out.push({ label: 'Right-to-left override in file name (extension spoofing)', points: 85, decisive: true });
  if (EXEC_EXT.has(ext)) {
    const stem = base.slice(0, -ext.length);
    if (DOC_DECOY.test(stem) && !['.dll', '.sys', '.msi', '.lnk'].includes(ext)) out.push({ label: `Double extension disguise (${stem.slice(stem.lastIndexOf('.'))}${ext})`, points: 75, decisive: true });
    if (/\s{8,}/.test(stem)) out.push({ label: 'Padded file name hides real extension', points: 30 });
  }
  return out;
}

function peIndicators(pe, buf) {
  const out = [];
  const allFns = new Set();
  for (const fns of Object.values(pe.imports)) for (const f of fns) allFns.add(f);

  for (const g of API_GROUPS) {
    const present = g.apis.filter((a) => allFns.has(a));
    if (present.length >= g.need) out.push({ label: `${g.label} (${present.slice(0, 4).join(', ')})`, points: g.points });
  }

  const packerSec = pe.sections.find((s) => PACKER_SECTIONS.test(s.name));
  if (packerSec) out.push({ label: `Packed with known packer (${packerSec.name})`, points: 15 });

  const hiEntExec = pe.sections.filter((s) => s.executable && s.entropy > 7.2 && s.rawSize > 4096);
  if (hiEntExec.length) out.push({ label: `Encrypted/compressed code section (entropy ${hiEntExec[0].entropy.toFixed(2)})`, points: 18 });

  const wx = pe.sections.filter((s) => s.executable && s.writable);
  if (wx.length) out.push({ label: `Writable + executable section (${wx[0].name || '?'})`, points: 12 });

  if (pe.importCount > 0 && pe.importCount < 6 && !pe.hasDotNet && !pe.isDll) out.push({ label: `Very small import table (${pe.importCount} imports)`, points: 12 });
  if (pe.importCount === 0 && !pe.hasDotNet && !pe.isDriver) out.push({ label: 'No import table (manual API resolution)', points: 15 });

  if (pe.epSectionIndex === -1 && pe.sections.length) out.push({ label: 'Entry point outside any section', points: 25 });
  else if (pe.epSectionIndex > 0 && pe.epSectionIndex === pe.sections.length - 1 && pe.sections.length > 2) out.push({ label: 'Entry point in last section', points: 15 });

  const zeroRaw = pe.sections.filter((s) => s.rawSize === 0 && s.vsize > 0x10000 && s.executable);
  if (zeroRaw.length) out.push({ label: 'Executable section unpacked at runtime', points: 12 });

  const nowSec = Date.now() / 1000;
  if (pe.timestamp > nowSec + 86400 * 2) out.push({ label: 'Compile timestamp in the future', points: 5 });

  if (pe.overlaySize > 1024) {
    const ov = buf.subarray(pe.overlayOffset, Math.min(buf.length, pe.overlayOffset + 1024 * 1024));
    const mz = ov.indexOf(Buffer.from('MZ'));
    if (mz !== -1 && ov.indexOf(Buffer.from('PE\0\0'), mz) !== -1 && ov.indexOf(Buffer.from('This program cannot be run'), mz) !== -1) {
      out.push({ label: 'Embedded executable in overlay (dropper)', points: 18 });
    }
    if (entropy(ov) > 7.6 && pe.overlaySize > buf.length * 0.5) out.push({ label: 'Large encrypted overlay payload', points: 10 });
  }
  if (pe.isDriver && !pe.hasSignature) out.push({ label: 'Unsigned kernel driver', points: 30 });

  return out;
}

function analyze({ filePath, buf, text, kind, pe }) {
  const indicators = [...nameIndicators(filePath)];
  if (pe) indicators.push(...peIndicators(pe, buf));
  if (kind === 'pe' || kind === 'script' || kind === 'office' || kind === 'lnk') {
    for (const s of STRING_INDICATORS) if (s.re.test(text)) indicators.push({ label: s.label, points: s.points });
  }
  if (kind === 'script' || kind === 'office' || kind === 'lnk') {
    for (const s of SCRIPT_INDICATORS) if (s.re.test(text)) indicators.push({ label: s.label, points: s.points });
    if (base64Blob(text)) indicators.push({ label: 'Large embedded base64 blob', points: 12 });
  }
  const score = indicators.reduce((a, b) => a + b.points, 0);
  return { score, indicators };
}

function classify(score, indicators, kind) {
  const l = indicators.map((i) => i.label).join(' ');
  if (/ransom|shadow|recovery|backup catalog|Bulk file encryption/i.test(l) && score >= 70) return 'Heur.Moth.Ransom';
  if (/browser|wallet|webhook|Telegram/i.test(l)) return 'Heur.Moth.Stealer';
  if (/injection|hollowing|Shellcode/i.test(l)) return 'Heur.Moth.Injector';
  if (/Keystroke/i.test(l)) return 'Heur.Moth.Keylogger';
  if (/miner/i.test(l)) return 'Heur.Moth.CoinMiner';
  if (/Defender|exclusions|AMSI|firewall|Task Manager/i.test(l)) return 'Heur.Moth.TamperAV';
  if (/extension|disguise|Padded/i.test(l)) return 'Heur.Moth.Disguised';
  if (kind === 'script' || kind === 'lnk') return 'Heur.Moth.Script.Downloader';
  if (kind === 'office') return 'Heur.Moth.Macro';
  return 'Heur.Moth.Generic';
}

module.exports = { analyze, classify };
