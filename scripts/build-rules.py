# Source of truth for definitions/rules.json (regexes written as raw strings).
# Run: python3 scripts/build-rules.py   — then bump definitions/version.json.
#
# FALSE-POSITIVE POLICY: a rule must require multiple independent malicious indicators.
# A single keyword that also appears in admin scripts, security tools, documentation or
# threat reports is never enough on its own.
import json, os

HIDDEN = r"-w(indowstyle)?\s+h(idden)?\b"
PUBLIC_IP_URL = r"https?://(?!10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}(\.\d{1,3}){3}"
BAD_HOSTS = r"(pastebin\.com/raw|paste\.ee/r/|hastebin\.com/raw|rentry\.co/\w+/raw|transfer\.sh/|temp\.sh/|0x0\.st/|cdn\.discordapp\.com/attachments/|media\.discordapp\.net/attachments/|\.ngrok(-free)?\.(io|app|dev)|\.trycloudflare\.com|\.duckdns\.org|filebin\.net/|anonfiles\.|gofile\.io/|bashupload\.com)"

def t(text, **kw): return {"text": text, **kw}
def r(regex, **kw): return {"regex": regex, **kw}

rules = [
 {"name": "AMSI-Test-Sample (not malware)", "severity": "low", "category": "test", "targets": ["script"],
  "description": "Microsoft's harmless AMSI test string, used to verify script protection",
  "strings": {"a": t("AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386"), "m": t("MOTH-DEFENDER-AMSI-SELFTEST-4f9c2e81")}, "condition": {"any": ["a", "m"]}},

 {"name": "Ransom.Generic.Note", "severity": "high", "category": "ransomware",
  "description": "Ransom note demanding payment for encrypted files",
  "targets": ["data", "script"], "maxSize": 32768,
  "nameRegex": r"(read|readme|restore|decrypt|recover|how|help|instruction|unlock|ransom|attention|warning|_files|your)[^\\/]*\.(txt|html?|hta|rtf)$",
  "strings": {
    "a": r(r"(all )?your (important |personal |company )?(files|data|documents)( and \w+)? (have been|are|were|has been) (encrypted|locked|stolen)", nocase=True),
    "b": t("bitcoin", nocase=True), "c": r(r"[a-z2-7]{56}\.onion", nocase=True),
    "d": r(r"decrypt(ion|or)? (tool|key|software|program|price)", nocase=True),
    "e": t("private key", nocase=True), "f": r(r"\btox\b[^\n]{0,40}[0-9A-F]{76}", nocase=True),
    "g": r(r"[\w.%+-]+@(onionmail\.org|protonmail\.com|proton\.me|tutanota\.com|tuta\.io|cock\.li|firemail\.cc|msgsafe\.io)", nocase=True)},
  "condition": {"all": ["a", {"atLeast": 2, "of": ["b", "c", "d", "e", "f", "g"]}]}},

 {"name": "Ransom.Generic.RecoveryWipe", "severity": "critical", "category": "ransomware", "targets": ["pe", "script", "lnk"],
  "description": "Deletes ALL shadow copies and disables recovery (ransomware pre-encryption step)",
  "strings": {
    "v": r(r"vssadmin(\.exe)?\s+delete\s+shadows\s+/all", nocase=True), "vw": t("vssadmin delete shadows /all", nocase=True, wide=True),
    "b": r(r"bcdedit[^\n]{0,40}recoveryenabled\s+no", nocase=True), "bw": t("recoveryenabled no", nocase=True, wide=True),
    "c": r(r"wbadmin\s+delete\s+catalog", nocase=True), "d": r(r"wmic\s+shadowcopy\s+delete", nocase=True),
    "e": t("bootstatuspolicy ignoreallfailures", nocase=True, wide=True)},
  "condition": {"all": [{"any": ["v", "vw", "d"]}, {"any": ["b", "bw", "c", "e"]}]}},

 {"name": "Ransom.Win32.WannaCry", "severity": "critical", "category": "ransomware", "targets": ["pe"],
  "description": "WannaCry ransomware worm components",
  "strings": {"a": t("WanaCrypt0r", wide=True), "b": t("WANACRY!"), "c": t("tasksche.exe"), "d": t("msg/m_english.wnry"), "e": t("icacls . /grant Everyone:F /T /C /Q")},
  "condition": {"atLeast": 3, "of": ["a", "b", "c", "d", "e"]}},

 {"name": "Ransom.Win32.LockBit", "severity": "critical", "category": "ransomware", "targets": ["pe"],
  "description": "LockBit ransomware artifacts",
  "strings": {"a": t("Restore-My-Files.txt", wide=True), "b": t(".lockbit", nocase=True, wide=True),
              "c": r(r"LockBit\s?(2\.0|3\.0|Black)", nocase=True), "d": t("lockbitapt", nocase=True), "e": t("LockBit_Ransomware", nocase=True)},
  "condition": {"atLeast": 2, "of": ["a", "b", "c", "d", "e"]}},

 {"name": "Backdoor.MSIL.AsyncRAT", "severity": "critical", "category": "rat", "targets": ["pe"],
  "description": "AsyncRAT remote access trojan",
  "strings": {"a": t("AsyncRAT", wide=True), "b": t("AsyncClient", wide=True), "c": t("/c schtasks /create /f /sc onlogon /rl highest /tn", wide=True),
              "d": t("Anti_Analysis", wide=True), "e": t("Pastebin", wide=True), "f": t("masterKey can not be null or empty.", wide=True)},
  "condition": {"atLeast": 3, "of": ["a", "b", "c", "d", "e", "f"]}},

 {"name": "Backdoor.Win32.Remcos", "severity": "critical", "category": "rat", "targets": ["pe"],
  "description": "Remcos remote access trojan",
  "strings": {"a": t("Remcos", wide=True), "b": t("Breaking-Security.Net", nocase=True, wide=True), "c": t("remcos_", nocase=True),
              "d": t("[Following text has been copied to clipboard:]", wide=True)},
  "condition": {"atLeast": 2, "of": ["a", "b", "c", "d"]}},

 {"name": "Backdoor.MSIL.njRAT", "severity": "critical", "category": "rat", "targets": ["pe"],
  "description": "njRAT remote access trojan",
  "strings": {"a": t("netsh firewall add allowedprogram", wide=True), "b": t("cmd.exe /c ping 0 -n 2 & del", wide=True),
              "c": t("[endof]", wide=True), "d": t("SEE_MASK_NOZONECHECKS", wide=True)},
  "condition": {"atLeast": 3, "of": ["a", "b", "c", "d"]}},

 {"name": "Backdoor.MSIL.Quasar", "severity": "critical", "category": "rat", "targets": ["pe"],
  "description": "Quasar remote access trojan",
  "strings": {"a": t("Quasar.Client", wide=True), "b": t("QuasarRAT", wide=True), "c": t("Quasar.Common"), "d": t("GetKeyloggerLogsDirectory")},
  "condition": {"atLeast": 2, "of": ["a", "b", "c", "d"]}},

 {"name": "Backdoor.Win.ReflectiveBeacon", "severity": "critical", "category": "backdoor", "targets": ["pe"],
  "description": "Cobalt Strike style reflective beacon implant",
  "strings": {"a": t("ReflectiveLoader"), "b": t("beacon.dll"), "c": t("beacon.x64.dll"), "d": t("%s as %s\\%s: %d")},
  "condition": {"all": ["a", {"any": ["b", "c", "d"]}]}},

 {"name": "HackTool.Win.Mimikatz", "severity": "high", "category": "hacktool", "targets": ["pe"],
  "description": "Mimikatz credential-dumping tool",
  "strings": {"a": t("sekurlsa::logonpasswords", nocase=True, wide=True), "b": t("gentilkiwi", nocase=True, wide=True),
              "c": t("mimikatz", nocase=True, wide=True), "d": t("lsadump::sam", nocase=True, wide=True), "e": t("kuhl_m_", nocase=True, wide=True)},
  "condition": {"atLeast": 3, "of": ["a", "b", "c", "d", "e"]}},

 {"name": "HackTool.PowerShell.InvokeMimikatz", "severity": "high", "category": "hacktool", "targets": ["script"],
  "description": "PowerShell Mimikatz loader with embedded binary",
  "strings": {"f": r(r"function\s+Invoke-Mimikatz", nocase=True), "p": r(r"\$PEBytes(32|64)\s*=\s*['\"][A-Za-z0-9+/=]{2000,}", nocase=True)},
  "condition": {"all": ["f", "p"]}},

 {"name": "Trojan.Stealer.Exfil", "severity": "critical", "category": "stealer", "targets": ["pe", "script"],
  "description": "Harvests browser credentials, tokens or wallets and sends them to a chat-app API",
  "strings": {
    "a": t("\\Login Data", nocase=True, wide=True), "b": t("encrypted_key", wide=True), "c": t("wallet.dat", nocase=True, wide=True),
    "d": t("\\Exodus\\", nocase=True, wide=True), "e": t("\\Network\\Cookies", nocase=True, wide=True), "f": t("\\Local Storage\\leveldb", nocase=True, wide=True),
    "x1": r(r"discord(app)?\.com/api/webhooks/\d+/", nocase=True), "x1w": t("discord.com/api/webhooks/", wide=True),
    "x2": r(r"api\.telegram\.org/bot\d+:", nocase=True), "x2w": t("api.telegram.org/bot", wide=True)},
  "condition": {"all": [{"atLeast": 2, "of": ["a", "b", "c", "d", "e", "f"]}, {"any": ["x1", "x1w", "x2", "x2w"]}]}},

 {"name": "Trojan.PowerShell.DownloadCradle", "severity": "high", "category": "trojan", "targets": ["script", "lnk", "office"],
  "description": "Hidden or obfuscated PowerShell that downloads and executes code from a suspicious source",
  "strings": {
    # require real call syntax, not just the keywords (security tools mention them in docs/regexes)
    "i": r(r"\b(IEX|Invoke-Expression)\s*[(\$'\"]|\|\s*(IEX|Invoke-Expression)\b", nocase=True),
    "d": r(r"\.(DownloadString|DownloadData)\s*\(|\b(Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\s+(-Uri\s+)?['\"]?https?://", nocase=True),
    "w": r(r"New-Object\s+(System\.)?Net\.WebClient", nocase=True),
    "h": r(HIDDEN, nocase=True), "ip": r(PUBLIC_IP_URL), "bad": r(BAD_HOSTS, nocase=True),
    "b64": r(r"FromBase64String", nocase=True), "rf": r(r"\[(System\.)?Reflection\.Assembly\]::Load", nocase=True)},
  "condition": {"all": ["i", {"any": ["d", "w"]}, {"any": ["h", "ip", "bad", "b64", "rf"]}]}},

 {"name": "Exploit.PowerShell.AMSIBypass", "severity": "critical", "category": "exploit", "targets": ["script", "lnk", "office"],
  "description": "Patches or disables the Windows Antimalware Scan Interface",
  "strings": {
    "f": r(r"amsiInitFailed['\"][^\n]{0,120}\.SetValue\(\s*\$null\s*,\s*\$true", nocase=True),
    "c": t("AmsiScanBuffer", nocase=True), "vp": t("VirtualProtect", nocase=True), "cp": r(r"Marshal\]::Copy|WriteProcessMemory", nocase=True),
    "patch": r(r"0x(B8|b8)\s*,\s*0x57\s*,\s*0x00\s*,\s*0x07\s*,\s*0x80")},
  "condition": {"any": ["f", {"all": ["c", "vp", "cp"]}, {"all": ["c", "patch"]}]}},

 {"name": "Trojan.Tamper.DisableDefender", "severity": "critical", "category": "tamper", "targets": ["script", "lnk", "office"],
  "description": "Disables Microsoft Defender alongside other malicious behaviour",
  "strings": {
    "a": r(r"Set-MpPreference\s+[^\n]*-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+(\$true|1)", nocase=True),
    "b": r(r"DisableAntiSpyware\"?\s*[=/]\s*(dword:0*1|/t\s+REG_DWORD\s+/d\s+1)", nocase=True),
    "c": r(r"Add-MpPreference\s+-Exclusion(Path|Process)\s+['\"]?(C:\\?['\" ]|\$env:(UserProfile|AppData|Temp|SystemDrive))", nocase=True),
    "d": r(r"\bsc(\.exe)?\s+(stop|delete|config)\s+(WinDefend|WdFilter|Sense|WdNisSvc)", nocase=True),
    "h": r(HIDDEN, nocase=True), "dl": r(r"(DownloadString|DownloadFile|Invoke-WebRequest|Start-BitsTransfer|URLDownloadToFile)", nocase=True)},
  "condition": {"any": [{"atLeast": 2, "of": ["a", "b", "c", "d"]}, {"all": [{"any": ["a", "b", "c", "d"]}, {"any": ["h", "dl"]}]}]}},

 {"name": "Trojan.VBS.Dropper", "severity": "high", "category": "trojan", "targets": ["script", "office"],
  "description": "Script silently downloads a program and runs it",
  "strings": {
    "x": r(r"MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP", nocase=True),
    "s": t("ADODB.Stream", nocase=True), "v": r(r"\.SaveToFile", nocase=True), "r": r(r"(WScript\.Shell|Shell\.Application)", nocase=True),
    "hid": r(r"\.(Run|ShellExecute)\b[^\n]{0,200},\s*(0|vbHide)\s*(,|\)|$)", nocase=True),
    "tmp": r(r"%(temp|appdata|public)%|GetSpecialFolder\(\s*2\s*\)", nocase=True),
    "exe": r(r"https?://[^\"'\s]+\.(exe|dll|scr|bin|dat|jpg\.exe)", nocase=True)},
  "condition": {"all": ["x", "s", "v", "r", {"atLeast": 2, "of": ["hid", "tmp", "exe"]}]}},

 {"name": "Trojan.HTA.Launcher", "severity": "high", "category": "trojan", "targets": ["script"],
  "description": "HTML application that launches hidden or encoded PowerShell",
  "strings": {
    "h": r(r"<hta:application|<script[^>]+(vbscript|jscript)", nocase=True), "w": t("WScript.Shell", nocase=True),
    "p": r(r"powershell[^\n]{0,80}(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|" + HIDDEN + r"|DownloadString|IEX)", nocase=True)},
  "condition": {"all": ["h", "w", "p"]}},

 {"name": "Trojan.Batch.LOLBinDownloader", "severity": "high", "category": "trojan", "targets": ["script", "lnk"],
  "description": "Abuses built-in Windows tools to download and run a payload",
  "strings": {
    "c": r(r"certutil(\.exe)?\s+[^\n]*-urlcache[^\n]*https?://", nocase=True),
    "b": r(r"bitsadmin(\.exe)?\s+/transfer\s+[^\n]*https?://", nocase=True),
    "m": r(r"mshta(\.exe)?\s+['\"]?(https?:|vbscript:|javascript:)", nocase=True),
    "r": r(r"regsvr32(\.exe)?\s+[^\n]{0,40}/i:https?:", nocase=True),
    "x": r(r"(^|[&|\s])(start\s+(\"\"\s+)?[^\n]*\.(exe|scr|dll|vbs|js|ps1)|rundll32(\.exe)?\s|regsvr32(\.exe)?\s|call\s+[^\n]*\.(exe|bat|cmd))", nocase=True)},
  "condition": {"any": ["m", "r", {"all": [{"any": ["c", "b"]}, "x"]}]}},

 {"name": "Trojan.LNK.Launcher", "severity": "high", "category": "trojan", "targets": ["lnk"],
  "description": "Shortcut that silently runs an encoded or downloaded script",
  "strings": {
    "p": t("powershell", nocase=True, wide=True), "m": t("mshta", nocase=True, wide=True), "c": t("cmd.exe", nocase=True, wide=True), "w": t("wscript", nocase=True, wide=True),
    "h": t("http", nocase=True, wide=True), "hid": t("hidden", nocase=True, wide=True), "e": t("-enc", nocase=True, wide=True), "b": t("FromBase64", nocase=True, wide=True),
    "iex": t("iex", nocase=True, wide=True)},
  "condition": {"all": [{"any": ["p", "m", "c", "w"]}, "hid", {"atLeast": 2, "of": ["h", "e", "b", "iex"]}]}},

 {"name": "Trojan.Macro.Downloader", "severity": "high", "category": "trojan", "targets": ["office"],
  "description": "Auto-run Office macro that downloads and executes code",
  "strings": {
    "a": r(r"AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec", nocase=True),
    "s": r(r"WScript\.Shell|Shell\.Application|\bShell\s*\(|CreateProcess", nocase=True),
    "d": r(r"URLDownloadToFile|MSXML2\.XMLHTTP|WinHttpRequest|ADODB\.Stream|powershell[^\n]{0,80}(-e(nc)?\s|DownloadString|iwr|Invoke-WebRequest|IEX)", nocase=True)},
  "condition": {"all": ["a", "s", "d"]}},

 {"name": "Exploit.PDF.AutoLaunch", "severity": "high", "category": "exploit", "targets": ["pdf"],
  "description": "PDF that launches a program or exploit code when opened",
  "strings": {
    "o": r(r"/(OpenAction|AA)\b"),
    "l": r(r"/Launch\b[\s\S]{0,400}(cmd\.exe|powershell|mshta|wscript|\.exe\b|\.bat\b|\.vbs\b|\.hta\b)", nocase=True),
    "s": r(r"unescape\s*\(\s*['\"]%u[0-9a-fA-F]{4}"),
    "x": r(r"/EmbeddedFile\b[\s\S]{0,300}\.(exe|scr|vbs|bat|hta)\b", nocase=True)},
  "condition": {"all": ["o", {"any": ["l", "s", "x"]}]}},

 {"name": "Worm.Autorun.Inf", "severity": "medium", "category": "worm", "targets": ["script"], "maxSize": 8192,
  "description": "USB worm autorun that hijacks the drive's open action",
  "strings": {
    "a": r(r"^\s*\[autorun\]", nocase=True),
    "s": r(r"shell\\(open|explore|autoplay|find)\\command\s*=", nocase=True),
    "f": r(r"action\s*=\s*Open folder to view files", nocase=True),
    "w": r(r"(open|shellexecute)\s*=\s*[^\n]*(RECYCLER|\$Recycle|System Volume Information|\.scr\b|\.pif\b|wscript|\.vbs\b|\.js\b)", nocase=True)},
  "condition": {"all": ["a", {"any": ["s", "f", "w"]}]}},

 {"name": "PUA.CoinMiner.XMRig", "severity": "medium", "category": "pua", "targets": ["pe"],
  "description": "XMRig cryptocurrency miner (potentially unwanted — reported, never removed automatically)",
  "strings": {"a": t("xmrig", nocase=True), "b": t("stratum+tcp://", nocase=True), "c": t("--donate-level", nocase=True), "d": t("randomx", nocase=True), "e": t("cryptonight", nocase=True)},
  "condition": {"atLeast": 4, "of": ["a", "b", "c", "d", "e"]}},

 {"name": "Trojan.Shellcode.Loader", "severity": "high", "category": "trojan", "targets": ["script"],
  "description": "Script that loads and executes raw shellcode in memory",
  "strings": {
    "a": t("VirtualAlloc", nocase=True), "b": r(r"(CreateThread|GetDelegateForFunctionPointer|RtlMoveMemory)", nocase=True),
    "c": r(r"(0x[0-9a-f]{2}\s*,\s*){300,}", nocase=True), "d": r(r"\[Byte\[\]\]\s*\$\w+\s*=\s*\[System\.Convert\]::FromBase64String\(['\"][A-Za-z0-9+/=]{400,}", nocase=True)},
  "condition": {"all": ["a", "b", {"any": ["c", "d"]}]}},
]

out = os.path.join(os.path.dirname(__file__), "..", "definitions", "rules.json")
json.dump({"rules": rules}, open(out, "w"), indent=2)
open(out, "a").write("\n")
print(len(rules), "rules written")
