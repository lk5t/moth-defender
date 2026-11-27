# Moth Defender

Next-gen antivirus for Windows with a modern security-suite UI, a layered detection engine and always-on real-time protection.

## Download

Grab the latest `MothDefender-Setup-x.y.z.exe` from **[Releases](https://github.com/lk5t/moth-defender/releases/latest)**.
After you install it, the app updates itself whenever a new release is published.

## Detection engine

| Layer | What it does |
|---|---|
| **Signatures** | SHA-256 matching against curated hashes plus a live malware feed from abuse.ch MalwareBazaar, refreshed every 6 hours and labelled with the malware family. |
| **Moth Rules** | Multi-indicator pattern rules ([`scripts/build-rules.py`](scripts/build-rules.py) → `definitions/rules.json`) covering ransomware, RATs (AsyncRAT, Remcos, njRAT, Quasar), Cobalt Strike-style beacons, Mimikatz, stealers, malicious PowerShell, AMSI bypass, Defender tampering, LOLBin abuse, macro and VBS droppers, Follina, PDF exploits and USB worms. |
| **PowerShell decoding** | `-EncodedCommand` payloads are decoded, and the decoded script is judged on what it actually does. |
| **Heuristics** | Static analysis of executables, scripts and documents. Its findings are **report-only** (see below). |
| **Containers** | Recursively unpacks ZIP archives and Office documents. |

## False-positive policy

The engine is built to **never act on legitimate software**:

1. **Conclusive evidence only.** A rule must combine several independent malicious indicators. A keyword that also appears in admin scripts, installers, security tools or threat reports is never enough. For example, `iex (irm https://…)` alone is how Chocolatey and Scoop install. It only counts when combined with a hidden window, a raw public IP, a paste site, or similar.
2. **Heuristics are report-only.** Unusual-but-unproven files are listed as *Suspicious* and never quarantined, deleted or killed automatically. The exceptions are disguise tricks that have no legitimate use: `invoice.pdf.exe` and right-to-left-override file names.
3. **Trust layer veto.** Before any action, every detection except curated confirmed-malware hashes is checked two ways:
   - **Authenticode signature:** validly signed files are cleared.
   - **Known-good hash lookup:** files listed in the NIST NSRL database (via CIRCL hashlookup) are cleared. Only the file's hash is sent, never the file.
4. **Safety nets.** These are never auto-actioned:
   - critical Windows processes;
   - files in the Windows directory (unless they match a confirmed malware hash);
   - potentially unwanted apps such as coin miners (you decide);
   - Moth Defender's own files and other antivirus products' data folders.
5. **Ransomware Shield needs proof.** It triggers only when files' contents no longer match their type *and* look encrypted (high entropy), or when real ransom notes appear. Bulk copies, cloud syncs and photo imports never trigger it. It also never blames a signed application.
6. **Regression tests.** `npm test` must detect every malicious sample, flag **none** of the legitimate look-alikes, and find **zero** threats in a clean corpus. CI blocks a release if any of these fail.

## Protection

Moth Defender installs a **protection service** that runs as SYSTEM, wrapped by WinSW and running `Moth Defender.exe --service`. It protects every user account on the PC, starts before anyone signs in, can stop malware running as administrator, and restarts automatically if it is killed. The window and tray icon are only a control panel. They talk to the service over a local channel that requires a secret token and verifies that the caller is Moth Defender's own executable.

| Module | What it does |
|---|---|
| **Real-time protection** | Scans files the moment they finish writing, in every user's Downloads, Desktop, Documents, Temp and Startup folders. |
| **Process Guard** | Gets an instant WMI notification for every new process and inspects its command line (decoding `-EncodedCommand`) and its executable. |
| **Script Protection (AMSI)** | A native AMSI provider ([`native/amsi`](native/amsi)) receives PowerShell, VBScript/JScript and Office macro code **after de-obfuscation, before it runs**. It blocks only on conclusive rule matches. If the service doesn't answer, the script is allowed, so legitimate scripts are never broken. |
| **Startup Guard** | Watches Run keys (machine-wide and every user's) and the startup folders, and removes malicious entries. |
| **Ransomware Shield** | Detects encryption: files whose content no longer matches their type and has high entropy, or ransom notes. It then stops the process doing the writing, unless that process is signed. |
| **Ransomware Remediation** | Keeps versioned backups of your documents in a vault only SYSTEM can access ("Safe Files"). After an attack, every encrypted file is restored automatically. |
| **Web Protection** | Blocks known malware download sites through a managed section of the hosts file. The list comes from abuse.ch URLhaus, minus every domain in the Tranco top 100,000 sites. |
| **Vulnerability Scan** | Finds outdated apps (with one-click `winget` updates), missing Windows updates, Windows 10 end of support, firewall or UAC turned off, SMBv1, Remote Desktop, and the Guest account. |
| **Quarantine** | AES-256 encrypted vault, accessible only to SYSTEM and Administrators. |
| **Explorer menu** | Right-click any file, folder or drive and choose **Scan with Moth Defender**. |

**Self-protection:** the executable has Electron fuses applied (no run-as-node, `NODE_OPTIONS` or debugger), so malware can't use the SYSTEM-trusted binary to run its own code.

## Releases and auto-update

Every push to `main` runs [`release.yml`](.github/workflows/release.yml), which:
1. runs the engine tests on Linux (detections, legitimate look-alikes, clean corpus);
2. runs a **Windows false-positive gate**: it scans System32, SysWOW64 and Program Files with real Authenticode checks, and any threat fails the build;
3. runs a **Windows integration test** against the real service and AMSI provider: install, caller verification, real-time blocking, process blocking, AMSI blocking of a Moth-only test marker, a legitimate script still running, and uninstall;
4. builds the per-machine NSIS installer (version `MAJOR.MINOR.<run number>`) and publishes a GitHub Release.

Installed copies check for updates through `electron-updater` at startup and every 4 hours. Updates download in the background and install on restart.

Detection rule changes in `definitions/` do **not** need a new release. Bump `definitions/version.json`, and installed apps pull the new rules from `main` within 3 hours.

### One-time setup

1. **Keep the repository public.** The auto-updater and the definition updates read from public GitHub URLs.
2. **Add the threat-feed key.** Create a free Auth-Key at <https://auth.abuse.ch/>, then add it as the repository secret `ABUSECH_AUTH_KEY` (Settings → Secrets and variables → Actions). The [`threat-feed.yml`](.github/workflows/threat-feed.yml) workflow then refreshes the hash feed every 6 hours.
3. **Code signing (recommended).** Add your certificate as the repository secrets `CSC_LINK` (a base64-encoded `.pfx`, or a URL to it) and `CSC_KEY_PASSWORD`. The release workflow then signs the app, the installer and the AMSI DLL automatically. Without a certificate the build still works, but Windows SmartScreen warns on first install.

### Fixing a false positive without a release

Add the file's SHA-256 to `hashes` (or a rule name to `disabledRules`, or a domain to `hosts`) in [`definitions/allowlist.json`](definitions/allowlist.json), then bump `definitions/version.json`. Every installed copy picks up the change within 3 hours.

## Development

```bash
npm install
npm start        # run the app
npm test         # engine self-test + false-positive sweep
npm run dist     # build the Windows installer locally (dist/)
native/amsi/build.sh   # cross-compile the AMSI provider with MinGW (CI uses MSVC)
```

## Limitations

Moth Defender's service runs in **user mode**, as SYSTEM. Bitdefender-class products also load a signed **kernel minifilter driver**, which lets them block a file *before* it opens (rather than scanning right after it is written), protect their own process from being killed, and watch every process's file I/O. Windows only loads kernel drivers that are signed with an EV certificate and attested by Microsoft, so building one is a separate project. See the roadmap.

**Roadmap:** a kernel minifilter driver (to block files before they open, and protected-process self-defence), and an ML-based PE classifier (which would be report-only).
