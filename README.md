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

## Real-time protection

- **File Shield**: scans files as they are written to Downloads, Desktop, Documents, Temp and the Startup folders.
- **Process Guard**: checks every new process and its command line, which catches fileless attacks such as encoded PowerShell and LOLBins.
- **Startup Guard**: watches the registry Run keys and the startup folders, and removes malicious autoruns.
- **Ransomware Shield**: spots mass modification or encryption in your personal folders, then kills the process doing the most disk writes and quarantines it.
- **Quarantine**: AES-256 encrypted vault with restore.
- **Explorer menu**: right-click any file, folder or drive and choose **Scan with Moth Defender**. You can also drag and drop onto the window.
- Scheduled scans, tray icon, desktop notifications, exceptions, and auto-start with Windows.

## Releases and auto-update

Every push to `main` runs [`release.yml`](.github/workflows/release.yml), which:
1. runs the engine self-test,
2. builds the NSIS installer on Windows with version `MAJOR.MINOR.<run number>`,
3. publishes a GitHub Release with the `.exe` and `latest.yml`.

Installed copies check for updates through `electron-updater` at startup and every 4 hours. Updates download in the background and install on restart.

Detection rule changes in `definitions/` do **not** need a new release. Bump `definitions/version.json`, and installed apps pull the new rules from `main` within 3 hours.

### One-time setup

1. **Keep the repository public.** The auto-updater and the definition updates read from public GitHub URLs.
2. **Add the threat-feed key.** Create a free Auth-Key at <https://auth.abuse.ch/>, then add it as the repository secret `ABUSECH_AUTH_KEY` (Settings → Secrets and variables → Actions). The [`threat-feed.yml`](.github/workflows/threat-feed.yml) workflow then refreshes the hash feed every 6 hours.
3. **Optional: code signing.** Without it, Windows SmartScreen warns on first install. Add `CSC_LINK` and `CSC_KEY_PASSWORD` secrets with a code-signing certificate, and electron-builder signs automatically.

## Development

```bash
npm install
npm start        # run the app
npm test         # engine self-test + false-positive sweep
npm run dist     # build the Windows installer locally (dist/)
```

## Limitations

Moth Defender runs in **user mode**. Bitdefender-class products also load a signed **kernel minifilter driver**, which lets them block a file *before* it opens (rather than scanning right after it is written), protect their own process from being killed, and watch every process's file I/O. Windows only loads kernel drivers that are signed with an EV certificate and attested by Microsoft, so building one is a separate project. See the roadmap.

**Roadmap:** kernel minifilter driver (pre-execution blocking and self-protection), AMSI provider integration, ML-based PE classifier, a cloud reputation lookup service, and web/URL protection.
