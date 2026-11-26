# Moth Defender

Next-gen antivirus for Windows with a modern security-suite UI, a layered detection engine and always-on real-time protection.

## Download

Grab the latest `MothDefender-Setup-x.y.z.exe` from **[Releases](https://github.com/lk5t/moth-defender/releases/latest)**.
After you install it, the app updates itself whenever a new release is published.

## Detection engine

| Layer | What it does |
|---|---|
| **Signatures** | SHA-256 matching against curated hashes plus a live malware feed from abuse.ch MalwareBazaar, refreshed every 6 hours and labelled with the malware family. |
| **Moth Rules** | Pattern rules in a YARA-like format ([`definitions/rules.json`](definitions/rules.json)) covering ransomware (WannaCry, LockBit, backup wiping, ransom notes), RATs (AsyncRAT, Remcos, njRAT, Quasar), Cobalt Strike-style beacons, Mimikatz, stealers, PowerShell cradles, AMSI bypass, Defender tampering, LOLBin abuse, macro droppers, Follina, PDF exploits and miners. |
| **Heuristics** | Static analysis of PE files (injection, hollowing and keylogging API sets, packers, entropy, W+X sections, entry-point anomalies, embedded droppers, unsigned drivers) and of scripts and documents (obfuscation, encoded payloads, auto-run macros), plus disguise tricks such as `invoice.pdf.exe` and right-to-left override characters. Heuristic hits on files with a valid Authenticode signature are discarded to cut false positives. |
| **Containers** | Recursively unpacks ZIP archives and Office documents (`vbaProject.bin`, external template and OLE injection, `ms-msdt`). |

The self-test (`npm test`) checks 14 attack-technique samples (all detected) and then sweeps a clean corpus. Across 33,000+ clean system files it raised **0 false positives**.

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
