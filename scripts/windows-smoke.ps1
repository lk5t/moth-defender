# Real-Windows integration test for the protection service and the AMSI provider.
# Runs on the GitHub Actions Windows runner (administrator) against the unpacked build in dist\win-unpacked.
$ErrorActionPreference = 'Stop'
$app = Resolve-Path 'dist\win-unpacked'
$data = 'C:\ProgramData\MothDefender'
$marker = 'MOTH-DEFENDER-AMSI-SELFTEST-4f9c2e81'   # harmless string only Moth Defender detects
$fail = @()
function Check($name, $ok) { if ($ok) { Write-Host "PASS  $name" } else { Write-Host "FAIL  $name"; $script:fail += $name } }

Copy-Item build\service\MothDefenderService.exe, build\service\MothDefenderService.xml $app
& "$app\MothDefenderService.exe" install | Out-Host
& "$app\MothDefenderService.exe" start | Out-Host
for ($i = 0; $i -lt 60 -and -not (Test-Path "$data\service.json"); $i++) { Start-Sleep 1 }
Check 'service started and published its endpoint' (Test-Path "$data\service.json")
Check 'service runs as a Windows service' ((Get-Service MothDefender).Status -eq 'Running')
if (Test-Path "$data\service.log") { Get-Content "$data\service.log" | Out-Host }

# Quarantine and vault must be closed to normal users.
$acl = (Get-Acl "$data\vault").Access | Where-Object { $_.IdentityReference -match 'Users' }
Check 'Safe Files vault is not readable by users' (-not $acl)

# The control channel must refuse processes other than Moth Defender itself.
$info = Get-Content "$data\service.json" | ConvertFrom-Json
$client = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $info.port)
$stream = $client.GetStream(); $w = New-Object System.IO.StreamWriter($stream); $w.AutoFlush = $true
$w.WriteLine((@{ auth = $info.token } | ConvertTo-Json -Compress))
$stream.ReadTimeout = 20000
$buf = New-Object byte[] 256
try { $n = $stream.Read($buf, 0, 256) } catch { $n = 0 }
Check 'control channel rejects a foreign process even with the token' ($n -eq 0)
$client.Close()

Start-Sleep 10   # let protection modules start

# Real-time protection: a script containing the marker dropped into Downloads must be removed.
$dl = Join-Path $env:USERPROFILE 'Downloads'; New-Item -ItemType Directory -Force $dl | Out-Null
$f = Join-Path $dl 'moth-selftest.ps1'
Set-Content $f "Write-Host '$marker'"
for ($i = 0; $i -lt 20 -and (Test-Path $f); $i++) { Start-Sleep 1 }
Check 'real-time protection removed a detected file' (-not (Test-Path $f))

# Process guard: a hidden encoded PowerShell whose decoded payload is detected must be stopped quickly.
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Host '$marker'; Start-Sleep 60"))
$p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-EncodedCommand', $enc -PassThru
$p.WaitForExit(15000) | Out-Null
Check 'process guard terminated a detected process within 15s' ($p.HasExited)
if (-not $p.HasExited) { $p.Kill() }

# A legitimate hidden encoded command must NOT be touched.
$ok = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep 8; exit 7'))
$q = Start-Process powershell.exe -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-EncodedCommand', $ok -PassThru
$q.WaitForExit(30000) | Out-Null
Check 'legitimate hidden encoded PowerShell left alone' ($q.HasExited -and $q.ExitCode -eq 7)

# AMSI provider: register, then PowerShell must refuse the marker but run normal scripts.
$dll = "$app\resources\amsi\MothAmsi.dll"
Check 'AMSI provider DLL is bundled' (Test-Path $dll)
Start-Process regsvr32.exe -ArgumentList '/s', "`"$dll`"" -Wait
Check 'AMSI provider registered' (Test-Path 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{b12dabd2-7d97-4ac1-9e29-a4d0c72f5b7a}')
$out = & powershell.exe -NoProfile -Command "Invoke-Expression ([string]::Join('', @('Write-Output ''', 'MOTH-DEFENDER-AMSI-', 'SELFTEST-4f9c2e81', '''')))" 2>&1 | Out-String
Check 'AMSI blocked the marker in PowerShell (de-obfuscated at runtime)' ($out -match 'malicious content|antivirus')
Write-Host $out
$out2 = & powershell.exe -NoProfile -Command 'Write-Output (2 + 3)' 2>&1 | Out-String
Check 'AMSI allows normal PowerShell' ($out2.Trim() -eq '5')
Start-Process regsvr32.exe -ArgumentList '/u', '/s', "`"$dll`"" -Wait

# Clean shutdown.
& "$app\MothDefenderService.exe" stop | Out-Host
& "$app\MothDefenderService.exe" uninstall | Out-Host
Check 'service uninstalled' (-not (Get-Service MothDefender -ErrorAction SilentlyContinue))
if (Test-Path "$data\service.log") { Get-Content "$data\service.log" -Tail 20 | Out-Host }
if (Test-Path "$data\events.json") { Get-Content "$data\events.json" | ConvertFrom-Json | Select-Object -First 10 title, message | Format-List | Out-Host }

if ($fail.Count) { Write-Host "`n$($fail.Count) check(s) failed: $($fail -join ', ')"; exit 1 }
Write-Host "`nAll Windows integration checks passed."
