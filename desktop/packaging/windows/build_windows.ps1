$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
New-Item -ItemType Directory -Force -Path ".\prereqs", "..\..\release" | Out-Null

$ouiScript = @'
import pathlib
try:
    from mac_vendor_lookup import MacLookup, BaseMacLookup
    cache = pathlib.Path.home() / ".cache" / "mac-vendors.txt"
    cache.parent.mkdir(parents=True, exist_ok=True)
    BaseMacLookup.cache_path = str(cache)
    MacLookup().update_vendors()
    print("OUI cache updated:", cache)
except Exception as exc:
    print(f"WARNING: IEEE OUI update skipped ({exc}); using bundled static OUI database.")
'@
$ouiScript | python -

if (-not (Test-Path ".\prereqs\nmap-setup.exe")) {
    try {
        $nmapPage = (Invoke-WebRequest -Uri "https://nmap.org/dist/" -UseBasicParsing -UserAgent "Mozilla/5.0").Content
        $nmapMatch = [regex]::Matches($nmapPage, 'nmap-[0-9\.]+-setup\.exe') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
        $nmapUrl = if ($nmapMatch) { "https://nmap.org/dist/$nmapMatch" } else { "https://nmap.org/dist/nmap-7.95-setup.exe" }
    } catch {
        $nmapUrl = "https://nmap.org/dist/nmap-7.95-setup.exe"
    }
    Write-Host "Downloading $nmapUrl..."
    Invoke-WebRequest -Uri $nmapUrl -OutFile ".\prereqs\nmap-setup.exe" -UseBasicParsing -UserAgent "Mozilla/5.0"
    if ((Get-Item ".\prereqs\nmap-setup.exe").Length -le 0) {
        throw "Downloaded nmap-setup.exe is empty."
    }
}
if (-not (Test-Path ".\prereqs\npcap-setup.exe")) {
    try {
        $npcapPage = (Invoke-WebRequest -Uri "https://npcap.com/dist/" -UseBasicParsing -UserAgent "Mozilla/5.0").Content
        $npcapMatch = [regex]::Matches($npcapPage, 'npcap-[0-9\.]+\.exe') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
        $npcapUrl = if ($npcapMatch) { "https://npcap.com/dist/$npcapMatch" } else { "https://npcap.com/dist/npcap-1.80.exe" }
    } catch {
        $npcapUrl = "https://npcap.com/dist/npcap-1.80.exe"
    }
    Write-Host "Downloading $npcapUrl..."
    Invoke-WebRequest -Uri $npcapUrl -OutFile ".\prereqs\npcap-setup.exe" -UseBasicParsing -UserAgent "Mozilla/5.0"
    if ((Get-Item ".\prereqs\npcap-setup.exe").Length -le 0) {
        throw "Downloaded npcap-setup.exe is empty."
    }
}

Push-Location ".."
pyinstaller --clean --noconfirm SheldonITTools.spec
Pop-Location

$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 not found at $iscc" }
& $iscc ".\sheldon_installer.iss"
Write-Host "[SUCCESS] Built ..\..\release\SheldonITTools-Offline-Setup.exe" -ForegroundColor Green
