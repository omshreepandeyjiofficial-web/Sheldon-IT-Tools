$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path ".\prereqs", "..\..\release" | Out-Null

python -c "from mac_vendor_lookup import MacLookup; MacLookup().update_vendors()"
if (-not (Test-Path ".\prereqs\nmap-setup.exe")) {
    try {
        $nmapPage = (Invoke-WebRequest -Uri "https://nmap.org/dist/" -UseBasicParsing).Content
        $nmapMatch = [regex]::Matches($nmapPage, 'nmap-[0-9\.]+-setup\.exe') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
        $nmapUrl = if ($nmapMatch) { "https://nmap.org/dist/$nmapMatch" } else { "https://nmap.org/dist/nmap-7.993-setup.exe" }
    } catch {
        $nmapUrl = "https://nmap.org/dist/nmap-7.993-setup.exe"
    }
    Write-Host "Downloading $nmapUrl..."
    Invoke-WebRequest -Uri $nmapUrl -OutFile ".\prereqs\nmap-setup.exe"
}
if (-not (Test-Path ".\prereqs\npcap-setup.exe")) {
    try {
        $npcapPage = (Invoke-WebRequest -Uri "https://npcap.com/dist/" -UseBasicParsing).Content
        $npcapMatch = [regex]::Matches($npcapPage, 'npcap-[0-9\.]+\.exe') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
        $npcapUrl = if ($npcapMatch) { "https://npcap.com/dist/$npcapMatch" } else { "https://npcap.com/dist/npcap-1.90.exe" }
    } catch {
        $npcapUrl = "https://npcap.com/dist/npcap-1.90.exe"
    }
    Write-Host "Downloading $npcapUrl..."
    Invoke-WebRequest -Uri $npcapUrl -OutFile ".\prereqs\npcap-setup.exe"
}

Push-Location ".."
pyinstaller --clean --noconfirm SheldonITTools.spec
Pop-Location

$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 not found at $iscc" }
& $iscc ".\sheldon_installer.iss"
Write-Host "[SUCCESS] Built ..\..\release\SheldonITTools-Offline-Setup.exe" -ForegroundColor Green
