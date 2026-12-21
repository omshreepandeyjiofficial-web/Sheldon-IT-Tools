# Sheldon IT Tools — Desktop Suite & Offline Installers

Complete Python + PySide6 source code for **Sheldon IT Tools**, including the fixed IP & ARP Range Sweeper, Nmap Port Scanner, Wireshark-style Packet Sniffer, Continuous Ping Graph Monitor, Built-in SSH Client + ROS 2 / Linux Package Deployer, and automated offline installer builders for Windows (.exe) and Debian/Ubuntu (.deb).

## Quick Start (Local Development)

```bash
pip install -r requirements.txt
python test_diagnostics.py
# Windows (Run as Administrator):
python main.py
# Linux / macOS:
sudo python3 main.py
```

## Automated Offline Installer Builds (GitHub Actions)

1. Push this entire folder to a GitHub repository.
2. Open the **Actions** tab on GitHub.
3. Run **Build Sheldon IT Tools Offline Installers**.
4. Download the generated artifacts:
   - `SheldonITTools-Windows-Offline-ZIP` (contains `SheldonITTools-Offline-Setup.exe`)
   - `SheldonITTools-Linux-Offline-ZIP` (contains `.deb` + air-gapped offline APT bundle)

## Manual Local Builds

### Windows Offline Installer (.exe)
Requires Python 3.11+ and Inno Setup 6:
```powershell
cd packaging\windows
.\build_windows.ps1
```

### Debian / Ubuntu Offline Package (.deb)
Run on Ubuntu 22.04/24.04 or WSL2:
```bash
cd packaging/linux
chmod +x build_deb.sh
./build_deb.sh
```

> Note: Only perform active scans and packet captures on networks and devices you own or are explicitly authorized to administer.
