export interface BundleFile {
  path: string;
  description: string;
  content: string;
}

export const DESKTOP_BUNDLE_FILES: BundleFile[] = [
  {
    path: 'README.md',
    description: 'Setup, offline packaging, and GitHub Actions build instructions',
    content: `# Sheldon IT Tools — Desktop Suite & Offline Installers

Complete Python + PySide6 source code for **Sheldon IT Tools**, including the fixed IP & ARP Range Sweeper, Nmap Port Scanner, Wireshark-style Packet Sniffer, Continuous Ping Graph Monitor, Built-in SSH Client + ROS 2 / Linux Package Deployer, and automated offline installer builders for Windows (.exe) and Debian/Ubuntu (.deb).

## Quick Start (Local Development)

\`\`\`bash
pip install -r requirements.txt
python test_diagnostics.py
# Windows (Run as Administrator):
python main.py
# Linux / macOS:
sudo python3 main.py
\`\`\`

## Automated Offline Installer Builds (GitHub Actions)

1. Push this entire folder to a GitHub repository.
2. Open the **Actions** tab on GitHub.
3. Run **Build Sheldon IT Tools Offline Installers**.
4. Download the generated artifacts:
   - \`SheldonITTools-Windows-Offline-ZIP\` (contains \`SheldonITTools-Offline-Setup.exe\`)
   - \`SheldonITTools-Linux-Offline-ZIP\` (contains \`.deb\` + air-gapped offline APT bundle)

## Manual Local Builds

### Windows Offline Installer (.exe)
Requires Python 3.11+ and Inno Setup 6:
\`\`\`powershell
cd packaging\\windows
.\\build_windows.ps1
\`\`\`

### Debian / Ubuntu Offline Package (.deb)
Run on Ubuntu 22.04/24.04 or WSL2:
\`\`\`bash
cd packaging/linux
chmod +x build_deb.sh
./build_deb.sh
\`\`\`

> Note: Only perform active scans and packet captures on networks and devices you own or are explicitly authorized to administer.
`,
  },
  {
    path: 'requirements.txt',
    description: 'Python dependencies for the desktop GUI and networking engines',
    content: `PySide6>=6.6.0
scapy>=2.5.0
python-nmap>=0.7.1
psutil>=5.9.0
pyqtgraph>=0.13.3
mac-vendor-lookup>=0.1.12
paramiko>=3.4.0
`,
  },
  {
    path: 'theme.py',
    description: 'Dark-mode dashboard Qt stylesheet',
    content: `CYBER_QSS = """
QMainWindow, QWidget {
    background-color: #090d12;
    color: #dce6f2;
    font-family: "JetBrains Mono", "Consolas", "Segoe UI", monospace;
    font-size: 10pt;
}
QListWidget#Sidebar {
    background-color: #0c1118;
    border-right: 1px solid #1d2936;
    outline: none;
    padding-top: 8px;
}
QListWidget#Sidebar::item {
    padding: 11px 14px;
    margin: 2px 8px;
    border-radius: 6px;
    color: #8ba0b5;
}
QListWidget#Sidebar::item:hover {
    background-color: #131c27;
    color: #10d9a3;
}
QListWidget#Sidebar::item:selected {
    background-color: #112a29;
    color: #10d9a3;
    border: 1px solid #1a473f;
}
QFrame#PanelCard {
    background-color: #0f151d;
    border: 1px solid #1d2936;
    border-radius: 8px;
}
QLineEdit, QComboBox, QTextEdit, QSpinBox {
    background-color: #0b1016;
    border: 1px solid #223040;
    border-radius: 6px;
    padding: 6px 10px;
    color: #dce6f2;
}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus {
    border: 1px solid #10d9a3;
}
QPushButton {
    background-color: #13212c;
    color: #10d9a3;
    border: 1px solid #1d4d42;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #10d9a3;
    color: #090d12;
}
QPushButton:disabled {
    background-color: #10161d;
    color: #495c6e;
    border: 1px solid #1c2630;
}
QPushButton#DangerBtn {
    border-color: #5c242b;
    color: #f87171;
    background-color: #241215;
}
QPushButton#DangerBtn:hover {
    background-color: #ef4444;
    color: #090d12;
}
QTableWidget, QTreeWidget {
    background-color: #0b1016;
    alternate-background-color: #0e141c;
    gridline-color: #1a2633;
    border: 1px solid #1d2936;
    border-radius: 6px;
    color: #dce6f2;
}
QTableWidget::item:selected, QTreeWidget::item:selected {
    background-color: #113031;
    color: #10d9a3;
}
QHeaderView::section {
    background-color: #101720;
    color: #8ba0b5;
    padding: 7px;
    border: none;
    border-bottom: 1px solid #1d2936;
    font-weight: bold;
}
"""
`,
  },
  {
    path: 'utils.py',
    description: 'Offline OUI cache fix, IP range/CIDR parser, OS ARP fallback, WoL, SSL, hashing, launcher',
    content: `import os
import re
import sys
import ssl
import socket
import secrets
import string
import hashlib
import ipaddress
import platform
import subprocess
from datetime import datetime, timezone

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    bundled_oui = os.path.join(sys._MEIPASS, "mac_vendor_lookup_cache", "mac-vendors.txt")
    if os.path.exists(bundled_oui):
        os.environ.setdefault("MAC_VENDOR_CACHE", bundled_oui)

try:
    from mac_vendor_lookup import MacLookup
    _MAC_DB = MacLookup()
except Exception:
    _MAC_DB = None

OFFLINE_OUI = {
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "00:1B:63": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "00:1A:2B": "Cisco Systems",
    "00:40:96": "Cisco Systems",
    "F4:CF:E2": "Cisco Systems",
    "00:14:22": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "00:25:B3": "Hewlett Packard",
    "18:E8:29": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    "FC:EC:DA": "Ubiquiti Networks",
    "50:C7:BF": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "30:B5:C2": "TP-Link Technologies",
    "00:1E:58": "D-Link Corporation",
    "00:24:B2": "NETGEAR",
    "A0:40:A0": "NETGEAR",
    "00:1B:21": "Intel Corporate",
    "A4:C4:94": "Intel Corporate",
    "D8:BB:C1": "Micro-Star INTL (MSI)",
    "2C:F0:5D": "Micro-Star INTL (MSI)",
    "04:D4:C4": "ASUSTek COMPUTER",
}

def get_local_lan_info():
    local_ip = "192.168.1.10"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        pass
    net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    hosts = list(net.hosts())
    return local_ip, str(net), str(hosts[0]), str(hosts[-1])

def expand_ip_targets(text_or_start: str, end_ip: str = ""):
    if end_ip.strip():
        start = ipaddress.IPv4Address(text_or_start.strip())
        end = ipaddress.IPv4Address(end_ip.strip())
        if int(start) > int(end):
            raise ValueError("Start IP must be less than or equal to End IP.")
        count = int(end) - int(start) + 1
        if count > 65536:
            raise ValueError(f"Range too large ({count} IPs). Max 65,536 IPs per sweep.")
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
    raw = text_or_start.strip()
    if "-" in raw:
        left, right = [p.strip() for p in raw.split("-", 1)]
        if "." not in right:
            right = f"{left.rsplit('.', 1)[0]}.{right}"
        return expand_ip_targets(left, right)
    net = ipaddress.ip_network(raw, strict=False)
    if net.num_addresses > 65536:
        raise ValueError(f"Subnet too large ({net.num_addresses} IPs). Max /16.")
    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]

def get_os_arp_table():
    mapping = {}
    kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, "text": True}
    if platform.system().lower() == "windows":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        out = subprocess.check_output(["arp", "-a"], **kwargs)
        pat = re.compile(r"(\\d+\\.\\d+\\.\\d+\\.\\d+).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")
        for line in out.splitlines():
            m = pat.search(line)
            if m:
                ip, mac = m.group(1), m.group(2).replace("-", ":").upper()
                if mac != "FF:FF:FF:FF:FF:FF":
                    mapping[ip] = mac
    except Exception:
        pass
    return mapping

def lookup_mac_vendor(mac: str) -> str:
    if not mac or mac in ("N/A", "Unknown"):
        return "Unknown"
    norm = mac.upper().replace("-", ":")
    prefix = norm[:8]
    if prefix in OFFLINE_OUI:
        return OFFLINE_OUI[prefix]
    if _MAC_DB:
        try:
            return _MAC_DB.lookup(norm)
        except Exception:
            pass
    return "Unknown Vendor"

def send_wake_on_lan(mac_address: str, broadcast_ip: str = "255.255.255.255", port: int = 9) -> str:
    clean_mac = mac_address.replace(":", "").replace("-", "").strip()
    if len(clean_mac) != 12:
        raise ValueError("Invalid MAC address. Expected 12 hex characters.")
    payload = bytes.fromhex("FF" * 6 + clean_mac * 16)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(payload, (broadcast_ip, port))
    return f"Magic Packet sent to {mac_address} via {broadcast_ip}:{port}"

def inspect_ssl_certificate(hostname: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
            cipher = ssock.cipher()
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    not_after_str = cert.get("notAfter", "")
    expiry_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (expiry_dt - datetime.now(timezone.utc)).days
    sans = [val for typ, val in cert.get("subjectAltName", []) if typ == "DNS"]
    return {
        "common_name": subject.get("commonName", "N/A"),
        "issuer": issuer.get("organizationName", issuer.get("commonName", "N/A")),
        "valid_from": cert.get("notBefore", ""),
        "valid_until": not_after_str,
        "days_left": days_left,
        "sans": ", ".join(sans[:10]),
        "cipher": cipher,
    }

def generate_password(length: int = 20, use_symbols: bool = True) -> str:
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{}?" if use_symbols else "")
    return "".join(secrets.choice(alphabet) for _ in range(length))

def compute_hashes(text: str) -> dict:
    data = text.encode("utf-8")
    return {
        "MD5": hashlib.md5(data).hexdigest(),
        "SHA-1": hashlib.sha1(data).hexdigest(),
        "SHA-256": hashlib.sha256(data).hexdigest(),
        "SHA-512": hashlib.sha512(data).hexdigest(),
    }

def launch_remote_session(protocol: str, host: str, username: str = ""):
    os_name = platform.system().lower()
    target = f"{username}@{host}" if username and protocol == "SSH" else host
    if protocol == "RDP":
        if os_name == "windows":
            subprocess.Popen(["mstsc", f"/v:{host}"])
        elif os_name == "linux":
            subprocess.Popen(["xfreerdp", f"/v:{host}"])
        else:
            subprocess.Popen(["open", f"rdp://{host}"])
    elif protocol in ("SSH", "Telnet"):
        cmd_str = f"ssh {target}" if protocol == "SSH" else f"telnet {host}"
        if os_name == "windows":
            subprocess.Popen(["cmd", "/c", "start", "cmd", "/k", cmd_str])
        elif os_name == "darwin":
            subprocess.Popen(["osascript", "-e", f'tell app "Terminal" to do script "{cmd_str}"'])
        else:
            subprocess.Popen(["x-terminal-emulator", "-e", cmd_str])
`,
  },
  {
    path: 'widgets_anim.py',
    description: 'Animated radar sweep, matrix banner, and status badge widgets',
    content: `import math
import random
from PySide6.QtCore import Qt, QTimer, QPropertyAnimation, QEasingCurve, QPointF, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QConicalGradient, QFont
from PySide6.QtWidgets import QWidget, QLabel, QGraphicsOpacityEffect

class HackerRadarWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(220, 220)
        self.angle = 0.0
        self.blips = [(0.35, 45, 1.0), (0.65, 140, 0.7), (0.50, 260, 0.9), (0.80, 315, 0.5)]
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(30)

    def _tick(self):
        self.angle = (self.angle + 3.0) % 360.0
        if random.random() < 0.03:
            self.blips.append((random.uniform(0.2, 0.88), random.uniform(0, 360), 1.0))
            if len(self.blips) > 7:
                self.blips.pop(0)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        size = min(self.width(), self.height()) - 16
        cx, cy, radius = self.width() / 2, self.height() / 2, size / 2
        painter.setPen(QPen(QColor(16, 217, 163, 55), 1))
        for factor in (1.0, 0.75, 0.5, 0.25):
            r = radius * factor
            painter.drawEllipse(QPointF(cx, cy), r, r)
        painter.drawLine(QPointF(cx - radius, cy), QPointF(cx + radius, cy))
        painter.drawLine(QPointF(cx, cy - radius), QPointF(cx, cy + radius))
        grad = QConicalGradient(QPointF(cx, cy), -self.angle)
        grad.setColorAt(0.0, QColor(16, 217, 163, 125))
        grad.setColorAt(0.2, QColor(16, 217, 163, 22))
        grad.setColorAt(0.28, QColor(16, 217, 163, 0))
        painter.setBrush(QBrush(grad))
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(cx, cy), radius, radius)
        rad = math.radians(self.angle)
        painter.setPen(QPen(QColor(16, 217, 163, 220), 2))
        painter.drawLine(QPointF(cx, cy), QPointF(cx + radius * math.cos(rad), cy + radius * math.sin(rad)))
        for dist_f, deg, intensity in self.blips:
            b_rad = math.radians(deg)
            painter.setBrush(QColor(16, 217, 163, int(190 * intensity)))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QPointF(cx + radius * dist_f * math.cos(b_rad), cy + radius * dist_f * math.sin(b_rad)), 4, 4)

class MatrixRainBanner(QWidget):
    def __init__(self, title="Sheldon IT Tools", parent=None):
        super().__init__(parent)
        self.setFixedHeight(84)
        self.title = title
        self.chars = "01ABCDEF9876543210"
        self.drops = [random.randint(0, 12) for _ in range(90)]
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._update_rain)
        self.timer.start(80)

    def _update_rain(self):
        for i in range(len(self.drops)):
            self.drops[i] = (self.drops[i] + 1) % 10
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#0b1016"))
        painter.setFont(QFont("JetBrains Mono", 9))
        cols = max(1, self.width() // 14)
        while len(self.drops) < cols:
            self.drops.append(random.randint(0, 10))
        for i in range(cols):
            y = self.drops[i] * 10
            painter.setPen(QColor(16, 217, 163, 55))
            painter.drawText(i * 14, y, random.choice(self.chars))
        painter.setPen(QColor("#dce6f2"))
        painter.setFont(QFont("Segoe UI", 16, QFont.Bold))
        painter.drawText(QRectF(20, 0, self.width() - 40, self.height()), Qt.AlignVCenter, self.title)

class PulseStatusBadge(QLabel):
    def __init__(self, text="Ready", parent=None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignCenter)
        self.setStyleSheet("background-color: #0e2623; color: #10d9a3; border: 1px solid #1a4d42; border-radius: 6px; padding: 4px 10px;")
        self.effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.effect)
        self.anim = QPropertyAnimation(self.effect, b"opacity")
        self.anim.setDuration(750)
        self.anim.setStartValue(1.0)
        self.anim.setEndValue(0.4)
        self.anim.setEasingCurve(QEasingCurve.InOutSine)
        self.anim.setLoopCount(-1)

    def set_active(self, active: bool, label_text: str):
        self.setText(label_text)
        if active:
            self.setStyleSheet("background-color: #291519; color: #f87171; border: 1px solid #5c242b; border-radius: 6px; padding: 4px 10px;")
            self.anim.start()
        else:
            self.anim.stop()
            self.effect.setOpacity(1.0)
            self.setStyleSheet("background-color: #0e2623; color: #10d9a3; border: 1px solid #1a4d42; border-radius: 6px; padding: 4px 10px;")
`,
  },
  {
    path: 'workers.py',
    description: 'Multi-threaded ARP/ICMP range sweeper, Nmap scanner, Scapy sniffer, and ping monitor',
    content: `import time
import socket
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor
from PySide6.QtCore import QThread, Signal
from utils import lookup_mac_vendor, expand_ip_targets, get_os_arp_table

try:
    import nmap
    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

try:
    from scapy.all import AsyncSniffer, Ether, ARP, srp, get_if_list, conf
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

def get_scapy_interfaces():
    result = [("Auto (Default LAN Route)", None)]
    if not HAS_SCAPY:
        return result
    try:
        for iface_obj in conf.ifaces.values():
            desc = getattr(iface_obj, "description", None) or getattr(iface_obj, "name", str(iface_obj))
            ip = getattr(iface_obj, "ip", "")
            result.append((f"{desc} [{ip}]" if ip and ip != "0.0.0.0" else str(desc), iface_obj))
    except Exception:
        for name in get_if_list():
            result.append((name, name))
    return result

class ARPSweeperWorker(QThread):
    host_found = Signal(str, str, str, str, str, str)
    progress_updated = Signal(int, int)
    log_msg = Signal(str)
    finished_scan = Signal()

    def __init__(self, target_str: str, end_ip: str = "", mode: str = "AUTO", iface=None):
        super().__init__()
        self.target_str = target_str
        self.end_ip = end_ip
        self.mode = mode
        self.iface = iface
        self._running = True

    def stop(self):
        self._running = False

    def _resolve_host(self, ip: str) -> str:
        try:
            socket.setdefaulttimeout(0.6)
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return "N/A"

    def _run_arp_sweep(self, ip_list):
        if not HAS_SCAPY:
            self.log_msg.emit("[!] Scapy not installed; skipping Layer-2 ARP.")
            return False
        self.log_msg.emit(f"[ARP] Sweeping {len(ip_list)} target(s) via Scapy...")
        batch_size = 64
        found_ips = set()
        total = len(ip_list)
        try:
            for i in range(0, total, batch_size):
                if not self._running:
                    break
                chunk = ip_list[i:i + batch_size]
                t0 = time.perf_counter()
                pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=chunk)
                srp_kwargs = {"timeout": 1.8, "verbose": False}
                if self.iface is not None:
                    srp_kwargs["iface"] = self.iface
                answered, _ = srp(pkt, **srp_kwargs)
                rtt = (time.perf_counter() - t0) * 1000.0
                for _, recv in answered:
                    ip = recv.psrc
                    if ip in found_ips:
                        continue
                    found_ips.add(ip)
                    mac = recv.hwsrc.upper()
                    self.host_found.emit(ip, "ONLINE (ARP)", mac, lookup_mac_vendor(mac), self._resolve_host(ip), f"{rtt:.1f} ms")
                self.progress_updated.emit(min(i + batch_size, total), total)
            self.log_msg.emit(f"[ARP] Sweep finished. Found {len(found_ips)} host(s).")
            return True
        except Exception as e:
            self.log_msg.emit(f"[ARP ERROR] {e} (Install Npcap and run as Admin/root)")
            return False

    def _run_icmp_sweep(self, ip_list):
        self.log_msg.emit(f"[ICMP] Sweeping {len(ip_list)} target(s) via Ping + OS ARP Cache...")
        is_win = platform.system().lower() == "windows"
        param, w_param, w_val = ("-n", "-w", "500") if is_win else ("-c", "-W", "1")
        total, completed = len(ip_list), 0
        def ping_one(ip):
            if not self._running:
                return None
            t0 = time.perf_counter()
            kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
            if is_win:
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            res = subprocess.run(["ping", param, "1", w_param, w_val, ip], **kwargs)
            return (ip, (time.perf_counter() - t0) * 1000.0) if res.returncode == 0 else None
        alive = []
        with ThreadPoolExecutor(max_workers=64) as pool:
            for result in pool.map(ping_one, ip_list):
                if not self._running:
                    break
                completed += 1
                self.progress_updated.emit(completed, total)
                if result is not None:
                    alive.append(result)
        arp_cache = get_os_arp_table()
        for ip, rtt in alive:
            mac = arp_cache.get(ip, "N/A")
            vendor = lookup_mac_vendor(mac) if mac != "N/A" else "N/A"
            self.host_found.emit(ip, "ONLINE (ICMP)", mac, vendor, self._resolve_host(ip), f"{rtt:.1f} ms")
        self.log_msg.emit(f"[ICMP] Sweep finished. Found {len(alive)} host(s).")

    def run(self):
        try:
            ip_list = expand_ip_targets(self.target_str, self.end_ip)
            if not ip_list:
                self.log_msg.emit("[!] No valid host IPs.")
                return
            if self.mode == "ARP":
                self._run_arp_sweep(ip_list)
            elif self.mode == "ICMP":
                self._run_icmp_sweep(ip_list)
            else:
                if not self._run_arp_sweep(ip_list) and self._running:
                    self.log_msg.emit("[*] Falling back to ICMP Ping Sweep...")
                    self._run_icmp_sweep(ip_list)
        except Exception as e:
            self.log_msg.emit(f"[INPUT ERROR] {e}")
        finally:
            self.finished_scan.emit()

class NmapWorker(QThread):
    port_found = Signal(str, str, str, str, str)
    log_msg = Signal(str)
    scan_complete = Signal(list, str)
    finished_scan = Signal()

    def __init__(self, target: str, args: str):
        super().__init__()
        self.target, self.args = target, args

    def run(self):
        if not HAS_NMAP:
            self.log_msg.emit("[!] python-nmap or nmap binary not found.")
            self.finished_scan.emit()
            return
        rows, raw_xml = [], ""
        try:
            nm = nmap.PortScanner()
            self.log_msg.emit(f"[*] Running: nmap {self.args} {self.target}")
            nm.scan(hosts=self.target, arguments=self.args)
            raw_xml = nm.get_nmap_last_output()
            if isinstance(raw_xml, bytes):
                raw_xml = raw_xml.decode("utf-8", errors="ignore")
            for host in nm.all_hosts():
                self.log_msg.emit(f"[+] Host: {host} ({nm[host].hostname()}) [{nm[host].state()}]")
                for proto in nm[host].all_protocols():
                    for port in sorted(nm[host][proto].keys()):
                        info = nm[host][proto][port]
                        svc = f"{info.get('name', '')} {info.get('product', '')} {info.get('version', '')}".strip()
                        row = (host, str(port), proto.upper(), info.get("state", ""), svc)
                        rows.append(row)
                        self.port_found.emit(*row)
            self.scan_complete.emit(rows, raw_xml)
        except Exception as e:
            self.log_msg.emit(f"[ERROR] {e}")
        finally:
            self.finished_scan.emit()

class SnifferWorker(QThread):
    packet_captured = Signal(int, str, str, str, str, str, str, object)
    error_msg = Signal(str)

    def __init__(self, iface: str, bpf_filter: str):
        super().__init__()
        self.iface, self.bpf_filter, self.sniffer, self.counter = iface, bpf_filter, None, 0

    def _on_packet(self, pkt):
        self.counter += 1
        src = pkt["IP"].src if pkt.haslayer("IP") else (pkt["ARP"].psrc if pkt.haslayer("ARP") else "L2")
        dst = pkt["IP"].dst if pkt.haslayer("IP") else (pkt["ARP"].pdst if pkt.haslayer("ARP") else "L2")
        self.packet_captured.emit(self.counter, f"{pkt.time:.4f}", str(src), str(dst), str(pkt.lastlayer().name), str(len(pkt)), pkt.summary(), pkt)

    def run(self):
        if not HAS_SCAPY:
            self.error_msg.emit("Scapy not available.")
            return
        try:
            self.sniffer = AsyncSniffer(iface=None if self.iface == "Default" else self.iface, filter=self.bpf_filter.strip() or None, prn=self._on_packet, store=False)
            self.sniffer.start()
            self.exec()
        except Exception as e:
            self.error_msg.emit(str(e))

    def stop_sniffing(self):
        if self.sniffer and getattr(self.sniffer, "running", False):
            self.sniffer.stop()
        self.quit()

class PingMonitorWorker(QThread):
    ping_result = Signal(float, str)

    def __init__(self, target: str, interval: float = 1.0):
        super().__init__()
        self.target, self.interval, self._running = target, interval, True

    def stop(self):
        self._running = False

    def run(self):
        is_win = platform.system().lower() == "windows"
        param = "-n" if is_win else "-c"
        kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        if is_win:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        while self._running:
            start = time.perf_counter()
            res = subprocess.run(["ping", param, "1", self.target], **kwargs)
            elapsed = (time.perf_counter() - start) * 1000.0
            self.ping_result.emit(round(elapsed, 2) if res.returncode == 0 else -1.0,
                                  f"Reply from {self.target}: {elapsed:.1f} ms" if res.returncode == 0 else f"Timeout: {self.target}")
            time.sleep(self.interval)
`,
  },
  {
    path: 'ssh_deployer.py',
    description: 'Built-in Paramiko SSH client + ROS 2 & Linux package deployment module',
    content: `import os
import json
from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTabWidget, QLabel, QLineEdit,
    QPushButton, QTextEdit, QComboBox, QSpinBox, QCheckBox, QFileDialog,
    QGroupBox, QGridLayout, QMessageBox
)

try:
    import paramiko
    HAS_PARAMIKO = True
except ImportError:
    HAS_PARAMIKO = False

PROFILES_FILE = os.path.expanduser("~/.sheldon_ssh_profiles.json")

class SSHSessionWorker(QThread):
    output_received = Signal(str)
    status_changed = Signal(bool, str)

    def __init__(self, host, port, user, password, key_path=""):
        super().__init__()
        self.host, self.port, self.user, self.password, self.key_path = host, port, user, password, key_path
        self.client = self.channel = None
        self._running = True

    def send_command(self, cmd):
        if self.channel and not self.channel.closed:
            self.channel.send(cmd + "\\n")

    def disconnect_ssh(self):
        self._running = False
        for obj in (self.channel, self.client):
            try:
                if obj:
                    obj.close()
            except Exception:
                pass

    def run(self):
        if not HAS_PARAMIKO:
            self.output_received.emit("[ERROR] paramiko not installed.\\n")
            self.status_changed.emit(False, "Missing paramiko")
            return
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs = {"hostname": self.host, "port": self.port, "username": self.user, "timeout": 10}
            if self.key_path and os.path.exists(self.key_path):
                kwargs["key_filename"] = self.key_path
            else:
                kwargs["password"] = self.password
            self.client.connect(**kwargs)
            self.channel = self.client.invoke_shell(term="xterm", width=120, height=35)
            self.channel.settimeout(0.2)
            self.status_changed.emit(True, f"SSH: {self.user}@{self.host}")
            while self._running and not self.channel.closed:
                if self.channel.recv_ready():
                    self.output_received.emit(self.channel.recv(4096).decode("utf-8", errors="replace"))
                else:
                    self.msleep(40)
        except Exception as e:
            self.output_received.emit(f"[SSH ERROR] {e}\\n")
        finally:
            self.disconnect_ssh()
            self.status_changed.emit(False, "Ready")

class RemoteScriptWorker(QThread):
    log_line = Signal(str)
    finished_ok = Signal(bool)

    def __init__(self, host, port, user, password, key_path, script):
        super().__init__()
        self.host, self.port, self.user, self.password, self.key_path, self.script = host, port, user, password, key_path, script

    def run(self):
        if not HAS_PARAMIKO:
            self.log_line.emit("[ERROR] paramiko not installed.")
            self.finished_ok.emit(False)
            return
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            kwargs = {"hostname": self.host, "port": self.port, "username": self.user, "timeout": 12}
            if self.key_path and os.path.exists(self.key_path):
                kwargs["key_filename"] = self.key_path
            else:
                kwargs["password"] = self.password
            client.connect(**kwargs)
            sftp = client.open_sftp()
            remote = "/tmp/sheldon_deploy.sh"
            with sftp.open(remote, "w") as rf:
                rf.write(self.script)
            sftp.chmod(remote, 0o755)
            sftp.close()
            cmd = f"DEBIAN_FRONTEND=noninteractive bash {remote}" if self.user == "root" else f"sudo -S DEBIAN_FRONTEND=noninteractive bash {remote}"
            stdin, stdout, _ = client.exec_command(cmd, get_pty=True)
            if self.user != "root" and self.password:
                stdin.write(self.password + "\\n")
                stdin.flush()
            for line in iter(stdout.readline, ""):
                self.log_line.emit(line.rstrip("\\r\\n"))
            self.finished_ok.emit(stdout.channel.recv_exit_status() == 0)
        except Exception as e:
            self.log_line.emit(f"[DEPLOY ERROR] {e}")
            self.finished_ok.emit(False)
        finally:
            client.close()

class SSHDeployPage(QWidget):
    ssh_state = Signal(bool, str)

    def __init__(self):
        super().__init__()
        self.ssh_worker = self.deploy_worker = None
        self.profiles = self._load_profiles()
        layout = QVBoxLayout(self)
        conn_box = QGroupBox("SSH Connection")
        g = QGridLayout(conn_box)
        self.host_in = QLineEdit("192.168.1.50")
        self.port_in = QSpinBox(); self.port_in.setRange(1, 65535); self.port_in.setValue(22)
        self.user_in = QLineEdit("ubuntu")
        self.pass_in = QLineEdit(); self.pass_in.setEchoMode(QLineEdit.Password)
        self.key_in = QLineEdit()
        self.connect_btn = QPushButton("Connect SSH")
        self.disconnect_btn = QPushButton("Disconnect", objectName="DangerBtn"); self.disconnect_btn.setEnabled(False)
        self.connect_btn.clicked.connect(self.connect_ssh)
        self.disconnect_btn.clicked.connect(self.disconnect_ssh)
        g.addWidget(QLabel("Host:"), 0, 0); g.addWidget(self.host_in, 0, 1)
        g.addWidget(QLabel("Port:"), 0, 2); g.addWidget(self.port_in, 0, 3)
        g.addWidget(QLabel("User:"), 1, 0); g.addWidget(self.user_in, 1, 1)
        g.addWidget(QLabel("Password:"), 1, 2); g.addWidget(self.pass_in, 1, 3)
        g.addWidget(self.connect_btn, 0, 4); g.addWidget(self.disconnect_btn, 1, 4)
        layout.addWidget(conn_box)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        term_tab = QWidget(); tl = QVBoxLayout(term_tab)
        self.term_output = QTextEdit(readOnly=True)
        self.cmd_input = QLineEdit(); self.cmd_input.setPlaceholderText("Command...")
        self.cmd_input.returnPressed.connect(self._send_cmd)
        tl.addWidget(self.term_output); tl.addWidget(self.cmd_input)
        self.tabs.addTab(term_tab, "SSH Terminal")

        pkg_tab = QWidget(); pl = QVBoxLayout(pkg_tab)
        self.ros_combo = QComboBox()
        self.ros_combo.addItems(["None", "ROS 2 Humble Desktop (22.04)", "ROS 2 Humble Base (22.04)", "ROS 2 Jazzy Desktop (24.04)", "ROS 2 Jazzy Base (24.04)"])
        self.custom_pkgs = QLineEdit(); self.custom_pkgs.setPlaceholderText("Extra APT packages...")
        self.deploy_log = QTextEdit(readOnly=True)
        btn_deploy = QPushButton("Install via SSH"); btn_deploy.clicked.connect(self._deploy_remote)
        btn_sh = QPushButton("Export .sh Script"); btn_sh.clicked.connect(lambda: self._export_script(False))
        btn_off = QPushButton("Export Offline .deb Bundler"); btn_off.clicked.connect(lambda: self._export_script(True))
        pl.addWidget(QLabel("ROS 2 Stack:")); pl.addWidget(self.ros_combo)
        pl.addWidget(QLabel("Extra APT Packages:")); pl.addWidget(self.custom_pkgs)
        row = QHBoxLayout(); row.addWidget(btn_deploy); row.addWidget(btn_sh); row.addWidget(btn_off)
        pl.addLayout(row); pl.addWidget(self.deploy_log)
        self.tabs.addTab(pkg_tab, "Linux & ROS 2 Installer")

    def set_target_host(self, ip):
        self.host_in.setText(ip)

    def _load_profiles(self):
        if os.path.exists(PROFILES_FILE):
            try:
                with open(PROFILES_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def connect_ssh(self):
        self.connect_btn.setEnabled(False); self.disconnect_btn.setEnabled(True)
        self.ssh_worker = SSHSessionWorker(self.host_in.text().strip(), self.port_in.value(), self.user_in.text().strip(), self.pass_in.text(), self.key_in.text().strip())
        self.ssh_worker.output_received.connect(self.term_output.insertPlainText)
        self.ssh_worker.status_changed.connect(lambda ok, lbl: (self.connect_btn.setEnabled(not ok), self.disconnect_btn.setEnabled(ok), self.ssh_state.emit(ok, lbl)))
        self.ssh_worker.start()

    def disconnect_ssh(self):
        if self.ssh_worker:
            self.ssh_worker.disconnect_ssh()
            self.ssh_worker.wait()

    def _send_cmd(self):
        if self.ssh_worker:
            self.ssh_worker.send_command(self.cmd_input.text())
            self.cmd_input.clear()

    def _build_script(self, offline=False):
        choice = self.ros_combo.currentText()
        distro = "humble" if "Humble" in choice else ("jazzy" if "Jazzy" in choice else "")
        pkgs = ["curl", "git", "htop", "tmux", "net-tools", "nmap"]
        lines = ["#!/usr/bin/env bash", "set -e", "apt-get update -y"]
        if distro:
            lines += [
                "apt-get install -y software-properties-common curl gnupg lsb-release",
                "add-apt-repository -y universe || true",
                "curl -sSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg",
                'echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu $(. /etc/os-release && echo $UBUNTU_CODENAME) main" > /etc/apt/sources.list.d/ros2.list',
                "apt-get update -y",
            ]
            pkgs += [f"ros-{distro}-desktop" if "Desktop" in choice else f"ros-{distro}-ros-base", "python3-colcon-common-extensions", "python3-rosdep"]
        pkgs += self.custom_pkgs.text().strip().split()
        if offline:
            lines += ["mkdir -p ./offline_linux_pkgs && cd ./offline_linux_pkgs", f"apt-get install --download-only -y {' '.join(pkgs)}", "cp /var/cache/apt/archives/*.deb . || true"]
        else:
            lines.append(f"apt-get install -y {' '.join(pkgs)}")
        return "\\n".join(lines)

    def _deploy_remote(self):
        self.deploy_log.clear()
        self.deploy_worker = RemoteScriptWorker(self.host_in.text().strip(), self.port_in.value(), self.user_in.text().strip(), self.pass_in.text(), self.key_in.text().strip(), self._build_script(False))
        self.deploy_worker.log_line.connect(self.deploy_log.append)
        self.deploy_worker.start()

    def _export_script(self, offline):
        path, _ = QFileDialog.getSaveFileName(self, "Save Script", "offline_pkgs.sh" if offline else "provision.sh", "Shell (*.sh)")
        if path:
            with open(path, "w", encoding="utf-8", newline="\\n") as f:
                f.write(self._build_script(offline))
`,
  },
  {
    path: 'pages.py',
    description: 'All GUI pages: Dashboard, IP/ARP Range Sweeper, Nmap, Packet Sniffer, Ping Monitor, and Admin Toolkit',
    content: `import csv
import html
import json
import ipaddress
import socket
import psutil
import pyqtgraph as pg

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QFormLayout, QFrame,
    QLabel, QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QComboBox, QTextEdit, QSplitter, QTreeWidget,
    QTreeWidgetItem, QTabWidget, QMenu, QFileDialog, QMessageBox,
    QCheckBox, QSpinBox, QProgressBar
)

from widgets_anim import HackerRadarWidget, MatrixRainBanner
from workers import ARPSweeperWorker, NmapWorker, SnifferWorker, PingMonitorWorker, HAS_SCAPY, get_scapy_interfaces
from utils import (
    send_wake_on_lan, inspect_ssl_certificate, generate_password,
    compute_hashes, launch_remote_session, get_local_lan_info
)

if HAS_SCAPY:
    from scapy.all import get_if_list, wrpcap, rdpcap, hexdump

pg.setConfigOption("background", "#0b1016")
pg.setConfigOption("foreground", "#10d9a3")


class DashboardPage(QWidget):
    navigate_to = Signal(int)

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(MatrixRainBanner("Sheldon IT Tools"))
        top = QHBoxLayout()

        radar_card = QFrame(objectName="PanelCard")
        rl = QVBoxLayout(radar_card)
        rl.addWidget(QLabel("Network Sweep Radar"), alignment=Qt.AlignCenter)
        rl.addWidget(HackerRadarWidget())
        top.addWidget(radar_card, 1)

        sys_card = QFrame(objectName="PanelCard")
        sl = QVBoxLayout(sys_card)
        self.cpu_bar = QProgressBar()
        self.ram_bar = QProgressBar()
        self.disk_bar = QProgressBar()
        self.net_lbl = QLabel("Net I/O: Calculating...")
        sl.addWidget(QLabel(f"Host: {socket.gethostname()}"))
        sl.addWidget(QLabel("CPU Usage:")); sl.addWidget(self.cpu_bar)
        sl.addWidget(QLabel("Memory Usage:")); sl.addWidget(self.ram_bar)
        sl.addWidget(QLabel("Disk Usage (/):")); sl.addWidget(self.disk_bar)
        sl.addWidget(self.net_lbl); sl.addStretch()
        top.addWidget(sys_card, 2)
        layout.addLayout(top)

        grid = QGridLayout()
        for i, (label, idx) in enumerate([
            ("IP & ARP Sweeper", 1), ("Nmap Port Scanner", 2), ("Packet Sniffer", 3),
            ("Ping Graph Monitor", 4), ("SSH & ROS 2 Deployer", 5), ("IT Admin Toolkit", 6),
        ]):
            btn = QPushButton(label)
            btn.setMinimumHeight(56)
            btn.clicked.connect(lambda _, p=idx: self.navigate_to.emit(p))
            grid.addWidget(btn, i // 3, i % 3)
        layout.addLayout(grid)

        self.prev_net = psutil.net_io_counters()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(1000)

    def _tick(self):
        self.cpu_bar.setValue(int(psutil.cpu_percent()))
        self.ram_bar.setValue(int(psutil.virtual_memory().percent))
        self.disk_bar.setValue(int(psutil.disk_usage("/").percent))
        now = psutil.net_io_counters()
        tx = (now.bytes_sent - self.prev_net.bytes_sent) / 1024
        rx = (now.bytes_recv - self.prev_net.bytes_recv) / 1024
        self.prev_net = now
        self.net_lbl.setText(f"Net I/O: TX {tx:.1f} KB/s | RX {rx:.1f} KB/s")


class IPScannerPage(QWidget):
    send_to_nmap = Signal(str)
    send_to_ping = Signal(str)
    send_to_ssh = Signal(str)
    send_to_wol = Signal(str)
    scan_state = Signal(bool, str)

    def __init__(self):
        super().__init__()
        self.worker = None
        self.ifaces = get_scapy_interfaces()
        local_ip, cidr, start, end = get_local_lan_info()
        layout = QVBoxLayout(self)

        row1 = QHBoxLayout()
        self.target_mode = QComboBox()
        self.target_mode.addItems(["IP Range (Start - End)", "CIDR / Shorthand"])
        self.target_mode.currentIndexChanged.connect(self._toggle_inputs)
        self.cidr_in = QLineEdit(cidr); self.cidr_in.setVisible(False)
        self.start_in = QLineEdit(start)
        self.dash_lbl = QLabel("to")
        self.end_in = QLineEdit(end)
        detect_btn = QPushButton("Auto-Detect LAN")
        detect_btn.clicked.connect(self._detect)
        for w in (self.target_mode, self.cidr_in, self.start_in, self.dash_lbl, self.end_in, detect_btn):
            row1.addWidget(w)
        layout.addLayout(row1)

        row2 = QHBoxLayout()
        self.engine_combo = QComboBox()
        self.engine_combo.addItems(["Auto (ARP -> ICMP Fallback)", "ARP Only", "ICMP Ping + ARP Cache"])
        self.iface_combo = QComboBox()
        for idx, (label, _) in enumerate(self.ifaces):
            self.iface_combo.addItem(label)
            if local_ip in label:
                self.iface_combo.setCurrentIndex(idx)
        self.scan_btn = QPushButton("Start Sweep")
        self.stop_btn = QPushButton("Stop", objectName="DangerBtn"); self.stop_btn.setEnabled(False)
        b_csv = QPushButton("CSV"); b_csv.clicked.connect(lambda: self._export("csv"))
        b_json = QPushButton("JSON"); b_json.clicked.connect(lambda: self._export("json"))
        b_html = QPushButton("HTML"); b_html.clicked.connect(lambda: self._export("html"))
        for w in (self.engine_combo, self.iface_combo, self.scan_btn, self.stop_btn, b_csv, b_json, b_html):
            row2.addWidget(w)
        layout.addLayout(row2)

        self.progress = QProgressBar()
        layout.addWidget(self.progress)
        splitter = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["IP Address", "Status", "MAC Address", "Vendor (OUI)", "Hostname", "RTT"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        self.log_box = QTextEdit(readOnly=True); self.log_box.setMaximumHeight(120)
        splitter.addWidget(self.table); splitter.addWidget(self.log_box)
        layout.addWidget(splitter)

        self.scan_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(lambda: self.worker.stop() if self.worker else None)

    def _toggle_inputs(self, idx):
        is_range = idx == 0
        self.start_in.setVisible(is_range); self.dash_lbl.setVisible(is_range); self.end_in.setVisible(is_range)
        self.cidr_in.setVisible(not is_range)

    def _detect(self):
        _, cidr, start, end = get_local_lan_info()
        self.cidr_in.setText(cidr); self.start_in.setText(start); self.end_in.setText(end)

    def start_scan(self):
        self.table.setRowCount(0); self.log_box.clear(); self.progress.setValue(0)
        self.scan_btn.setEnabled(False); self.stop_btn.setEnabled(True)
        txt = self.engine_combo.currentText()
        mode = "ARP" if txt.startswith("ARP") else ("ICMP" if txt.startswith("ICMP") else "AUTO")
        iface = self.ifaces[self.iface_combo.currentIndex()][1]
        t_str = self.start_in.text().strip() if self.target_mode.currentIndex() == 0 else self.cidr_in.text().strip()
        e_str = self.end_in.text().strip() if self.target_mode.currentIndex() == 0 else ""
        self.scan_state.emit(True, f"Sweeping ({mode})")
        self.worker = ARPSweeperWorker(t_str, e_str, mode, iface)
        self.worker.host_found.connect(self._add_row)
        self.worker.progress_updated.connect(lambda c, t: (self.progress.setMaximum(max(1, t)), self.progress.setValue(c)))
        self.worker.log_msg.connect(self.log_box.append)
        self.worker.finished_scan.connect(lambda: (self.scan_btn.setEnabled(True), self.stop_btn.setEnabled(False), self.scan_state.emit(False, "Ready")))
        self.worker.start()

    def _add_row(self, ip, status, mac, vendor, host, rtt):
        r = self.table.rowCount(); self.table.insertRow(r)
        for c, v in enumerate((ip, status, mac, vendor, host, rtt)):
            self.table.setItem(r, c, QTableWidgetItem(v))

    def _export(self, fmt):
        if self.table.rowCount() == 0:
            return
        headers = ["IP", "Status", "MAC", "Vendor", "Hostname", "RTT"]
        rows = [[self.table.item(r, c).text() for c in range(6)] for r in range(self.table.rowCount())]
        path, _ = QFileDialog.getSaveFileName(self, f"Export {fmt.upper()}", f"ip_sweep.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if not path:
            return
        if fmt == "csv":
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f); w.writerow(headers); w.writerows(rows)
        elif fmt == "json":
            with open(path, "w", encoding="utf-8") as f:
                json.dump([dict(zip(headers, r)) for r in rows], f, indent=2)
        else:
            trs = "".join(f"<tr>{''.join(f'<td>{html.escape(v)}</td>' for v in r)}</tr>" for r in rows)
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"<html><body><table><tr>{''.join(f'<th>{h}</th>' for h in headers)}</tr>{trs}</table></body></html>")

    def _menu(self, pos):
        row = self.table.currentRow()
        if row < 0:
            return
        ip, mac = self.table.item(row, 0).text(), self.table.item(row, 2).text()
        menu = QMenu(self)
        a_ssh = QAction(f"Connect Built-in SSH -> {ip}", self); a_ssh.triggered.connect(lambda: self.send_to_ssh.emit(ip))
        a_rdp = QAction(f"Launch RDP -> {ip}", self); a_rdp.triggered.connect(lambda: launch_remote_session("RDP", ip))
        a_nmap = QAction(f"Scan with Nmap -> {ip}", self); a_nmap.triggered.connect(lambda: self.send_to_nmap.emit(ip))
        a_ping = QAction(f"Monitor Ping -> {ip}", self); a_ping.triggered.connect(lambda: self.send_to_ping.emit(ip))
        a_wol = QAction(f"Wake-on-LAN -> {mac}", self); a_wol.triggered.connect(lambda: self.send_to_wol.emit(mac))
        menu.addActions([a_ssh, a_rdp, a_nmap, a_ping, a_wol])
        menu.exec(self.table.viewport().mapToGlobal(pos))


class PortScannerPage(QWidget):
    scan_state = Signal(bool, str)

    def __init__(self):
        super().__init__()
        self.worker = None; self.last_rows = []; self.last_xml = ""
        layout = QVBoxLayout(self)
        r1 = QHBoxLayout()
        self.target_in = QLineEdit("127.0.0.1")
        self.flags_in = QLineEdit("-sV -T4")
        self.scan_btn = QPushButton("Run Nmap")
        b_csv = QPushButton("CSV"); b_csv.clicked.connect(lambda: self._export("csv"))
        b_html = QPushButton("HTML"); b_html.clicked.connect(lambda: self._export("html"))
        b_xml = QPushButton("XML"); b_xml.clicked.connect(lambda: self._export("xml"))
        for w in (QLabel("Target:"), self.target_in, QLabel("Flags:"), self.flags_in, self.scan_btn, b_csv, b_html, b_xml):
            r1.addWidget(w)
        layout.addLayout(r1)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Host", "Port", "Protocol", "State", "Service"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.log = QTextEdit(readOnly=True)
        sp = QSplitter(Qt.Vertical); sp.addWidget(self.table); sp.addWidget(self.log)
        layout.addWidget(sp)
        self.scan_btn.clicked.connect(self.start_scan)

    def start_scan(self):
        self.table.setRowCount(0); self.log.clear(); self.scan_btn.setEnabled(False)
        self.scan_state.emit(True, "Scanning ports")
        self.worker = NmapWorker(self.target_in.text().strip(), self.flags_in.text().strip())
        self.worker.port_found.connect(self._add)
        self.worker.log_msg.connect(self.log.append)
        self.worker.scan_complete.connect(lambda r, x: (setattr(self, "last_rows", r), setattr(self, "last_xml", x)))
        self.worker.finished_scan.connect(lambda: (self.scan_btn.setEnabled(True), self.scan_state.emit(False, "Ready")))
        self.worker.start()

    def _add(self, *vals):
        r = self.table.rowCount(); self.table.insertRow(r)
        for c, v in enumerate(vals):
            self.table.setItem(r, c, QTableWidgetItem(v))

    def _export(self, fmt):
        if fmt == "xml" and self.last_xml:
            p, _ = QFileDialog.getSaveFileName(self, "Save XML", "nmap.xml", "XML (*.xml)")
            if p:
                open(p, "w", encoding="utf-8").write(self.last_xml)
        elif self.last_rows:
            p, _ = QFileDialog.getSaveFileName(self, f"Save {fmt.upper()}", f"nmap.{fmt}", f"{fmt.upper()} (*.{fmt})")
            if p and fmt == "csv":
                with open(p, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f); w.writerow(["Host", "Port", "Proto", "State", "Service"]); w.writerows(self.last_rows)
            elif p and fmt == "html":
                trs = "".join(f"<tr>{''.join(f'<td>{html.escape(c)}</td>' for c in row)}</tr>" for row in self.last_rows)
                open(p, "w", encoding="utf-8").write(f"<html><body><table>{trs}</table></body></html>")


class SnifferPage(QWidget):
    scan_state = Signal(bool, str)

    def __init__(self):
        super().__init__()
        self.worker = None; self.packets = []
        layout = QVBoxLayout(self)
        bar = QHBoxLayout()
        self.iface_combo = QComboBox(); self.iface_combo.addItem("Default")
        if HAS_SCAPY:
            self.iface_combo.addItems(get_if_list())
        self.filter_in = QLineEdit(); self.filter_in.setPlaceholderText("BPF Filter (e.g. tcp port 443)")
        self.start_btn = QPushButton("Capture")
        self.stop_btn = QPushButton("Stop", objectName="DangerBtn"); self.stop_btn.setEnabled(False)
        open_btn = QPushButton("Open .pcap"); open_btn.clicked.connect(self._open)
        save_btn = QPushButton("Save .pcap"); save_btn.clicked.connect(self._save)
        for w in (self.iface_combo, self.filter_in, self.start_btn, self.stop_btn, open_btn, save_btn):
            bar.addWidget(w)
        layout.addLayout(bar)
        vs = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["No.", "Time", "Source", "Destination", "Protocol", "Len", "Info"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.cellClicked.connect(self._inspect)
        bs = QSplitter(Qt.Horizontal)
        self.tree = QTreeWidget(); self.tree.setHeaderLabels(["Layer / Field", "Value"])
        self.hex_view = QTextEdit(readOnly=True)
        bs.addWidget(self.tree); bs.addWidget(self.hex_view)
        vs.addWidget(self.table); vs.addWidget(bs)
        layout.addWidget(vs)
        self.start_btn.clicked.connect(self._start)
        self.stop_btn.clicked.connect(self._stop)

    def _start(self):
        self.table.setRowCount(0); self.packets.clear()
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True)
        self.scan_state.emit(True, "Capturing")
        self.worker = SnifferWorker(self.iface_combo.currentText(), self.filter_in.text())
        self.worker.packet_captured.connect(self._add)
        self.worker.error_msg.connect(lambda e: QMessageBox.critical(self, "Capture Error", e))
        self.worker.start()

    def _stop(self):
        if self.worker:
            self.worker.stop_sniffing(); self.worker.wait()
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False)
        self.scan_state.emit(False, "Ready")

    def _add(self, idx, ts, src, dst, proto, length, summary, pkt):
        self.packets.append(pkt)
        r = self.table.rowCount(); self.table.insertRow(r)
        for c, v in enumerate((str(idx), ts, src, dst, proto, length, summary)):
            self.table.setItem(r, c, QTableWidgetItem(v))

    def _inspect(self, row, _col):
        if row >= len(self.packets):
            return
        pkt = self.packets[row]; self.tree.clear(); layer = pkt
        while layer and layer.name != "NoPayload":
            item = QTreeWidgetItem([layer.name, f"{len(layer)} bytes"])
            for k, v in layer.fields.items():
                QTreeWidgetItem(item, [str(k), str(v)])
            self.tree.addTopLevelItem(item); item.setExpanded(True); layer = layer.payload
        self.hex_view.setText(hexdump(pkt, dump=True))

    def _save(self):
        if self.packets and HAS_SCAPY:
            p, _ = QFileDialog.getSaveFileName(self, "Save PCAP", "capture.pcap", "PCAP (*.pcap)")
            if p:
                wrpcap(p, self.packets)

    def _open(self):
        if not HAS_SCAPY:
            return
        p, _ = QFileDialog.getOpenFileName(self, "Open PCAP", "", "PCAP (*.pcap *.pcapng)")
        if p:
            self.table.setRowCount(0); self.packets.clear()
            for i, pkt in enumerate(rdpcap(p), 1):
                src = pkt["IP"].src if pkt.haslayer("IP") else "L2"
                dst = pkt["IP"].dst if pkt.haslayer("IP") else "L2"
                self._add(i, f"{pkt.time:.4f}", src, dst, pkt.lastlayer().name, str(len(pkt)), pkt.summary(), pkt)


class PingMonitorPage(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None; self.latencies = []
        layout = QVBoxLayout(self)
        bar = QHBoxLayout()
        self.target_in = QLineEdit("8.8.8.8")
        self.start_btn = QPushButton("Start")
        self.stop_btn = QPushButton("Stop", objectName="DangerBtn"); self.stop_btn.setEnabled(False)
        for w in (QLabel("Target:"), self.target_in, self.start_btn, self.stop_btn):
            bar.addWidget(w)
        layout.addLayout(bar)
        self.plot = pg.PlotWidget(title="Latency (ms)")
        self.curve = self.plot.plot(pen=pg.mkPen("#10d9a3", width=2))
        layout.addWidget(self.plot)
        self.log = QTextEdit(readOnly=True); self.log.setMaximumHeight(120)
        layout.addWidget(self.log)
        self.start_btn.clicked.connect(self._start)
        self.stop_btn.clicked.connect(self._stop)

    def _start(self):
        self.latencies.clear(); self.log.clear()
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True)
        self.worker = PingMonitorWorker(self.target_in.text().strip())
        self.worker.ping_result.connect(lambda ms, txt: (self.latencies.append(max(0, ms)), self.curve.setData(self.latencies[-100:]), self.log.append(txt)))
        self.worker.start()

    def _stop(self):
        if self.worker:
            self.worker.stop(); self.worker.wait()
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False)


class AdminToolkitPage(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self); self.tabs = QTabWidget(); layout.addWidget(self.tabs)
        wol = QWidget(); wf = QFormLayout(wol)
        self.wol_mac = QLineEdit("AA:BB:CC:DD:EE:FF")
        wb = QPushButton("Send Magic Packet"); self.wol_out = QTextEdit(readOnly=True)
        wb.clicked.connect(self._do_wol)
        wf.addRow("MAC:", self.wol_mac); wf.addRow(wb); wf.addRow(self.wol_out)
        self.tabs.addTab(wol, "Wake-on-LAN")

        ssl_t = QWidget(); sf = QFormLayout(ssl_t)
        self.ssl_host = QLineEdit("google.com"); self.ssl_port = QSpinBox(); self.ssl_port.setRange(1, 65535); self.ssl_port.setValue(443)
        sb = QPushButton("Inspect SSL"); self.ssl_out = QTextEdit(readOnly=True)
        sb.clicked.connect(self._do_ssl)
        sf.addRow("Host:", self.ssl_host); sf.addRow("Port:", self.ssl_port); sf.addRow(sb); sf.addRow(self.ssl_out)
        self.tabs.addTab(ssl_t, "SSL Inspector")

        sec = QWidget(); cf = QFormLayout(sec)
        self.pw_len = QSpinBox(); self.pw_len.setRange(8, 128); self.pw_len.setValue(20)
        self.pw_out = QLineEdit()
        pb = QPushButton("Generate Password"); pb.clicked.connect(lambda: self.pw_out.setText(generate_password(self.pw_len.value(), True)))
        self.hash_in = QLineEdit("SheldonITTools"); self.hash_out = QTextEdit(readOnly=True)
        hb = QPushButton("Compute Hashes"); hb.clicked.connect(lambda: self.hash_out.setText(json.dumps(compute_hashes(self.hash_in.text()), indent=2)))
        cf.addRow("Length:", self.pw_len); cf.addRow(pb, self.pw_out); cf.addRow("Text:", self.hash_in); cf.addRow(hb); cf.addRow(self.hash_out)
        self.tabs.addTab(sec, "Password & Hash")

    def _do_wol(self):
        try:
            self.wol_out.append(f"[OK] {send_wake_on_lan(self.wol_mac.text().strip())}")
        except Exception as e:
            self.wol_out.append(f"[ERROR] {e}")

    def _do_ssl(self):
        try:
            info = inspect_ssl_certificate(self.ssl_host.text().strip(), self.ssl_port.value())
            self.ssl_out.setText(json.dumps(info, indent=2, default=str))
        except Exception as e:
            self.ssl_out.setText(f"SSL Inspection Failed: {e}")
`,
  },
  {
    path: 'main.py',
    description: 'Main application entry point connecting all 7 modules',
    content: `import sys
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QListWidget, QStackedWidget, QLabel
from theme import CYBER_QSS
from widgets_anim import PulseStatusBadge
from pages import DashboardPage, IPScannerPage, PortScannerPage, SnifferPage, PingMonitorPage, AdminToolkitPage
from ssh_deployer import SSHDeployPage

class SheldonITTools(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Sheldon IT Tools")
        self.resize(1320, 820)
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        nav = QWidget(); nav.setFixedWidth(235)
        nl = QVBoxLayout(nav)
        brand = QLabel("Sheldon IT Tools")
        brand.setAlignment(Qt.AlignCenter)
        brand.setStyleSheet("color: #10d9a3; font-size: 13pt; font-weight: bold; padding: 8px;")
        self.status_badge = PulseStatusBadge("Ready")
        self.sidebar = QListWidget(objectName="Sidebar")
        self.sidebar.addItems([
            "Dashboard",
            "IP & ARP Sweeper",
            "Nmap Port Scanner",
            "Packet Sniffer",
            "Ping Graph Monitor",
            "SSH & ROS 2 Deployer",
            "IT Admin Toolkit",
        ])
        nl.addWidget(brand); nl.addWidget(self.status_badge, alignment=Qt.AlignCenter); nl.addWidget(self.sidebar)

        self.pages = QStackedWidget()
        self.dash_page = DashboardPage()
        self.ip_page = IPScannerPage()
        self.nmap_page = PortScannerPage()
        self.sniff_page = SnifferPage()
        self.ping_page = PingMonitorPage()
        self.ssh_page = SSHDeployPage()
        self.admin_page = AdminToolkitPage()
        for p in (self.dash_page, self.ip_page, self.nmap_page, self.sniff_page, self.ping_page, self.ssh_page, self.admin_page):
            self.pages.addWidget(p)

        self.sidebar.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.dash_page.navigate_to.connect(self.sidebar.setCurrentRow)
        self.ip_page.send_to_nmap.connect(lambda ip: (self.nmap_page.target_in.setText(ip), self.sidebar.setCurrentRow(2)))
        self.ip_page.send_to_ping.connect(lambda ip: (self.ping_page.target_in.setText(ip), self.sidebar.setCurrentRow(4)))
        self.ip_page.send_to_ssh.connect(lambda ip: (self.ssh_page.set_target_host(ip), self.sidebar.setCurrentRow(5)))
        self.ip_page.send_to_wol.connect(lambda mac: (self.admin_page.wol_mac.setText(mac), self.admin_page.tabs.setCurrentIndex(0), self.sidebar.setCurrentRow(6)))

        self.ip_page.scan_state.connect(self.status_badge.set_active)
        self.nmap_page.scan_state.connect(self.status_badge.set_active)
        self.sniff_page.scan_state.connect(self.status_badge.set_active)
        self.ssh_page.ssh_state.connect(self.status_badge.set_active)

        self.sidebar.setCurrentRow(0)
        outer.addWidget(nav); outer.addWidget(self.pages)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(CYBER_QSS)
    window = SheldonITTools()
    window.show()
    sys.exit(app.exec())
`,
  },
  {
    path: 'test_diagnostics.py',
    description: 'Pre-packaging verification script for range parser, OUI lookup, Scapy, and Nmap',
    content: `from utils import expand_ip_targets, get_local_lan_info, lookup_mac_vendor, get_os_arp_table
from workers import HAS_SCAPY, HAS_NMAP, get_scapy_interfaces

print("=== 1. Local LAN Auto-Detect ===")
ip, cidr, start, end = get_local_lan_info()
print(f"IP: {ip} | CIDR: {cidr} | Range: {start} -> {end}")

print("\\n=== 2. IP Range & CIDR Parser Tests ===")
assert len(expand_ip_targets("192.168.1.10", "192.168.1.20")) == 11
assert len(expand_ip_targets("192.168.1.10-20")) == 11
assert len(expand_ip_targets("192.168.1.0/24")) == 254
print("All IP Range/CIDR tests PASSED.")

print("\\n=== 3. Offline OUI Vendor Test ===")
print("00:50:56:11:22:33 ->", lookup_mac_vendor("00:50:56:11:22:33"))
print("OS ARP Table entries:", len(get_os_arp_table()))

print("\\n=== 4. Engine Availability ===")
print("Scapy Available:", HAS_SCAPY)
print("Nmap Available :", HAS_NMAP)
if HAS_SCAPY:
    for lbl, _ in get_scapy_interfaces():
        print(" -", lbl)
`,
  },
  {
    path: 'packaging/SheldonITTools.spec',
    description: 'PyInstaller spec bundling PySide6, Scapy, PyQtGraph, Paramiko, and offline OUI database',
    content: `# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_all

datas = []
binaries = []
hiddenimports = [
    "PySide6.QtCore", "PySide6.QtGui", "PySide6.QtWidgets",
    "pyqtgraph", "nmap", "psutil", "mac_vendor_lookup",
    "paramiko", "cryptography", "bcrypt", "nacl",
]
for pkg in ("scapy", "pyqtgraph", "mac_vendor_lookup", "paramiko"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hiddenimports += h

oui_cache = os.path.expanduser("~/.cache/mac-vendors.txt")
if os.path.exists(oui_cache):
    datas.append((oui_cache, "mac_vendor_lookup_cache"))

a = Analysis(["../main.py"], pathex=[".."], binaries=binaries, datas=datas, hiddenimports=hiddenimports)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="SheldonITTools", console=False, uac_admin=True)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=True, name="SheldonITTools")
`,
  },
  {
    path: 'packaging/windows/sheldon_installer.iss',
    description: 'Inno Setup 6 offline Windows installer script bundling Nmap and Npcap',
    content: `[Setup]
AppName=Sheldon IT Tools
AppVersion=1.0.0
AppPublisher=Sheldon IT
DefaultDirName={autopf}\\SheldonITTools
DefaultGroupName=Sheldon IT Tools
OutputDir=..\\..\\release
OutputBaseFilename=SheldonITTools-Offline-Setup
Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern

[Files]
Source: "..\\..\\dist\\SheldonITTools\\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: ".\\prereqs\\nmap-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall
Source: ".\\prereqs\\npcap-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\\Sheldon IT Tools"; Filename: "{app}\\SheldonITTools.exe"
Name: "{autodesktop}\\Sheldon IT Tools"; Filename: "{app}\\SheldonITTools.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"

[Run]
Filename: "{tmp}\\nmap-setup.exe"; Parameters: "/S"; StatusMsg: "Installing Nmap Engine (Offline)..."; Check: not FileExists('C:\\Program Files (x86)\\Nmap\\nmap.exe')
Filename: "{tmp}\\npcap-setup.exe"; StatusMsg: "Launching Npcap Packet Driver Setup..."; Check: not FileExists('C:\\Windows\\System32\\Npcap\\wpcap.dll')
Filename: "{app}\\SheldonITTools.exe"; Description: "Launch Sheldon IT Tools"; Flags: nowait postinstall skipifsilent runascurrentuser
`,
  },
  {
    path: 'packaging/windows/build_windows.ps1',
    description: 'Automated PowerShell build script for the Windows offline installer EXE',
    content: `$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path ".\\prereqs", "..\\..\\release" | Out-Null

python -c "from mac_vendor_lookup import MacLookup; MacLookup().update_vendors()"
if (-not (Test-Path ".\\prereqs\\nmap-setup.exe")) {
    try {
        $nmapPage = (Invoke-WebRequest -Uri "https://nmap.org/dist/" -UseBasicParsing).Content
        $nmapMatch = [regex]::Matches($nmapPage, 'nmap-[0-9\\.]+-setup\\.exe') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
        $nmapUrl = if ($nmapMatch) { "https://nmap.org/dist/$nmapMatch" } else { "https://nmap.org/dist/nmap-7.993-setup.exe" }
    } catch {
        $nmapUrl = "https://nmap.org/dist/nmap-7.993-setup.exe"
    }
    Write-Host "Downloading $nmapUrl..."
    Invoke-WebRequest -Uri $nmapUrl -OutFile ".\\prereqs\\nmap-setup.exe"
}
if (-not (Test-Path ".\\prereqs\\npcap-setup.exe")) {
    try {
        $npcapPage = (Invoke-WebRequest -Uri "https://npcap.com/dist/" -UseBasicParsing).Content
        $npcapMatch = [regex]::Matches($npcapPage, 'npcap-[0-9\\.]+\\.exe') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
        $npcapUrl = if ($npcapMatch) { "https://npcap.com/dist/$npcapMatch" } else { "https://npcap.com/dist/npcap-1.90.exe" }
    } catch {
        $npcapUrl = "https://npcap.com/dist/npcap-1.90.exe"
    }
    Write-Host "Downloading $npcapUrl..."
    Invoke-WebRequest -Uri $npcapUrl -OutFile ".\\prereqs\\npcap-setup.exe"
}

Push-Location ".."
pyinstaller --clean --noconfirm SheldonITTools.spec
Pop-Location

$iscc = "\${env:ProgramFiles(x86)}\\Inno Setup 6\\ISCC.exe"
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 not found at $iscc" }
& $iscc ".\\sheldon_installer.iss"
Write-Host "[SUCCESS] Built ..\\..\\release\\SheldonITTools-Offline-Setup.exe" -ForegroundColor Green
`,
  },
  {
    path: 'packaging/linux/build_deb.sh',
    description: 'Automated Debian/Ubuntu .deb and air-gapped offline APT bundle script',
    content: `#!/usr/bin/env bash
set -euo pipefail

APP_NAME="sheldon-it-tools"
VERSION="1.0.0"
ARCH="amd64"
PKG_DIR="../../build_deb/\${APP_NAME}_\${VERSION}_\${ARCH}"
RELEASE_DIR="../../release"

mkdir -p "$RELEASE_DIR"
rm -rf "../../build_deb"

python3 -c "from mac_vendor_lookup import MacLookup; MacLookup().update_vendors()" || true
(cd .. && pyinstaller --clean --noconfirm SheldonITTools.spec)

mkdir -p "$PKG_DIR/DEBIAN" "$PKG_DIR/opt/$APP_NAME" "$PKG_DIR/usr/local/bin" "$PKG_DIR/usr/share/applications"
cp -r ../../dist/SheldonITTools/* "$PKG_DIR/opt/$APP_NAME/"

cat << 'EOF' > "$PKG_DIR/usr/local/bin/sheldon-it-tools"
#!/usr/bin/env bash
if [ "$EUID" -ne 0 ] && command -v pkexec >/dev/null 2>&1 && [ -n "\${DISPLAY:-}" ]; then
    exec pkexec env DISPLAY="$DISPLAY" XAUTHORITY="\${XAUTHORITY:-$HOME/.Xauthority}" QT_QPA_PLATFORM=xcb /opt/sheldon-it-tools/SheldonITTools "$@"
else
    exec /opt/sheldon-it-tools/SheldonITTools "$@"
fi
EOF
chmod 755 "$PKG_DIR/usr/local/bin/sheldon-it-tools"

cat << 'EOF' > "$PKG_DIR/usr/share/applications/sheldon-it-tools.desktop"
[Desktop Entry]
Name=Sheldon IT Tools
Comment=All-in-One IT Admin Suite
Exec=/usr/local/bin/sheldon-it-tools
Terminal=false
Type=Application
Categories=System;Network;Security;
EOF

cat << EOF > "$PKG_DIR/DEBIAN/control"
Package: $APP_NAME
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Sheldon IT <admin@example.local>
Depends: nmap, libpcap0.8 | libpcap0.8t64, libxcb-cursor0, libgl1, libxkbcommon-x11-0, iputils-ping
Description: Sheldon IT Tools All-in-One Admin Suite
EOF

cat << 'EOF' > "$PKG_DIR/DEBIAN/postinst"
#!/bin/sh
set -e
chmod +x /opt/sheldon-it-tools/SheldonITTools
if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database -q || true; fi
EOF
chmod 755 "$PKG_DIR/DEBIAN/postinst"

dpkg-deb --build --root-owner-group "$PKG_DIR" "$RELEASE_DIR/\${APP_NAME}_\${VERSION}_\${ARCH}.deb"

OFFLINE_APT_DIR="../../build_deb/offline_apt"
mkdir -p "$OFFLINE_APT_DIR"
(
    cd "$OFFLINE_APT_DIR"
    for pkg in nmap nmap-common libpcap0.8t64 libpcap0.8 libxcb-cursor0 libgl1 libxkbcommon-x11-0 iputils-ping; do
        apt-get download "$pkg" 2>/dev/null || true
    done
    cp "../../release/\${APP_NAME}_\${VERSION}_\${ARCH}.deb" .
    cat << 'EOS' > install-offline.sh
#!/usr/bin/env bash
set -e
sudo dpkg -i *.deb || sudo apt-get install -f -y --no-download
EOS
    chmod +x install-offline.sh
)
tar -czf "$RELEASE_DIR/sheldon-linux-offline-bundle.tar.gz" -C "../../build_deb" offline_apt
echo "[SUCCESS] Built .deb and offline APT bundle in $RELEASE_DIR"
`,
  },
  {
    path: '.github/workflows/build_all.yml',
    description: 'GitHub Actions workflow to compile Windows .exe and Ubuntu .deb offline ZIPs automatically',
    content: `name: Build Sheldon IT Tools Offline Installers

on:
  workflow_dispatch:
  push:
    tags: ["v*"]

jobs:
  build-windows-exe:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install dependencies
        run: |
          pip install -r requirements.txt pyinstaller
          choco install innosetup -y
      - name: Build Offline EXE Installer
        working-directory: packaging/windows
        shell: powershell
        run: .\\build_windows.ps1
      - name: Zip Windows Offline Installer
        shell: powershell
        run: Compress-Archive -Path release\\SheldonITTools-Offline-Setup.exe, *.py, requirements.txt -DestinationPath SheldonITTools-Windows-Offline.zip
      - uses: actions/upload-artifact@v4
        with:
          name: SheldonITTools-Windows-Offline-ZIP
          path: SheldonITTools-Windows-Offline.zip

  build-linux-deb:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install build dependencies
        run: |
          sudo apt-get update
          sudo apt-get install -y dpkg-dev libxcb-cursor0 libgl1 libxkbcommon-x11-0
          pip install -r requirements.txt pyinstaller
      - name: Build .deb and Offline APT Bundle
        working-directory: packaging/linux
        run: |
          chmod +x build_deb.sh
          ./build_deb.sh
      - name: Zip Linux DEB + Offline Bundle
        run: zip -r SheldonITTools-Linux-Offline.zip release/*.deb release/*.tar.gz *.py requirements.txt
      - uses: actions/upload-artifact@v4
        with:
          name: SheldonITTools-Linux-Offline-ZIP
          path: SheldonITTools-Linux-Offline.zip
`,
  },
];
