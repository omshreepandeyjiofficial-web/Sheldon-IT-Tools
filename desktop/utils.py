import os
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
        pat = re.compile(r"(\d+\.\d+\.\d+\.\d+).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")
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
