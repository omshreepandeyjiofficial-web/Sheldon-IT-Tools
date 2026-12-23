import os
import re
import sys
import ssl
import socket
import struct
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
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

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
    "28:CD:C1": "Raspberry Pi Trading",
    "00:1B:63": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "AC:DE:48": "Apple, Inc.",
    "D0:81:7A": "Apple, Inc.",
    "00:1A:2B": "Cisco Systems",
    "00:40:96": "Cisco Systems",
    "F4:CF:E2": "Cisco Systems",
    "00:14:22": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "00:25:B3": "Hewlett Packard",
    "9C:B6:D0": "Rivet Networks / Killer",
    "18:E8:29": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    "FC:EC:DA": "Ubiquiti Networks",
    "74:83:C2": "Ubiquiti Inc.",
    "50:C7:BF": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "30:B5:C2": "TP-Link Technologies",
    "B0:BE:76": "TP-Link Technologies",
    "00:1E:58": "D-Link Corporation",
    "00:24:B2": "NETGEAR",
    "A0:40:A0": "NETGEAR",
    "00:1B:21": "Intel Corporate",
    "A4:C4:94": "Intel Corporate",
    "F4:8C:50": "Intel Corporate",
    "00:E0:4C": "Realtek Semiconductor",
    "D8:BB:C1": "Micro-Star INTL (MSI)",
    "2C:F0:5D": "Micro-Star INTL (MSI)",
    "04:D4:C4": "ASUSTek COMPUTER",
    "24:4B:FE": "ASUSTek COMPUTER",
    "74:DA:38": "Edimax Technology",
    "48:B0:2D": "NVIDIA Corporation",
    "00:04:4B": "NVIDIA Corporation",
    "24:6F:28": "Espressif (ESP32 IoT)",
    "30:AE:A4": "Espressif (ESP32 IoT)",
    "A4:CF:12": "Espressif (ESP32 IoT)",
    "54:60:09": "Google LLC",
    "3C:5A:B4": "Google LLC",
    "50:B7:C3": "Samsung Electronics",
    "BC:14:85": "Samsung Electronics",
    "FC:64:BA": "Xiaomi Communications",
    "64:CC:2E": "Xiaomi Communications",
    "00:11:32": "Synology Inc.",
    "90:09:D0": "Synology Inc.",
    "24:5E:BE": "QNAP Systems",
    "E8:9F:80": "Lenovo",
    "00:50:B6": "Lenovo / Realtek",
}


def get_all_local_networks() -> list[dict]:
    """
    Enumerates ALL active IPv4 & IPv6 interfaces (Ethernet, Wi-Fi, VLAN, VPN,
    Tailscale, Docker/VM bridges, tethering) — works completely offline.
    """
    networks = []
    if not HAS_PSUTIL:
        ip, cidr, start, end = get_local_lan_info()
        return [{"iface": "default", "ip": ip, "cidr": cidr, "start": start, "end": end, "netmask": "255.255.255.0", "mac": "N/A", "family": "IPv4", "is_up": True, "mtu": 1500, "speed": 0}]

    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    for iface_name, addr_list in addrs.items():
        st = stats.get(iface_name)
        is_up = bool(st.isup) if st else True
        if not is_up:
            continue
        mac = "N/A"
        for a in addr_list:
            fam_name = getattr(a.family, "name", "")
            if fam_name in ("AF_LINK", "AF_PACKET") and a.address:
                mac = a.address.upper().replace("-", ":")
        for a in addr_list:
            if a.family == socket.AF_INET and a.address:
                if a.address.startswith("127."):
                    continue
                netmask = a.netmask or "255.255.255.0"
                try:
                    net = ipaddress.IPv4Network(f"{a.address}/{netmask}", strict=False)
                    # Cap huge virtual nets for default sweep practicality while preserving CIDR display
                    hosts = list(net.hosts()) if net.num_addresses <= 4096 else []
                    start_ip = str(hosts[0]) if hosts else str(net.network_address)
                    end_ip = str(hosts[-1]) if hosts else str(net.broadcast_address)
                    networks.append({
                        "iface": iface_name,
                        "ip": a.address,
                        "cidr": str(net),
                        "start": start_ip,
                        "end": end_ip,
                        "netmask": netmask,
                        "mac": mac,
                        "family": "IPv4",
                        "is_up": is_up,
                        "mtu": st.mtu if st else 1500,
                        "speed": st.speed if st else 0,
                    })
                except Exception:
                    continue
            elif a.family == socket.AF_INET6 and a.address:
                clean_v6 = a.address.split("%")[0]
                if clean_v6 == "::1":
                    continue
                networks.append({
                    "iface": iface_name,
                    "ip": clean_v6,
                    "cidr": f"{clean_v6}/64",
                    "start": clean_v6,
                    "end": clean_v6,
                    "netmask": a.netmask or "/64",
                    "mac": mac,
                    "family": "IPv6",
                    "is_up": is_up,
                    "mtu": st.mtu if st else 1500,
                    "speed": st.speed if st else 0,
                })
    return networks


def get_local_lan_info() -> tuple[str, str, str, str]:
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


def _expand_octet(tok: str, is_last: bool) -> list[int]:
    if tok == "*":
        return list(range(1, 255)) if is_last else list(range(0, 256))
    if "-" in tok:
        a, b = tok.split("-", 1)
        ai, bi = int(a), int(b)
        if not (0 <= ai <= bi <= 255):
            raise ValueError(f"Invalid octet range: {tok}")
        return list(range(ai, bi + 1))
    val = int(tok)
    if not (0 <= val <= 255):
        raise ValueError(f"Octet out of range: {tok}")
    return [val]


def _expand_single_token(token: str, budget: int) -> list[str]:
    t = token.strip()
    if not t:
        return []

    # IPv6 address or prefix
    if ":" in t:
        if "/" in t:
            net = ipaddress.IPv6Network(t, strict=False)
            out = []
            for addr in net:
                out.append(str(addr))
                if len(out) >= budget:
                    break
            return out
        return [str(ipaddress.IPv6Address(t.split("%")[0]))]

    # IPv4 wildcard or per-octet ranges (e.g. 192.168.1.* or 10.0.1-2.1-20)
    parts = t.split(".")
    if len(parts) == 4 and "/" not in t and all(re.match(r"^(\*|\d{1,3}|\d{1,3}-\d{1,3})$", p) for p in parts):
        if any("*" in p or "-" in p for p in parts):
            lists = [_expand_octet(p, idx == 3) for idx, p in enumerate(parts)]
            out = []
            for a in lists[0]:
                for b in lists[1]:
                    for c in lists[2]:
                        for d in lists[3]:
                            out.append(f"{a}.{b}.{c}.{d}")
                            if len(out) >= budget:
                                return out
            return out

    # IPv4 dash range: 192.168.1.10-192.168.1.50 or 192.168.1.10-50
    if "-" in t and "/" not in t:
        left, right = [p.strip() for p in t.split("-", 1)]
        if "." not in right:
            right = f"{left.rsplit('.', 1)[0]}.{right}"
        start = ipaddress.IPv4Address(left)
        end = ipaddress.IPv4Address(right)
        if int(start) > int(end):
            raise ValueError(f"Start IP ({left}) must be <= End IP ({right}).")
        count = int(end) - int(start) + 1
        if count > budget:
            raise ValueError(f"Range too large ({count} IPs; limit {budget}).")
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]

    # IPv4 CIDR
    if "/" in t:
        net = ipaddress.IPv4Network(t, strict=False)
        if net.num_addresses == 1:
            return [str(net.network_address)]
        if net.num_addresses > budget:
            raise ValueError(f"Subnet {t} has {net.num_addresses} addresses (limit {budget}).")
        return [str(ip) for ip in net.hosts()]

    # Single IPv4
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", t):
        return [str(ipaddress.IPv4Address(t))]

    # Hostname / FQDN
    if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$", t):
        return [t]

    raise ValueError(f"Unsupported target format: {t}")


def expand_ip_targets(text_or_start: str, end_ip: str = "", max_hosts: int = 65536) -> list[str]:
    """Supports CIDR, Start-End, shorthand, wildcards, IPv6, hostnames, and multi-target lists."""
    if end_ip.strip():
        if ":" in text_or_start or ":" in end_ip:
            s = ipaddress.IPv6Address(text_or_start.strip().split("%")[0])
            e = ipaddress.IPv6Address(end_ip.strip().split("%")[0])
            if int(s) > int(e):
                raise ValueError("Start IPv6 must be <= End IPv6.")
            count = int(e) - int(s) + 1
            if count > max_hosts:
                raise ValueError(f"IPv6 range too large ({count}; max {max_hosts}).")
            return [str(ipaddress.IPv6Address(i)) for i in range(int(s), int(e) + 1)]
        start = ipaddress.IPv4Address(text_or_start.strip())
        end = ipaddress.IPv4Address(end_ip.strip())
        if int(start) > int(end):
            raise ValueError("Start IP must be less than or equal to End IP.")
        count = int(end) - int(start) + 1
        if count > max_hosts:
            raise ValueError(f"Range too large ({count} IPs). Max {max_hosts:,} IPs per sweep.")
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]

    raw = text_or_start.strip()
    if not raw:
        raise ValueError("Enter a CIDR, IPv4/IPv6 range, wildcard, or comma-separated target list.")

    seen = set()
    results = []
    for token in re.split(r"[\s,;]+", raw):
        if not token:
            continue
        remaining = max_hosts - len(results)
        if remaining <= 0:
            break
        for ip in _expand_single_token(token, remaining):
            if ip not in seen:
                seen.add(ip)
                results.append(ip)
                if len(results) >= max_hosts:
                    return results
    return results


def get_os_neighbor_table() -> tuple[dict[str, str], dict[str, list[str]]]:
    """
    Returns (ip_to_mac, mac_to_ipv6_list) from OS neighbor tables
    (`ip neigh show` on Linux + `arp -a` cross-platform).
    """
    ip_to_mac: dict[str, str] = {}
    mac_to_v6: dict[str, list[str]] = {}
    is_win = platform.system().lower() == "windows"
    kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, "text": True}
    if is_win:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

    mac_re = r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
    v4_re = re.compile(rf"(\d+\.\d+\.\d+\.\d+).*?{mac_re}")
    v6_re = re.compile(rf"([0-9a-fA-F:]*:[0-9a-fA-F:]+).*?{mac_re}")

    # Linux `ip neigh show` includes IPv4 & IPv6 neighbors
    if not is_win:
        try:
            out = subprocess.check_output(["ip", "neigh", "show"], **kwargs)
            for line in out.splitlines():
                if "FAILED" in line or "INCOMPLETE" in line:
                    continue
                m4 = v4_re.search(line)
                if m4:
                    ip, mac = m4.group(1), m4.group(2).replace("-", ":").upper()
                    if mac != "FF:FF:FF:FF:FF:FF":
                        ip_to_mac[ip] = mac
                    continue
                m6 = v6_re.search(line)
                if m6:
                    ip6, mac = m6.group(1), m6.group(2).replace("-", ":").upper()
                    if mac != "FF:FF:FF:FF:FF:FF":
                        ip_to_mac[ip6] = mac
                        mac_to_v6.setdefault(mac, [])
                        if ip6 not in mac_to_v6[mac]:
                            mac_to_v6[mac].append(ip6)
        except Exception:
            pass

    # Fallback / Windows `arp -a`
    try:
        out = subprocess.check_output(["arp", "-a"], **kwargs)
        for line in out.splitlines():
            m = v4_re.search(line)
            if m:
                ip, mac = m.group(1), m.group(2).replace("-", ":").upper()
                if mac != "FF:FF:FF:FF:FF:FF":
                    ip_to_mac.setdefault(ip, mac)
    except Exception:
        pass

    return ip_to_mac, mac_to_v6


def get_os_arp_table() -> dict[str, str]:
    ip_to_mac, _ = get_os_neighbor_table()
    return ip_to_mac


def query_netbios_name(ip: str, timeout: float = 0.6) -> str:
    """Pure-Python UDP/137 NetBIOS NBSTAT query to fetch Windows PC names & workgroups."""
    if ":" in ip:
        return ""
    packet = (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (ip, 137))
            data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return ""
        num_names = data[56]
        offset = 57
        names = []
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            name_raw = data[offset:offset + 15].decode("ascii", errors="ignore").strip()
            name_type = data[offset + 15]
            flags = struct.unpack(">H", data[offset + 16:offset + 18])[0]
            offset += 18
            if name_raw and name_type == 0x00 and not (flags & 0x8000):
                names.append(name_raw)
        return names[0] if names else ""
    except Exception:
        return ""


def guess_os_from_ttl(ttl: int | None, open_ports: list[int] | None = None, vendor: str = "") -> str:
    ports = set(open_ports or [])
    v = vendor.lower()
    if 3389 in ports or 445 in ports or 135 in ports:
        return "Windows (SMB/RDP)"
    if 62078 in ports:
        return "Apple iOS / iPhone"
    if "apple" in v and 22 in ports:
        return "macOS"
    if "raspberry" in v:
        return "Linux (Raspberry Pi OS)"
    if "nvidia" in v:
        return "Linux (NVIDIA JetPack)"
    if "cisco" in v or "ubiquiti" in v or "tp-link" in v or "netgear" in v:
        return "Network OS (Router/AP)"
    if ttl is None or ttl <= 0:
        return "Unknown"
    if ttl <= 64:
        return "Linux / Android / macOS / iOS"
    if ttl <= 128:
        return "Windows"
    return "Router / Network Appliance"


def classify_device(vendor: str, hostname: str, netbios: str, open_ports: list[int], os_guess: str, ip: str) -> str:
    ports = set(open_ports)
    v = vendor.lower()
    h = f"{hostname} {netbios}".lower()
    if ip.endswith(".1") or ip.endswith(".254") or any(k in h for k in ("gw-", "gateway", "router", "firewall")):
        return "Router"
    if 9100 in ports or 631 in ports or any(k in h for k in ("prn", "printer", "laserjet")):
        return "Printer"
    if any(k in v for k in ("vmware", "virtualbox", "hyper-v")):
        return "Virtual"
    if any(k in v for k in ("cisco", "ubiquiti", "tp-link", "netgear", "d-link")) or 161 in ports:
        return "Network"
    if any(k in v for k in ("espressif", "raspberry")) or "ros2" in h or "iot" in h:
        return "IoT"
    if any(k in v for k in ("samsung", "xiaomi", "google", "oneplus")) or 62078 in ports or "randomized mac" in v:
        return "Mobile"
    if any(k in v for k in ("synology", "qnap")) or 5432 in ports or 3306 in ports or 22 in ports and (80 in ports or 443 in ports):
        return "Server"
    if "windows" in os_guess.lower() or "macos" in os_guess.lower() or 3389 in ports:
        return "Computer"
    return "Unknown"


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
    try:
        first_octet = int(norm[:2], 16)
        if first_octet & 0x02:
            return "Locally Administered / Randomized MAC"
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
