import re
import time
import socket
import platform
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QThread, Signal
from utils import (
    lookup_mac_vendor,
    expand_ip_targets,
    get_os_neighbor_table,
    get_all_local_networks,
    query_netbios_name,
    guess_os_from_ttl,
    classify_device,
)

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

COMMON_PROBE_PORTS = [22, 53, 80, 135, 139, 443, 445, 554, 631, 3389, 5000, 5432, 8080, 8443, 9100, 62078]
FAST_DISCOVERY_PORTS = [22, 80, 443, 445, 135, 3389, 62078]


def get_scapy_interfaces():
    result = [("Auto (All / Default Route)", None)]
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
    """
    5-Stage Deep Network Discovery Engine:
      1. Scapy Layer-2 ARP broadcast sweep (retries=2 to wake sleeping phones/IoT)
      2. Parallel ICMP ping sweep (captures TTL & RTT on routed/public/VPN subnets)
      3. Fast TCP connect probe (catches Windows/iOS/Android devices blocking ICMP)
      4. OS Neighbor Cache merge (`ip neigh show` + `arp -a` including IPv6!)
      5. Deep Enrichment (rDNS, NetBIOS UDP/137, open ports, HTTP/SSH banners, OS & device type)
    """
    device_found = Signal(dict)
    progress_updated = Signal(int, int)
    log_msg = Signal(str)
    finished_scan = Signal()

    def __init__(self, target_str: str, end_ip: str = "", mode: str = "DEEP", iface=None, enrich: bool = True):
        super().__init__()
        self.target_str = target_str
        self.end_ip = end_ip
        self.mode = mode  # "DEEP", "ARP", "ICMP", "TCP"
        self.iface = iface
        self.enrich = enrich
        self._running = True

    def stop(self):
        self._running = False

    def _resolve_host(self, ip: str) -> str:
        try:
            socket.setdefaulttimeout(0.6)
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return "N/A"

    def _grab_banner(self, ip: str, port: int) -> str:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.55)
                s.connect((ip, port))
                if port in (80, 8080):
                    s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii", errors="ignore"))
                    raw = s.recv(1024).decode("utf-8", errors="ignore")
                    title_m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
                    if title_m:
                        clean_title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:60]
                        return f"HTTP: {clean_title}"
                    srv_m = re.search(r"^Server:\s*(.+)$", raw, re.IGNORECASE | re.MULTILINE)
                    return f"HTTP: {srv_m.group(1).strip()[:50]}" if srv_m else "HTTP Service"
                if port == 22:
                    return s.recv(128).decode("utf-8", errors="ignore").strip()[:60]
                if port in (443, 8443):
                    return "HTTPS / TLS"
                if port == 445:
                    return "SMB / File Sharing"
                if port == 3389:
                    return "RDP Remote Desktop"
                if port == 9100:
                    return "RAW JetDirect Printer"
                if port == 631:
                    return "IPP Printer"
                return f"Open TCP/{port}"
        except Exception:
            return ""

    def _probe_tcp(self, ip: str, ports: list[int], timeout: float = 0.35) -> list[int]:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        open_p = []
        for port in ports:
            if not self._running:
                break
            try:
                with socket.socket(family, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    if s.connect_ex((ip, port)) == 0:
                        open_p.append(port)
            except Exception:
                continue
        return open_p

    def _ping_with_ttl(self, ip: str) -> tuple[bool, float, int | None]:
        is_win = platform.system().lower() == "windows"
        is_v6 = ":" in ip
        cmd = ["ping"]
        if is_v6:
            cmd += ["-6"]
        if is_win:
            cmd += ["-n", "1", "-w", "500", ip]
        else:
            cmd += ["-c", "1", "-W", "1", ip]
        kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, "text": True}
        if is_win:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        t0 = time.perf_counter()
        try:
            res = subprocess.run(cmd, **kwargs)
            rtt = (time.perf_counter() - t0) * 1000.0
            if res.returncode != 0:
                return False, 0.0, None
            ttl_m = re.search(r"ttl[=\s]+(\d+)", res.stdout or "", re.IGNORECASE)
            ttl = int(ttl_m.group(1)) if ttl_m else None
            return True, round(rtt, 1), ttl
        except Exception:
            return False, 0.0, None

    def _build_target_list(self) -> tuple[list[str], dict[str, str]]:
        ip_iface_map: dict[str, str] = {}
        if self.target_str == "ALL_NETWORKS":
            all_nets = get_all_local_networks()
            targets = []
            for n in all_nets:
                if n["family"] == "IPv4":
                    try:
                        expanded = expand_ip_targets(n["cidr"], max_hosts=2048)
                        for ip in expanded:
                            ip_iface_map[ip] = n["iface"]
                        targets.extend(expanded)
                        self.log_msg.emit(f"[NET] Queued {n['iface']}: {n['cidr']} ({len(expanded)} IPs)")
                    except Exception as e:
                        self.log_msg.emit(f"[NET SKIP] {n['iface']} {n['cidr']}: {e}")
            # Deduplicate preserving order
            dedup = list(dict.fromkeys(targets))
            return dedup, ip_iface_map
        return expand_ip_targets(self.target_str, self.end_ip), ip_iface_map

    def run(self):
        try:
            targets, ip_iface_map = self._build_target_list()
            if not targets:
                self.log_msg.emit("[!] No valid host IPs found to sweep.")
                return

            discovered: dict[str, dict] = {}
            now_str = datetime.now().strftime("%H:%M:%S")

            def register(ip: str, method: str, mac: str = "", rtt: float = 0.0, ttl: int | None = None, ports: list[int] | None = None):
                rec = discovered.get(ip)
                if not rec:
                    rec = {
                        "ip": ip,
                        "ipv6": [],
                        "mac": mac.upper() if mac else "N/A",
                        "vendor": "Unknown",
                        "hostname": "N/A",
                        "netbios": "",
                        "device_type": "Unknown",
                        "os_guess": "Unknown",
                        "ttl": ttl,
                        "iface_name": ip_iface_map.get(ip, "auto"),
                        "methods": [],
                        "open_ports": [],
                        "banners": {},
                        "rtt_ms": rtt,
                        "first_seen": now_str,
                    }
                    discovered[ip] = rec
                if method not in rec["methods"]:
                    rec["methods"].append(method)
                if mac and (rec["mac"] == "N/A" or not rec["mac"]):
                    rec["mac"] = mac.upper()
                if rtt > 0 and (rec["rtt_ms"] <= 0 or rtt < rec["rtt_ms"]):
                    rec["rtt_ms"] = round(rtt, 1)
                if ttl is not None and rec["ttl"] is None:
                    rec["ttl"] = ttl
                if ports:
                    rec["open_ports"] = sorted(set(rec["open_ports"] + ports))

            ipv4_targets = [ip for ip in targets if ":" not in ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip)]
            total_steps = max(1, len(targets) * (2 if self.mode == "DEEP" else 1))
            done_steps = 0

            # STAGE 1: Scapy Layer-2 ARP Broadcast Sweep
            if self.mode in ("DEEP", "ARP") and HAS_SCAPY and ipv4_targets:
                self.log_msg.emit(f"[1/4 ARP] Broadcasting Layer-2 ARP across {len(ipv4_targets)} IPv4 host(s)...")
                batch_size = 64
                for i in range(0, len(ipv4_targets), batch_size):
                    if not self._running:
                        break
                    chunk = ipv4_targets[i:i + batch_size]
                    try:
                        t0 = time.perf_counter()
                        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=chunk)
                        srp_kwargs = {"timeout": 1.6, "retry": 1, "verbose": False}
                        if self.iface is not None:
                            srp_kwargs["iface"] = self.iface
                        answered, _ = srp(pkt, **srp_kwargs)
                        rtt = (time.perf_counter() - t0) * 1000.0
                        for _, recv in answered:
                            register(recv.psrc, "ARP", mac=recv.hwsrc, rtt=rtt)
                    except Exception as e:
                        self.log_msg.emit(f"[ARP NOTICE] {e} (Continuing with ICMP/TCP/OS Neighbor Cache)")
                        break
                    done_steps += len(chunk)
                    self.progress_updated.emit(min(done_steps, total_steps), total_steps)
            elif self.mode == "ARP" and not HAS_SCAPY:
                self.log_msg.emit("[!] Scapy not installed; run with DEEP or ICMP mode.")

            # STAGE 2: Parallel ICMP Ping Sweep (gets TTL + routed/public hosts)
            if self.mode in ("DEEP", "ICMP") and self._running:
                self.log_msg.emit(f"[2/4 ICMP] Pinging {len(targets)} target(s) in parallel...")
                with ThreadPoolExecutor(max_workers=64) as pool:
                    for ip, (ok, rtt, ttl) in zip(targets, pool.map(self._ping_with_ttl, targets)):
                        if not self._running:
                            break
                        if ok:
                            register(ip, "ICMP", rtt=rtt, ttl=ttl)
                        done_steps += 1
                        if done_steps % 8 == 0 or done_steps >= total_steps:
                            self.progress_updated.emit(min(done_steps, total_steps), total_steps)

            # STAGE 3: Fast TCP Probe (finds firewalled Windows/iOS/Android hosts ignoring ICMP)
            if self.mode in ("DEEP", "TCP") and self._running:
                silent = [ip for ip in targets if ip not in discovered]
                if silent:
                    self.log_msg.emit(f"[3/4 TCP] Probing {len(silent)} quiet host(s) on common service ports...")
                    with ThreadPoolExecutor(max_workers=48) as pool:
                        for ip, open_p in zip(silent, pool.map(lambda addr: self._probe_tcp(addr, FAST_DISCOVERY_PORTS, 0.25), silent)):
                            if not self._running:
                                break
                            if open_p:
                                register(ip, "TCP", ports=open_p)

            # STAGE 4: Merge OS Neighbor Tables (IPv4 + IPv6!)
            ip_to_mac, mac_to_v6 = get_os_neighbor_table()
            for ip, rec in list(discovered.items()):
                if rec["mac"] == "N/A" and ip in ip_to_mac:
                    rec["mac"] = ip_to_mac[ip]
                    if "NEIGH" not in rec["methods"]:
                        rec["methods"].append("NEIGH")
                if rec["mac"] in mac_to_v6:
                    rec["ipv6"] = mac_to_v6[rec["mac"]]

            # Also pull any active local neighbor cache entries inside All-Networks mode
            if self.target_str == "ALL_NETWORKS":
                for ip, mac in ip_to_mac.items():
                    if ":" not in ip and not ip.startswith(("224.", "239.", "127.")):
                        if ip not in discovered:
                            register(ip, "NEIGH", mac=mac)
                            if mac in mac_to_v6:
                                discovered[ip]["ipv6"] = mac_to_v6[mac]

            # STAGE 5: Enrich & Emit Every Discovered Device
            self.log_msg.emit(f"[4/4 ENRICH] Enriching {len(discovered)} discovered device(s)...")

            def enrich_one(rec: dict) -> dict:
                ip = rec["ip"]
                rec["vendor"] = lookup_mac_vendor(rec["mac"])
                rec["hostname"] = self._resolve_host(ip)
                if self.enrich:
                    rec["netbios"] = query_netbios_name(ip, timeout=0.45)
                    ports = self._probe_tcp(ip, COMMON_PROBE_PORTS, 0.30)
                    rec["open_ports"] = sorted(set(rec["open_ports"] + ports))
                    banners = {}
                    for p in rec["open_ports"][:8]:
                        b = self._grab_banner(ip, p)
                        if b:
                            banners[str(p)] = b
                    rec["banners"] = banners
                rec["os_guess"] = guess_os_from_ttl(rec["ttl"], rec["open_ports"], rec["vendor"])
                rec["device_type"] = classify_device(
                    rec["vendor"], rec["hostname"], rec["netbios"], rec["open_ports"], rec["os_guess"], ip
                )
                return rec

            with ThreadPoolExecutor(max_workers=24) as pool:
                for enriched in pool.map(enrich_one, discovered.values()):
                    if not self._running:
                        break
                    self.device_found.emit(enriched)

            self.progress_updated.emit(total_steps, total_steps)
            self.log_msg.emit(f"[DONE] Deep discovery complete. Found {len(discovered)} total device(s).")
        except Exception as e:
            self.log_msg.emit(f"[ERROR] {e}")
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
        is_v6 = ":" in self.target
        cmd = ["ping"] + (["-6"] if is_v6 else []) + (["-n", "1", self.target] if is_win else ["-c", "1", self.target])
        kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        if is_win:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        while self._running:
            start = time.perf_counter()
            res = subprocess.run(cmd, **kwargs)
            elapsed = (time.perf_counter() - start) * 1000.0
            self.ping_result.emit(round(elapsed, 2) if res.returncode == 0 else -1.0,
                                  f"Reply from {self.target}: {elapsed:.1f} ms" if res.returncode == 0 else f"Timeout: {self.target}")
            time.sleep(self.interval)
