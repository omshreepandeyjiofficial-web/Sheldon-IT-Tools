import time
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
