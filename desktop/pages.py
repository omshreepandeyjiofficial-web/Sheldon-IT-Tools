import csv
import html
import json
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
    compute_hashes, launch_remote_session, get_local_lan_info, get_all_local_networks
)

if HAS_SCAPY:
    from scapy.all import get_if_list, wrpcap, rdpcap, hexdump

pg.setConfigOption("background", "#0b1016")
pg.setConfigOption("foreground", "#10d9a3")


DEVICE_TYPES = ["All", "Router", "Server", "Computer", "Mobile", "Printer", "Network", "IoT", "Virtual", "Unknown"]
SWEEP_EXPORT_HEADERS = [
    "IP Address", "IPv6", "Device Type", "MAC Address", "Vendor (OUI)",
    "Hostname", "NetBIOS", "OS Guess", "TTL", "Interface",
    "Open Ports", "Banners", "RTT (ms)", "Discovery Methods", "First Seen"
]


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
        self.devices: list[dict] = []
        self.visible_devices: list[dict] = []
        self.ifaces = get_scapy_interfaces()
        local_ip, cidr, start, end = get_local_lan_info()
        layout = QVBoxLayout(self)

        row1 = QHBoxLayout()
        self.target_mode = QComboBox()
        self.target_mode.addItems([
            "All Connected Networks (Auto)",
            "IP Range (Start - End)",
            "CIDR / Wildcard / Multi-Target / IPv6",
        ])
        self.target_mode.currentIndexChanged.connect(self._toggle_inputs)
        self.all_nets_lbl = QLabel("Scanning all active Ethernet, Wi-Fi, VPN, VLAN, and Docker subnets + neighbor tables.")
        self.cidr_in = QLineEdit(cidr)
        self.cidr_in.setPlaceholderText("e.g. 192.168.1.*, 10.0.0.1-50, fd00::/124, host.local")
        self.cidr_in.setVisible(False)
        self.start_in = QLineEdit(start); self.start_in.setVisible(False)
        self.dash_lbl = QLabel("to"); self.dash_lbl.setVisible(False)
        self.end_in = QLineEdit(end); self.end_in.setVisible(False)
        detect_btn = QPushButton("Auto-Detect All")
        detect_btn.clicked.connect(self._detect)
        for w in (self.target_mode, self.all_nets_lbl, self.cidr_in, self.start_in, self.dash_lbl, self.end_in, detect_btn):
            row1.addWidget(w)
        layout.addLayout(row1)

        row2 = QHBoxLayout()
        self.engine_combo = QComboBox()
        self.engine_combo.addItems([
            "Deep Multi-Stage (ARP+ICMP+TCP+Neighbor)",
            "ARP Only",
            "ICMP Only",
            "TCP Probe Only",
        ])
        self.iface_combo = QComboBox()
        for idx, (label, _) in enumerate(self.ifaces):
            self.iface_combo.addItem(label)
            if local_ip in label:
                self.iface_combo.setCurrentIndex(idx)
        self.enrich_chk = QCheckBox("Deep Enrichment (Ports + NetBIOS + Banner + IPv6)")
        self.enrich_chk.setChecked(True)
        self.scan_btn = QPushButton("Start Deep Sweep")
        self.stop_btn = QPushButton("Stop", objectName="DangerBtn"); self.stop_btn.setEnabled(False)
        b_csv = QPushButton("CSV"); b_csv.clicked.connect(lambda: self._export("csv"))
        b_json = QPushButton("JSON"); b_json.clicked.connect(lambda: self._export("json"))
        b_html = QPushButton("HTML"); b_html.clicked.connect(lambda: self._export("html"))
        for w in (self.engine_combo, self.iface_combo, self.enrich_chk, self.scan_btn, self.stop_btn, b_csv, b_json, b_html):
            row2.addWidget(w)
        layout.addLayout(row2)

        filter_row = QHBoxLayout()
        self.search_in = QLineEdit()
        self.search_in.setPlaceholderText("Filter IP, IPv6, MAC, vendor, hostname, NetBIOS, OS, port...")
        self.search_in.textChanged.connect(self._refresh_table)
        self.type_filter = QComboBox()
        self.type_filter.addItems(DEVICE_TYPES)
        self.type_filter.currentTextChanged.connect(self._refresh_table)
        self.count_lbl = QLabel("Devices found: 0")
        for w in (QLabel("Search:"), self.search_in, QLabel("Type:"), self.type_filter, self.count_lbl):
            filter_row.addWidget(w)
        layout.addLayout(filter_row)

        self.progress = QProgressBar()
        layout.addWidget(self.progress)

        splitter = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels([
            "IP", "Device Type", "MAC", "Vendor", "Hostname / NetBIOS",
            "OS Guess", "Open Ports", "RTT", "Discovery"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        self.table.cellClicked.connect(self._inspect_device)

        bottom_split = QSplitter(Qt.Horizontal)
        self.inspector_box = QTextEdit(readOnly=True)
        self.inspector_box.setPlaceholderText("Select any discovered device row to inspect complete details (IPv6, NetBIOS, banners, TTL, interface, discovery methods)...")
        self.log_box = QTextEdit(readOnly=True)
        bottom_split.addWidget(self.inspector_box)
        bottom_split.addWidget(self.log_box)
        bottom_split.setSizes([520, 420])

        splitter.addWidget(self.table)
        splitter.addWidget(bottom_split)
        splitter.setSizes([380, 170])
        layout.addWidget(splitter)

        self.scan_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(lambda: self.worker.stop() if self.worker else None)
        self._detect()

    def _toggle_inputs(self, idx):
        self.all_nets_lbl.setVisible(idx == 0)
        is_range = idx == 1
        self.start_in.setVisible(is_range)
        self.dash_lbl.setVisible(is_range)
        self.end_in.setVisible(is_range)
        self.cidr_in.setVisible(idx == 2)

    def _detect(self):
        nets = get_all_local_networks()
        v4_nets = [n for n in nets if n["family"] == "IPv4"]
        if v4_nets:
            summary = ", ".join(f"{n['iface']} ({n['cidr']})" for n in v4_nets[:6])
            extra = f" +{len(v4_nets) - 6} more" if len(v4_nets) > 6 else ""
            self.all_nets_lbl.setText(f"Detected {len(nets)} interface(s): {summary}{extra}")
            self.cidr_in.setText(", ".join(n["cidr"] for n in v4_nets[:4]))
            self.start_in.setText(v4_nets[0]["start"])
            self.end_in.setText(v4_nets[0]["end"])
        else:
            _, cidr, start, end = get_local_lan_info()
            self.all_nets_lbl.setText(f"Fallback LAN: {cidr}")
            self.cidr_in.setText(cidr)
            self.start_in.setText(start)
            self.end_in.setText(end)

    def _selected_engine_mode(self) -> str:
        txt = self.engine_combo.currentText()
        if txt.startswith("ARP"):
            return "ARP"
        if txt.startswith("ICMP"):
            return "ICMP"
        if txt.startswith("TCP"):
            return "TCP"
        return "DEEP"

    def start_scan(self):
        self.devices.clear()
        self.visible_devices.clear()
        self.table.setRowCount(0)
        self.inspector_box.clear()
        self.log_box.clear()
        self.progress.setValue(0)
        self.count_lbl.setText("Devices found: 0")
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

        mode = self._selected_engine_mode()
        iface = self.ifaces[self.iface_combo.currentIndex()][1]
        idx = self.target_mode.currentIndex()
        if idx == 0:
            t_str, e_str = "ALL_NETWORKS", ""
        elif idx == 1:
            t_str, e_str = self.start_in.text().strip(), self.end_in.text().strip()
        else:
            t_str, e_str = self.cidr_in.text().strip(), ""

        self.scan_state.emit(True, f"Sweeping ({mode})")
        self.worker = ARPSweeperWorker(t_str, e_str, mode, iface, enrich=self.enrich_chk.isChecked())
        self.worker.device_found.connect(self._add_device)
        self.worker.progress_updated.connect(lambda c, t: (self.progress.setMaximum(max(1, t)), self.progress.setValue(c)))
        self.worker.log_msg.connect(self.log_box.append)
        self.worker.finished_scan.connect(lambda: (
            self.scan_btn.setEnabled(True),
            self.stop_btn.setEnabled(False),
            self.scan_state.emit(False, "Ready"),
        ))
        self.worker.start()

    def _add_device(self, dev: dict):
        self.devices.append(dev)
        self._refresh_table()

    def _matches_filter(self, dev: dict, query: str, dev_type: str) -> bool:
        if dev_type != "All" and dev.get("device_type", "Unknown") != dev_type:
            return False
        if not query:
            return True
        hay = " ".join([
            str(dev.get("ip", "")),
            " ".join(dev.get("ipv6", []) or []),
            str(dev.get("mac", "")),
            str(dev.get("vendor", "")),
            str(dev.get("hostname", "")),
            str(dev.get("netbios", "")),
            str(dev.get("device_type", "")),
            str(dev.get("os_guess", "")),
            str(dev.get("iface_name", "")),
            " ".join(str(p) for p in (dev.get("open_ports") or [])),
            " ".join(dev.get("methods") or []),
            " ".join(str(v) for v in (dev.get("banners") or {}).values()),
        ]).lower()
        return query in hay

    def _refresh_table(self):
        q = self.search_in.text().strip().lower()
        t = self.type_filter.currentText()
        self.visible_devices = [d for d in self.devices if self._matches_filter(d, q, t)]
        self.table.setRowCount(0)
        for dev in self.visible_devices:
            r = self.table.rowCount()
            self.table.insertRow(r)
            host_display = dev.get("hostname", "N/A")
            nb = dev.get("netbios", "")
            if nb and nb != host_display:
                host_display = f"{host_display} [{nb}]" if host_display != "N/A" else nb
            ports_str = ", ".join(str(p) for p in (dev.get("open_ports") or [])) or "-"
            rtt_val = dev.get("rtt_ms", 0.0) or 0.0
            rtt_str = f"{rtt_val:.1f} ms" if rtt_val > 0 else "-"
            methods_str = "+".join(dev.get("methods") or []) or "-"
            vals = (
                dev.get("ip", ""),
                dev.get("device_type", "Unknown"),
                dev.get("mac", "N/A"),
                dev.get("vendor", "Unknown"),
                host_display,
                dev.get("os_guess", "Unknown"),
                ports_str,
                rtt_str,
                methods_str,
            )
            for c, v in enumerate(vals):
                self.table.setItem(r, c, QTableWidgetItem(v))
        self.count_lbl.setText(f"Devices found: {len(self.devices)} (showing {len(self.visible_devices)})")

    def _inspect_device(self, row, _col):
        if row < 0 or row >= len(self.visible_devices):
            return
        d = self.visible_devices[row]
        banners = d.get("banners") or {}
        banner_lines = "\n".join(f"  - TCP/{k}: {v}" for k, v in banners.items()) if banners else "  None captured"
        ipv6_list = ", ".join(d.get("ipv6") or []) or "None linked"
        ports_list = ", ".join(str(p) for p in (d.get("open_ports") or [])) or "None detected"
        methods_list = ", ".join(d.get("methods") or []) or "Unknown"
        text = (
            f"IPv4 Address : {d.get('ip', 'N/A')}\n"
            f"IPv6 Address : {ipv6_list}\n"
            f"MAC Address  : {d.get('mac', 'N/A')}\n"
            f"Vendor (OUI) : {d.get('vendor', 'Unknown')}\n"
            f"Hostname     : {d.get('hostname', 'N/A')}\n"
            f"NetBIOS Name : {d.get('netbios') or 'N/A'}\n"
            f"Device Type  : {d.get('device_type', 'Unknown')}\n"
            f"OS Guess     : {d.get('os_guess', 'Unknown')}\n"
            f"TTL / RTT    : {d.get('ttl') if d.get('ttl') is not None else 'N/A'} / {d.get('rtt_ms', 0.0):.1f} ms\n"
            f"Interface    : {d.get('iface_name', 'auto')}\n"
            f"Discovery    : {methods_list}\n"
            f"First Seen   : {d.get('first_seen', 'N/A')}\n"
            f"Open Ports   : {ports_list}\n"
            f"Banners:\n{banner_lines}"
        )
        self.inspector_box.setPlainText(text)

    def _device_to_row(self, d: dict) -> list[str]:
        banners = d.get("banners") or {}
        banner_str = "; ".join(f"{k}:{v}" for k, v in banners.items())
        return [
            str(d.get("ip", "")),
            ", ".join(d.get("ipv6") or []),
            str(d.get("device_type", "Unknown")),
            str(d.get("mac", "N/A")),
            str(d.get("vendor", "Unknown")),
            str(d.get("hostname", "N/A")),
            str(d.get("netbios", "")),
            str(d.get("os_guess", "Unknown")),
            "" if d.get("ttl") is None else str(d.get("ttl")),
            str(d.get("iface_name", "")),
            ", ".join(str(p) for p in (d.get("open_ports") or [])),
            banner_str,
            f"{d.get('rtt_ms', 0.0):.1f}",
            ", ".join(d.get("methods") or []),
            str(d.get("first_seen", "")),
        ]

    def _export(self, fmt):
        if not self.devices:
            return
        rows = [self._device_to_row(d) for d in self.devices]
        path, _ = QFileDialog.getSaveFileName(self, f"Export {fmt.upper()}", f"ip_sweep.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if not path:
            return
        if fmt == "csv":
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(SWEEP_EXPORT_HEADERS)
                w.writerows(rows)
        elif fmt == "json":
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.devices, f, indent=2)
        else:
            trs = "".join(f"<tr>{''.join(f'<td>{html.escape(v)}</td>' for v in r)}</tr>" for r in rows)
            ths = "".join(f"<th>{html.escape(h)}</th>" for h in SWEEP_EXPORT_HEADERS)
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    "<!doctype html><html><head><meta charset='utf-8'><title>Sheldon IT Tools Sweep Report</title>"
                    "<style>body{background:#090d12;color:#dce6f2;font-family:monospace;padding:20px;}"
                    "h1{color:#10d9a3;}table{border-collapse:collapse;width:100%;font-size:12px;}"
                    "th,td{border:1px solid #1d2936;padding:6px 8px;text-align:left;}"
                    "th{background:#101720;color:#8fa3b8;}</style></head>"
                    f"<body><h1>Sheldon IT Tools - Deep Device Report</h1><table><tr>{ths}</tr>{trs}</table></body></html>"
                )

    def _menu(self, pos):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.visible_devices):
            return
        dev = self.visible_devices[row]
        ip, mac = dev.get("ip", ""), dev.get("mac", "N/A")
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
