import csv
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
