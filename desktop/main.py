import sys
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
