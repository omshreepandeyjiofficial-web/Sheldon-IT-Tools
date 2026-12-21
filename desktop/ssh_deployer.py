import os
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
            self.channel.send(cmd + "\n")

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
            self.output_received.emit("[ERROR] paramiko not installed.\n")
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
            self.output_received.emit(f"[SSH ERROR] {e}\n")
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
                stdin.write(self.password + "\n")
                stdin.flush()
            for line in iter(stdout.readline, ""):
                self.log_line.emit(line.rstrip("\r\n"))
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
        return "\n".join(lines)

    def _deploy_remote(self):
        self.deploy_log.clear()
        self.deploy_worker = RemoteScriptWorker(self.host_in.text().strip(), self.port_in.value(), self.user_in.text().strip(), self.pass_in.text(), self.key_in.text().strip(), self._build_script(False))
        self.deploy_worker.log_line.connect(self.deploy_log.append)
        self.deploy_worker.start()

    def _export_script(self, offline):
        path, _ = QFileDialog.getSaveFileName(self, "Save Script", "offline_pkgs.sh" if offline else "provision.sh", "Shell (*.sh)")
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(self._build_script(offline))
