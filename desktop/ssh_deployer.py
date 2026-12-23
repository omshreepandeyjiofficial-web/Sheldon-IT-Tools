import os
import re
import json
import shlex
import platform
import subprocess

from PySide6.QtCore import Qt, QEvent, QThread, Signal
from PySide6.QtGui import QFont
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
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])|\x1B\][^\x07]*\x07")
SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9._:-]+$")
SAFE_USER_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def strip_ansi(text: str) -> str:
    cleaned = ANSI_RE.sub("", text)
    return cleaned.replace("\r\n", "\n").replace("\r", "")


def parse_ssh_command(raw: str) -> dict:
    """Parse commands like: ssh -p 2222 -i ~/.ssh/id_ed25519 -X alp-100-sb@192.168.1.140"""
    s = (raw or "").strip()
    if not s:
        return {"ok": False, "error": "Enter an SSH command like: ssh alp-100-sb@192.168.1.140"}
    try:
        tokens = shlex.split(s)
    except ValueError as e:
        return {"ok": False, "error": f"Invalid quoting: {e}"}
    if not tokens:
        return {"ok": False, "error": "Empty SSH command."}

    i = 1 if tokens[0] == "ssh" else 0
    port = 22
    key_path = ""
    x11 = False
    username = ""
    host = ""
    remote_parts = []

    while i < len(tokens):
        tok = tokens[i]
        if not host and tok == "-p" and i + 1 < len(tokens):
            try:
                p = int(tokens[i + 1])
            except ValueError:
                return {"ok": False, "error": f"Invalid SSH port: {tokens[i + 1]}"}
            if not (1 <= p <= 65535):
                return {"ok": False, "error": f"SSH port out of range: {p}"}
            port = p
            i += 2
        elif not host and tok == "-i" and i + 1 < len(tokens):
            key_path = os.path.expanduser(tokens[i + 1])
            i += 2
        elif not host and tok in ("-X", "-Y", "-XY", "-YX"):
            x11 = True
            i += 1
        elif not host and tok.startswith("-") and tok != "-":
            i += 1
        elif not host:
            if "@" in tok:
                u, h = tok.split("@", 1)
                username, host = u.strip(), h.strip()
            else:
                host = tok.strip()
            i += 1
        else:
            remote_parts.append(tok)
            i += 1

    if not host or not SAFE_HOST_RE.match(host):
        return {"ok": False, "error": f"Invalid host address: {host or raw}"}
    if username and not SAFE_USER_RE.match(username):
        return {"ok": False, "error": f"Invalid username: {username}"}

    return {
        "ok": True,
        "host": host,
        "username": username,
        "port": port,
        "key_path": key_path,
        "x11": x11,
        "remote_cmd": " ".join(remote_parts),
    }


def build_x11_rviz_argv(host: str, user: str, port: int, key_path: str, distro: str) -> list[str]:
    """Build argument list (no shell=True) for launching RViz2 with X11 forwarding."""
    if not SAFE_HOST_RE.match(host) or (user and not SAFE_USER_RE.match(user)):
        raise ValueError("Host or username contains unsupported characters.")
    if distro not in ("humble", "jazzy", "iron"):
        distro = "humble"
    argv = ["ssh", "-X", "-Y"]
    if port != 22:
        argv += ["-p", str(int(port))]
    if key_path:
        argv += ["-i", os.path.expanduser(key_path)]
    target = f"{user}@{host}" if user else host
    argv.append(target)
    argv.append(f"source /opt/ros/{distro}/setup.bash && rviz2")
    return argv


class SSHSessionWorker(QThread):
    output_received = Signal(str)
    status_changed = Signal(bool, str)

    def __init__(self, host, port, user, password, key_path="", init_cmd=""):
        super().__init__()
        self.host = host
        self.port = int(port)
        self.user = user
        self.password = password
        self.key_path = os.path.expanduser(key_path) if key_path else ""
        self.init_cmd = init_cmd
        self.client = None
        self.channel = None
        self._running = True

    def send_command(self, cmd: str):
        if self.channel and not self.channel.closed:
            self.channel.send(cmd + "\n")

    def send_raw(self, data: str):
        if self.channel and not self.channel.closed:
            self.channel.send(data)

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
            self.output_received.emit("[ERROR] paramiko not installed. Run: pip install paramiko\n")
            self.status_changed.emit(False, "Missing paramiko")
            return
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs = {
                "hostname": self.host,
                "port": self.port,
                "username": self.user,
                "timeout": 12,
            }
            if self.key_path and os.path.exists(self.key_path):
                kwargs["key_filename"] = self.key_path
            elif self.password:
                kwargs["password"] = self.password
            self.client.connect(**kwargs)
            self.channel = self.client.invoke_shell(term="xterm-256color", width=132, height=40)
            self.channel.settimeout(0.2)
            self.status_changed.emit(True, f"SSH: {self.user}@{self.host}")
            if self.init_cmd:
                self.channel.send(self.init_cmd + "\n")
            while self._running and not self.channel.closed:
                if self.channel.recv_ready():
                    chunk = self.channel.recv(4096).decode("utf-8", errors="replace")
                    self.output_received.emit(strip_ansi(chunk))
                else:
                    self.msleep(35)
        except Exception as e:
            self.output_received.emit(f"\n[SSH ERROR] {e}\n")
        finally:
            self.disconnect_ssh()
            self.status_changed.emit(False, "Ready")


class RemoteScriptWorker(QThread):
    log_line = Signal(str)
    finished_ok = Signal(bool)

    def __init__(self, host, port, user, password, key_path, script):
        super().__init__()
        self.host = host
        self.port = int(port)
        self.user = user
        self.password = password
        self.key_path = os.path.expanduser(key_path) if key_path else ""
        self.script = script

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
            elif self.password:
                kwargs["password"] = self.password
            client.connect(**kwargs)
            sftp = client.open_sftp()
            remote = "/tmp/sheldon_deploy.sh"
            with sftp.open(remote, "w") as rf:
                rf.write(self.script)
            sftp.chmod(remote, 0o755)
            sftp.close()
            cmd = (
                f"DEBIAN_FRONTEND=noninteractive bash {shlex.quote(remote)}"
                if self.user == "root"
                else f"sudo -S DEBIAN_FRONTEND=noninteractive bash {shlex.quote(remote)}"
            )
            stdin, stdout, _ = client.exec_command(cmd, get_pty=True)
            if self.user != "root" and self.password:
                stdin.write(self.password + "\n")
                stdin.flush()
            for line in iter(stdout.readline, ""):
                self.log_line.emit(strip_ansi(line).rstrip("\n"))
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
        self.ssh_worker = None
        self.deploy_worker = None
        self.cmd_history: list[str] = []
        self.history_idx = -1
        self.profiles = self._load_profiles()

        layout = QVBoxLayout(self)

        # Quick Connect SSH Command Bar
        quick_row = QHBoxLayout()
        self.quick_cmd_in = QLineEdit("ssh -X alp-100-sb@192.168.1.140")
        self.quick_cmd_in.setPlaceholderText("ssh alp-100-sb@192.168.1.140  (supports -p, -i, -X/-Y, and remote commands)")
        self.quick_cmd_in.returnPressed.connect(self._quick_connect)
        parse_btn = QPushButton("Parse & Connect")
        parse_btn.clicked.connect(self._quick_connect)
        quick_row.addWidget(QLabel("Quick SSH:"))
        quick_row.addWidget(self.quick_cmd_in, 1)
        quick_row.addWidget(parse_btn)
        layout.addLayout(quick_row)

        # Connection Parameters
        conn_box = QGroupBox("Robot / Linux SSH Target")
        g = QGridLayout(conn_box)
        self.host_in = QLineEdit("192.168.1.140")
        self.port_in = QSpinBox()
        self.port_in.setRange(1, 65535)
        self.port_in.setValue(22)
        self.user_in = QLineEdit("alp-100-sb")
        self.pass_in = QLineEdit()
        self.pass_in.setEchoMode(QLineEdit.Password)
        self.pass_in.setPlaceholderText("Password (not saved)")
        self.key_in = QLineEdit()
        self.key_in.setPlaceholderText("~/.ssh/id_ed25519 (optional)")
        self.distro_combo = QComboBox()
        self.distro_combo.addItems(["humble", "jazzy", "iron", "none"])
        self.x11_chk = QCheckBox("X11 Forwarding (-X / RViz2)")
        self.x11_chk.setChecked(True)
        self.profile_combo = QComboBox()
        self._refresh_profile_combo()
        self.profile_combo.currentTextChanged.connect(self._apply_profile)
        save_prof_btn = QPushButton("Save Profile")
        save_prof_btn.clicked.connect(self._save_profile)

        self.connect_btn = QPushButton("Connect SSH")
        self.disconnect_btn = QPushButton("Disconnect", objectName="DangerBtn")
        self.disconnect_btn.setEnabled(False)
        self.connect_btn.clicked.connect(lambda: self.connect_ssh())
        self.disconnect_btn.clicked.connect(self.disconnect_ssh)

        g.addWidget(QLabel("Host:"), 0, 0); g.addWidget(self.host_in, 0, 1)
        g.addWidget(QLabel("Port:"), 0, 2); g.addWidget(self.port_in, 0, 3)
        g.addWidget(QLabel("User:"), 0, 4); g.addWidget(self.user_in, 0, 5)
        g.addWidget(self.connect_btn, 0, 6)

        g.addWidget(QLabel("Password:"), 1, 0); g.addWidget(self.pass_in, 1, 1)
        g.addWidget(QLabel("Key:"), 1, 2); g.addWidget(self.key_in, 1, 3)
        g.addWidget(QLabel("ROS 2:"), 1, 4); g.addWidget(self.distro_combo, 1, 5)
        g.addWidget(self.disconnect_btn, 1, 6)

        g.addWidget(QLabel("Profiles:"), 2, 0); g.addWidget(self.profile_combo, 2, 1, 1, 2)
        g.addWidget(save_prof_btn, 2, 3)
        g.addWidget(self.x11_chk, 2, 4, 1, 3)
        layout.addWidget(conn_box)

        # Tabs (Terminal first!)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        term_tab = QWidget()
        tl = QVBoxLayout(term_tab)

        ros_bar = QHBoxLayout()
        for label, cmd in [
            ("Source ROS 2", "__SOURCE__"),
            ("rviz2", "rviz2"),
            ("ros2 node list", "ros2 node list"),
            ("ros2 topic list", "ros2 topic list"),
            ("rqt_graph", "rqt_graph"),
            ("colcon build", "colcon build"),
        ]:
            b = QPushButton(label)
            b.clicked.connect(lambda _=False, c=cmd: self._run_ros_quick(c))
            ros_bar.addWidget(b)
        rviz_x11_btn = QPushButton("Launch RViz2 (X11)")
        rviz_x11_btn.clicked.connect(self._launch_rviz_x11)
        ros_bar.addWidget(rviz_x11_btn)
        tl.addLayout(ros_bar)

        self.term_output = QTextEdit(readOnly=True)
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.Monospace)
        mono.setPointSize(10)
        self.term_output.setFont(mono)
        self.term_output.setStyleSheet("background-color: #06090d; color: #dce6f2; border: 1px solid #1d2936;")
        self.term_output.append("Sheldon IT Tools — Live Paramiko SSH & ROS 2 Terminal")
        self.term_output.append("Enter `ssh alp-100-sb@192.168.1.140` above or click Connect SSH. Click `Launch RViz2 (X11)` for remote GUI forwarding.\n")

        cmd_row = QHBoxLayout()
        self.cmd_input = QLineEdit()
        self.cmd_input.setFont(mono)
        self.cmd_input.setPlaceholderText("Type remote command (e.g. rviz2, ros2 topic list, ls -la)...")
        self.cmd_input.returnPressed.connect(self._send_cmd)
        self.cmd_input.installEventFilter(self)

        send_btn = QPushButton("Send")
        send_btn.clicked.connect(self._send_cmd)
        ctrl_c_btn = QPushButton("Ctrl+C")
        ctrl_c_btn.clicked.connect(lambda: self._send_raw("\x03"))
        ctrl_d_btn = QPushButton("Ctrl+D")
        ctrl_d_btn.clicked.connect(lambda: self._send_raw("\x04"))
        tab_btn = QPushButton("Tab")
        tab_btn.clicked.connect(lambda: self._send_raw("\t"))
        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self.term_output.clear)

        for w in (self.cmd_input, send_btn, ctrl_c_btn, ctrl_d_btn, tab_btn, clear_btn):
            cmd_row.addWidget(w, 1 if w is self.cmd_input else 0)

        tl.addWidget(self.term_output)
        tl.addLayout(cmd_row)
        self.tabs.addTab(term_tab, "SSH & ROS 2 Terminal")

        # Installer Tab
        pkg_tab = QWidget()
        pl = QVBoxLayout(pkg_tab)
        self.ros_combo = QComboBox()
        self.ros_combo.addItems([
            "ROS 2 Humble Desktop (22.04)",
            "ROS 2 Humble Base (22.04)",
            "ROS 2 Jazzy Desktop (24.04)",
            "ROS 2 Jazzy Base (24.04)",
            "ROS 2 Iron Desktop (22.04)",
            "None",
        ])
        self.rviz_chk = QCheckBox("Include RViz2, rqt_graph & X11 auth (xauth, mesa-utils)")
        self.rviz_chk.setChecked(True)
        self.foxglove_chk = QCheckBox("Include Foxglove Bridge (3D visualization on Android / Browser)")
        self.foxglove_chk.setChecked(True)
        self.novnc_chk = QCheckBox("Include noVNC + Xvfb (Run RViz2 GUI inside Android/Chrome browser)")
        self.novnc_chk.setChecked(False)
        self.custom_pkgs = QLineEdit("ros-humble-navigation2")
        self.custom_pkgs.setPlaceholderText("Extra APT packages...")
        self.deploy_log = QTextEdit(readOnly=True)

        btn_deploy = QPushButton("Install via SSH")
        btn_deploy.clicked.connect(self._deploy_remote)
        btn_sh = QPushButton("Export .sh Script")
        btn_sh.clicked.connect(lambda: self._export_script(False))
        btn_off = QPushButton("Export Offline .deb Bundler")
        btn_off.clicked.connect(lambda: self._export_script(True))

        pl.addWidget(QLabel("ROS 2 Stack:"))
        pl.addWidget(self.ros_combo)
        pl.addWidget(self.rviz_chk)
        pl.addWidget(self.foxglove_chk)
        pl.addWidget(self.novnc_chk)
        pl.addWidget(QLabel("Extra APT Packages:"))
        pl.addWidget(self.custom_pkgs)
        row = QHBoxLayout()
        row.addWidget(btn_deploy)
        row.addWidget(btn_sh)
        row.addWidget(btn_off)
        pl.addLayout(row)
        pl.addWidget(self.deploy_log)
        self.tabs.addTab(pkg_tab, "ROS 2 & RViz2 Installer")

    def eventFilter(self, obj, event):
        if obj is self.cmd_input and event.type() == QEvent.KeyPress:
            if event.key() == Qt.Key_Up and self.cmd_history:
                self.history_idx = min(len(self.cmd_history) - 1, self.history_idx + 1)
                self.cmd_input.setText(self.cmd_history[self.history_idx])
                return True
            if event.key() == Qt.Key_Down:
                if self.history_idx <= 0:
                    self.history_idx = -1
                    self.cmd_input.clear()
                else:
                    self.history_idx -= 1
                    self.cmd_input.setText(self.cmd_history[self.history_idx])
                return True
        return super().eventFilter(obj, event)

    def set_target_host(self, ip: str):
        self.host_in.setText(ip)
        u = self.user_in.text().strip() or "ubuntu"
        p = self.port_in.value()
        flag = "-X " if self.x11_chk.isChecked() else ""
        p_flag = f"-p {p} " if p != 22 else ""
        self.quick_cmd_in.setText(f"ssh {flag}{p_flag}{u}@{ip}")

    def _load_profiles(self) -> dict:
        if os.path.exists(PROFILES_FILE):
            try:
                with open(PROFILES_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        return data
            except Exception:
                pass
        return {
            "alp-100-sb@192.168.1.140": {
                "host": "192.168.1.140",
                "port": 22,
                "user": "alp-100-sb",
                "key_path": "",
                "distro": "humble",
                "x11": True,
            }
        }

    def _refresh_profile_combo(self):
        self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        self.profile_combo.addItem("Select saved robot...")
        for name in self.profiles.keys():
            self.profile_combo.addItem(name)
        self.profile_combo.blockSignals(False)

    def _save_profile(self):
        host = self.host_in.text().strip()
        user = self.user_in.text().strip() or "ubuntu"
        port = self.port_in.value()
        if not host or not SAFE_HOST_RE.match(host):
            QMessageBox.warning(self, "Invalid Host", "Enter a valid hostname or IP address.")
            return
        name = f"{user}@{host}:{port}" if port != 22 else f"{user}@{host}"
        # Never persist passwords to disk
        self.profiles[name] = {
            "host": host,
            "port": port,
            "user": user,
            "key_path": self.key_in.text().strip(),
            "distro": self.distro_combo.currentText(),
            "x11": self.x11_chk.isChecked(),
        }
        try:
            with open(PROFILES_FILE, "w", encoding="utf-8") as f:
                json.dump(self.profiles, f, indent=2)
            self._refresh_profile_combo()
            self.term_output.append(f"[SAVED] Profile {name} saved (passwords are never stored).")
        except Exception as e:
            QMessageBox.warning(self, "Save Failed", str(e))

    def _apply_profile(self, name: str):
        prof = self.profiles.get(name)
        if not prof:
            return
        self.host_in.setText(prof.get("host", ""))
        self.port_in.setValue(int(prof.get("port", 22)))
        self.user_in.setText(prof.get("user", "ubuntu"))
        self.key_in.setText(prof.get("key_path", ""))
        distro = prof.get("distro", "humble")
        idx = self.distro_combo.findText(distro)
        if idx >= 0:
            self.distro_combo.setCurrentIndex(idx)
        self.x11_chk.setChecked(bool(prof.get("x11", True)))
        self.set_target_host(prof.get("host", ""))

    def _quick_connect(self):
        parsed = parse_ssh_command(self.quick_cmd_in.text())
        if not parsed.get("ok"):
            QMessageBox.warning(self, "SSH Command Error", parsed.get("error", "Invalid command."))
            return
        self.host_in.setText(parsed["host"])
        self.port_in.setValue(parsed["port"])
        if parsed["username"]:
            self.user_in.setText(parsed["username"])
        if parsed["key_path"]:
            self.key_in.setText(parsed["key_path"])
        self.x11_chk.setChecked(bool(parsed["x11"]))
        self.tabs.setCurrentIndex(0)
        self.connect_ssh(init_cmd=parsed.get("remote_cmd", ""))

    def connect_ssh(self, init_cmd: str = ""):
        host = self.host_in.text().strip()
        user = self.user_in.text().strip() or "ubuntu"
        if not host or not SAFE_HOST_RE.match(host):
            QMessageBox.warning(self, "Invalid Host", "Enter a valid hostname or IP address.")
            return
        self.disconnect_ssh()
        self.connect_btn.setEnabled(False)
        self.disconnect_btn.setEnabled(True)
        distro = self.distro_combo.currentText()
        startup_cmd = init_cmd
        if not startup_cmd and distro in ("humble", "jazzy", "iron"):
            startup_cmd = f"[ -f /opt/ros/{distro}/setup.bash ] && source /opt/ros/{distro}/setup.bash"
        self.term_output.append(f"\n[CONNECTING] ssh {user}@{host}:{self.port_in.value()} ...")
        self.ssh_worker = SSHSessionWorker(
            host, self.port_in.value(), user, self.pass_in.text(), self.key_in.text().strip(), startup_cmd
        )
        self.ssh_worker.output_received.connect(self._append_term)
        self.ssh_worker.status_changed.connect(
            lambda ok, lbl: (
                self.connect_btn.setEnabled(not ok),
                self.disconnect_btn.setEnabled(ok),
                self.ssh_state.emit(ok, lbl),
            )
        )
        self.ssh_worker.start()

    def _append_term(self, text: str):
        cursor = self.term_output.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        self.term_output.setTextCursor(cursor)
        self.term_output.insertPlainText(text)
        sb = self.term_output.verticalScrollBar()
        sb.setValue(sb.maximum())

    def disconnect_ssh(self):
        if self.ssh_worker:
            self.ssh_worker.disconnect_ssh()
            self.ssh_worker.wait(1500)
            self.ssh_worker = None

    def _send_cmd(self):
        cmd = self.cmd_input.text()
        self.cmd_input.clear()
        if cmd.strip():
            self.cmd_history.insert(0, cmd)
            self.cmd_history = self.cmd_history[:60]
            self.history_idx = -1
        if cmd.strip().startswith("ssh ") and not self.ssh_worker:
            self.quick_cmd_in.setText(cmd.strip())
            self._quick_connect()
            return
        if self.ssh_worker:
            self.ssh_worker.send_command(cmd)
        else:
            self.term_output.append("[INFO] Not connected. Type `ssh alp-100-sb@192.168.1.140` or click Connect SSH.")

    def _send_raw(self, data: str):
        if self.ssh_worker:
            self.ssh_worker.send_raw(data)

    def _run_ros_quick(self, cmd: str):
        distro = self.distro_combo.currentText()
        if cmd == "__SOURCE__":
            if distro == "none":
                return
            cmd = f"source /opt/ros/{distro}/setup.bash"
        if self.ssh_worker:
            self.ssh_worker.send_command(cmd)
        else:
            self.cmd_input.setText(cmd)

    def _launch_rviz_x11(self):
        host = self.host_in.text().strip()
        user = self.user_in.text().strip()
        port = self.port_in.value()
        key = self.key_in.text().strip()
        distro = self.distro_combo.currentText()
        try:
            argv = build_x11_rviz_argv(host, user, port, key, distro)
        except ValueError as e:
            QMessageBox.warning(self, "Invalid Target", str(e))
            return

        os_name = platform.system().lower()
        try:
            if os_name == "windows":
                subprocess.Popen(["cmd", "/c", "start", "RViz2 X11"] + argv)
            elif os_name == "linux":
                # Open system terminal running argv directly (no shell string concatenation)
                subprocess.Popen(["x-terminal-emulator", "-e"] + argv)
            else:
                subprocess.Popen(argv)
            self.term_output.append(f"\n[RViz2 X11] Launched: {shlex.join(argv)}\n")
        except Exception as e:
            self.term_output.append(
                f"\n[RViz2 X11] Could not spawn terminal ({e}). Run manually:\n  {shlex.join(argv)}\n"
                "Tip: On Windows install VcXsrv/WSLg; on Linux install x11-apps & xauth.\n"
            )

    def _build_script(self, offline=False):
        choice = self.ros_combo.currentText()
        distro = "humble" if "Humble" in choice else ("jazzy" if "Jazzy" in choice else ("iron" if "Iron" in choice else ""))
        pkgs = ["curl", "git", "htop", "tmux", "net-tools", "nmap"]
        lines = ["#!/usr/bin/env bash", "set -e", "sudo apt-get update -y"]
        if distro:
            lines += [
                "sudo apt-get install -y software-properties-common curl gnupg lsb-release",
                "sudo add-apt-repository -y universe || true",
                "sudo curl -sSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg",
                'echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu $(. /etc/os-release && echo $UBUNTU_CODENAME) main" | sudo tee /etc/apt/sources.list.d/ros2.list > /dev/null',
                "sudo apt-get update -y",
            ]
            pkgs += [
                f"ros-{distro}-desktop" if "Desktop" in choice else f"ros-{distro}-ros-base",
                "python3-colcon-common-extensions",
                "python3-rosdep",
                "ros-dev-tools",
            ]
            if self.rviz_chk.isChecked():
                pkgs += [f"ros-{distro}-rviz2", f"ros-{distro}-rqt-graph", "xauth", "mesa-utils"]
            if self.foxglove_chk.isChecked():
                pkgs.append(f"ros-{distro}-foxglove-bridge")
        if self.novnc_chk.isChecked():
            pkgs += ["xvfb", "x11vnc", "novnc", "websockify", "openbox"]
        extra_raw = self.custom_pkgs.text().strip().split()
        pkgs += [p for p in extra_raw if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$", p)]
        unique_pkgs = list(dict.fromkeys(pkgs))
        if offline:
            lines += [
                "mkdir -p ./offline_linux_pkgs && cd ./offline_linux_pkgs",
                f"sudo apt-get install --download-only -y {' '.join(unique_pkgs)}",
                "cp /var/cache/apt/archives/*.deb . || true",
            ]
        else:
            lines.append(f"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y {' '.join(unique_pkgs)}")
            if distro:
                lines.append(
                    f'grep -qxF "source /opt/ros/{distro}/setup.bash" ~/.bashrc || echo "source /opt/ros/{distro}/setup.bash" >> ~/.bashrc'
                )
        return "\n".join(lines)

    def _deploy_remote(self):
        self.deploy_log.clear()
        self.deploy_worker = RemoteScriptWorker(
            self.host_in.text().strip(),
            self.port_in.value(),
            self.user_in.text().strip(),
            self.pass_in.text(),
            self.key_in.text().strip(),
            self._build_script(False),
        )
        self.deploy_worker.log_line.connect(self.deploy_log.append)
        self.deploy_worker.start()

    def _export_script(self, offline):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Script", "offline_pkgs.sh" if offline else "provision_ros2_rviz2.sh", "Shell (*.sh)"
        )
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(self._build_script(offline))
