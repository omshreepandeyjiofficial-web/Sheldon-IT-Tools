# -*- mode: python ; coding: utf-8 -*-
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
