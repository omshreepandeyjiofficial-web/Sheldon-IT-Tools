from utils import expand_ip_targets, get_local_lan_info, lookup_mac_vendor, get_os_arp_table
from workers import HAS_SCAPY, HAS_NMAP, get_scapy_interfaces

print("=== 1. Local LAN Auto-Detect ===")
ip, cidr, start, end = get_local_lan_info()
print(f"IP: {ip} | CIDR: {cidr} | Range: {start} -> {end}")

print("\n=== 2. IP Range & CIDR Parser Tests ===")
assert len(expand_ip_targets("192.168.1.10", "192.168.1.20")) == 11
assert len(expand_ip_targets("192.168.1.10-20")) == 11
assert len(expand_ip_targets("192.168.1.0/24")) == 254
print("All IP Range/CIDR tests PASSED.")

print("\n=== 3. Offline OUI Vendor Test ===")
print("00:50:56:11:22:33 ->", lookup_mac_vendor("00:50:56:11:22:33"))
print("OS ARP Table entries:", len(get_os_arp_table()))

print("\n=== 4. Engine Availability ===")
print("Scapy Available:", HAS_SCAPY)
print("Nmap Available :", HAS_NMAP)
if HAS_SCAPY:
    for lbl, _ in get_scapy_interfaces():
        print(" -", lbl)
