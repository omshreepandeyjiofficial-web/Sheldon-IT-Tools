from utils import (
    expand_ip_targets,
    get_local_lan_info,
    get_all_local_networks,
    lookup_mac_vendor,
    get_os_neighbor_table,
    guess_os_from_ttl,
    classify_device,
)
from workers import HAS_SCAPY, HAS_NMAP, get_scapy_interfaces

print("=== 1. All Local Networks Discovery ===")
all_nets = get_all_local_networks()
print(f"Detected {len(all_nets)} interface record(s):")
for n in all_nets:
    print(f" - {n['iface']} [{n['family']}]: {n['ip']} ({n['cidr']}) MAC={n['mac']}")
ip, cidr, start, end = get_local_lan_info()
print(f"Default Route -> IP: {ip} | CIDR: {cidr} | Range: {start} -> {end}")

print("\n=== 2. IPv4 / Wildcard / Multi-Target / IPv6 Parser Tests ===")
assert len(expand_ip_targets("192.168.1.10", "192.168.1.20")) == 11
assert len(expand_ip_targets("192.168.1.10-20")) == 11
assert len(expand_ip_targets("192.168.1.0/24")) == 254
assert len(expand_ip_targets("192.168.1.*")) == 254
assert len(expand_ip_targets("10.0.1-2.1-5")) == 10
assert len(expand_ip_targets("192.168.1.1-5, 10.0.0.1; 172.16.0.1")) == 7
assert len(expand_ip_targets("fd00::/125")) == 8
assert expand_ip_targets("router.local") == ["router.local"]
print("All IPv4, wildcard, multi-target, IPv6, and hostname tests PASSED.")

print("\n=== 3. OUI Vendor, Randomized MAC, OS & Device Classification Tests ===")
assert "VMware" in lookup_mac_vendor("00:50:56:11:22:33")
assert "Randomized" in lookup_mac_vendor("DA:A1:19:00:11:22")
assert guess_os_from_ttl(128, [445, 3389], "Dell Inc.") == "Windows (SMB/RDP)"
assert guess_os_from_ttl(64, [22], "Raspberry Pi Trading") == "Linux (Raspberry Pi OS)"
assert classify_device("Ubiquiti Networks", "gw-core", "", [80, 443], "Network OS", "192.168.1.1") == "Router"
assert classify_device("Hewlett Packard", "prn-01", "", [9100], "Unknown", "192.168.1.50") == "Printer"
assert classify_device("Locally Administered / Randomized MAC", "N/A", "", [], "Linux / Android / macOS / iOS", "192.168.1.77") == "Mobile"
ip_to_mac, mac_to_v6 = get_os_neighbor_table()
print(f"OS Neighbor entries: {len(ip_to_mac)} | MAC->IPv6 links: {len(mac_to_v6)}")
print("Classification & vendor tests PASSED.")

print("\n=== 4. Engine Availability ===")
print("Scapy Available:", HAS_SCAPY)
print("Nmap Available :", HAS_NMAP)
if HAS_SCAPY:
    for lbl, _ in get_scapy_interfaces():
        print(" -", lbl)
