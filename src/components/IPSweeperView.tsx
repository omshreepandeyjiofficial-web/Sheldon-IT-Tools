import { useMemo, useRef, useState } from 'react';
import { Download, Play, Search, Square } from 'lucide-react';
import type { DeviceCategory, DiscoveredHost, TelemetryData } from '../types';
import {
  csvCell,
  downloadTextFile,
  escapeHtml,
  expandIpTargets,
  lookupMacVendor,
} from '../utils/network';
import {
  getAndroidRuntimeInfo,
  getSheldonNetworkPlugin,
  isNativeAndroid,
} from '../utils/androidBridge';

interface IPSweeperViewProps {
  hosts: DiscoveredHost[];
  telemetry?: TelemetryData | null;
  onHostsChange: (hosts: DiscoveredHost[]) => void;
  onScanStateChange: (active: boolean, label: string) => void;
  onJumpNmap: (ip: string) => void;
  onJumpPing: (ip: string) => void;
  onJumpSsh: (ip: string) => void;
  onJumpWol: (mac: string) => void;
}

type SweepEngine = 'DEEP' | 'ARP' | 'ICMP' | 'TCP';
type TargetMode = 'all' | 'range' | 'multi';

const DEVICE_CATEGORIES: Array<'All' | DeviceCategory> = [
  'All',
  'Router',
  'Server',
  'Computer',
  'Mobile',
  'Printer',
  'Network',
  'IoT',
  'Virtual',
  'Unknown',
];

interface LabTemplate {
  suffix: number;
  mac: string;
  host: string;
  netbios?: string;
  deviceType: DeviceCategory;
  os: string;
  ttl: number;
  ports: number[];
  banners: Record<number, string>;
  ipv6Suffix: string;
  methods: string[];
}

const LAB_TEMPLATES: LabTemplate[] = [
  {
    suffix: 1,
    mac: '18:E8:29:44:0C:91',
    host: 'gw-core.local',
    deviceType: 'Router',
    os: 'UniFi OS (Linux 5.x)',
    ttl: 64,
    ports: [22, 53, 80, 443],
    banners: { 22: 'SSH-2.0-OpenSSH_9.2', 80: 'HTTP: UniFi Gateway Console', 443: 'HTTPS / TLS' },
    ipv6Suffix: '::1',
    methods: ['ARP', 'ICMP', 'TCP', 'NEIGH'],
  },
  {
    suffix: 10,
    mac: '00:50:56:8A:11:42',
    host: 'srv-app01.local',
    deviceType: 'Server',
    os: 'Ubuntu 22.04 LTS',
    ttl: 64,
    ports: [22, 80, 443, 5432],
    banners: { 22: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu', 80: 'HTTP: nginx/1.24.0', 443: 'HTTPS / TLS' },
    ipv6Suffix: '::10',
    methods: ['ARP', 'ICMP', 'TCP', 'NEIGH'],
  },
  {
    suffix: 15,
    mac: 'D4:BE:D9:1F:4E:02',
    host: 'ws-admin01.local',
    netbios: 'WS-ADMIN01',
    deviceType: 'Computer',
    os: 'Windows 11 Pro (SMB/RDP)',
    ttl: 128,
    ports: [135, 139, 445, 3389],
    banners: { 445: 'SMB / File Sharing', 3389: 'RDP Remote Desktop' },
    ipv6Suffix: '::15',
    methods: ['ARP', 'TCP', 'NEIGH'],
  },
  {
    suffix: 22,
    mac: 'B8:27:EB:A3:19:77',
    host: 'ros2-bot01.local',
    deviceType: 'IoT',
    os: 'Ubuntu 22.04 / ROS 2 Humble',
    ttl: 64,
    ports: [22, 8080],
    banners: { 22: 'SSH-2.0-OpenSSH_8.9p1', 8080: 'HTTP: ROS2 Web Bridge' },
    ipv6Suffix: '::22',
    methods: ['ARP', 'ICMP', 'TCP'],
  },
  {
    suffix: 28,
    mac: 'DC:A6:32:90:4D:11',
    host: 'edge-pi02.local',
    deviceType: 'IoT',
    os: 'Debian 12 (Raspberry Pi OS)',
    ttl: 64,
    ports: [22, 8080],
    banners: { 22: 'SSH-2.0-OpenSSH_9.2p1 Debian' },
    ipv6Suffix: '::28',
    methods: ['ARP', 'ICMP'],
  },
  {
    suffix: 34,
    mac: 'A4:83:E7:22:7A:09',
    host: 'macbook-ops.local',
    deviceType: 'Computer',
    os: 'macOS 15',
    ttl: 64,
    ports: [22, 5000],
    banners: { 22: 'SSH-2.0-OpenSSH_9.7' },
    ipv6Suffix: '::34',
    methods: ['ARP', 'NEIGH'],
  },
  {
    suffix: 41,
    mac: 'DA:A1:19:4F:92:10',
    host: 'iphone-field.local',
    deviceType: 'Mobile',
    os: 'Apple iOS / iPhone',
    ttl: 64,
    ports: [62078],
    banners: { 62078: 'Open TCP/62078 (Lockdown)' },
    ipv6Suffix: '::41',
    methods: ['ARP', 'TCP', 'NEIGH'],
  },
  {
    suffix: 48,
    mac: '00:1A:2B:6C:10:FA',
    host: 'sw-floor2.local',
    deviceType: 'Network',
    os: 'Cisco IOS',
    ttl: 255,
    ports: [22, 80, 443],
    banners: { 22: 'SSH-2.0-Cisco-1.25', 80: 'HTTP: Cisco Switch Web UI' },
    ipv6Suffix: '::48',
    methods: ['ARP', 'ICMP', 'TCP'],
  },
  {
    suffix: 60,
    mac: '3C:D9:2B:51:AA:30',
    host: 'prn-office.local',
    netbios: 'PRN-OFFICE-HP',
    deviceType: 'Printer',
    os: 'HP JetDirect',
    ttl: 64,
    ports: [80, 443, 631, 9100],
    banners: { 80: 'HTTP: HP LaserJet Embedded', 631: 'IPP Printer', 9100: 'RAW JetDirect Printer' },
    ipv6Suffix: '::60',
    methods: ['ARP', 'ICMP', 'TCP'],
  },
  {
    suffix: 75,
    mac: '48:B0:2D:CC:18:04',
    host: 'jetson-orin.local',
    deviceType: 'IoT',
    os: 'Linux (NVIDIA JetPack)',
    ttl: 64,
    ports: [22, 8443],
    banners: { 22: 'SSH-2.0-OpenSSH_8.9p1', 8443: 'HTTPS / TLS' },
    ipv6Suffix: '::75',
    methods: ['ARP', 'ICMP'],
  },
  {
    suffix: 92,
    mac: '50:B7:C3:88:12:CD',
    host: 'android-tab01.local',
    deviceType: 'Mobile',
    os: 'Android 14',
    ttl: 64,
    ports: [],
    banners: {},
    ipv6Suffix: '::92',
    methods: ['ARP', 'NEIGH'],
  },
  {
    suffix: 112,
    mac: '50:C7:BF:09:44:E1',
    host: 'ap-warehouse.local',
    deviceType: 'Network',
    os: 'TP-Link Omada',
    ttl: 64,
    ports: [22, 80, 443],
    banners: { 80: 'HTTP: Omada EAP Access Point' },
    ipv6Suffix: '::112',
    methods: ['ARP', 'ICMP'],
  },
  {
    suffix: 140,
    mac: '00:11:32:7B:E2:15',
    host: 'nas-backup.local',
    netbios: 'NAS-BACKUP',
    deviceType: 'Server',
    os: 'Linux NAS (DSM)',
    ttl: 64,
    ports: [22, 445, 5000, 8080],
    banners: { 445: 'SMB / File Sharing', 8080: 'HTTP: Synology DiskStation' },
    ipv6Suffix: '::140',
    methods: ['ARP', 'ICMP', 'TCP', 'NEIGH'],
  },
  {
    suffix: 185,
    mac: '24:6F:28:11:0A:5F',
    host: 'esp32-sensor04.local',
    deviceType: 'IoT',
    os: 'FreeRTOS / lwIP',
    ttl: 255,
    ports: [80],
    banners: { 80: 'HTTP: ESP32 Telemetry Node' },
    ipv6Suffix: '::185',
    methods: ['ARP', 'TCP'],
  },
  {
    suffix: 201,
    mac: '04:D4:C4:3F:88:12',
    host: 'ws-dev04.local',
    netbios: 'WS-DEV04',
    deviceType: 'Computer',
    os: 'Windows 11 / WSL2',
    ttl: 128,
    ports: [22, 445, 3389],
    banners: { 22: 'SSH-2.0-OpenSSH_for_Windows', 3389: 'RDP Remote Desktop' },
    ipv6Suffix: '::201',
    methods: ['ARP', 'TCP', 'NEIGH'],
  },
  {
    suffix: 218,
    mac: '08:00:27:9A:3C:14',
    host: 'vm-lab-docker.local',
    deviceType: 'Virtual',
    os: 'Debian 12 (VirtualBox)',
    ttl: 64,
    ports: [22, 80, 5432],
    banners: { 22: 'SSH-2.0-OpenSSH_9.2p1' },
    ipv6Suffix: '::218',
    methods: ['ARP', 'ICMP', 'TCP'],
  },
];

function ipToIpv4Net24(ip: string): string | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  if (parts.some((p) => !/^\d{1,3}$/.test(p))) return null;
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

export function IPSweeperView({
  hosts,
  telemetry,
  onHostsChange,
  onScanStateChange,
  onJumpNmap,
  onJumpPing,
  onJumpSsh,
  onJumpWol,
}: IPSweeperViewProps) {
  const [targetMode, setTargetMode] = useState<TargetMode>('all');
  const [startIp, setStartIp] = useState('192.168.1.1');
  const [endIp, setEndIp] = useState('192.168.1.254');
  const [multiInput, setMultiInput] = useState('192.168.1.*, 10.0.0.1-30, fd00::/124');
  const [engine, setEngine] = useState<SweepEngine>('DEEP');
  const [enrich, setEnrich] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'All' | DeviceCategory>('All');
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState({ current: 0, total: 0 });
  const runtimeInfo = getAndroidRuntimeInfo();
  const [logs, setLogs] = useState<string[]>([
    runtimeInfo.isNativeAndroid
      ? `Ready (${runtimeInfo.version} Android Native). Live ICMP, TCP, SSDP/UPnP, mDNS, NetBIOS & banner scanner active.`
      : `Web Preview (${runtimeInfo.version}): Browser sandbox cannot send raw LAN probes. Install SheldonITTools-Android.apk (${runtimeInfo.version}) or Windows/Linux Desktop for live device discovery.`,
  ]);
  const cancelRef = useRef(false);

  const detectedSubnets = useMemo(() => {
    const out: Array<{ name: string; cidr: string; address: string }> = [];
    const seen = new Set<string>();
    for (const sub of telemetry?.subnets ?? []) {
      if (sub.cidr && !seen.has(sub.cidr)) {
        seen.add(sub.cidr);
        out.push({ name: sub.name, cidr: sub.cidr, address: sub.address });
      }
    }
    for (const ni of telemetry?.interfaces ?? []) {
      if (ni.internal) continue;
      const cidr = ipToIpv4Net24(ni.address);
      if (cidr && !seen.has(cidr)) {
        seen.add(cidr);
        out.push({ name: ni.name, cidr, address: ni.address });
      }
    }
    if (out.length === 0 && !isNativeAndroid()) {
      out.push({ name: 'lan0', cidr: '192.168.1.0/24', address: '192.168.1.1' });
      out.push({ name: 'vpn0', cidr: '10.0.0.0/24', address: '10.0.0.1' });
    }
    return out;
  }, [telemetry]);

  const appendLog = (line: string) => {
    setLogs((prev) => [...prev.slice(-100), line]);
  };

  const handleAutoDetect = async () => {
    const nativePlugin = getSheldonNetworkPlugin();
    if (nativePlugin) {
      try {
        const fresh = await nativePlugin.getNetworkTelemetry();
        const subs = fresh.subnets ?? [];
        if (subs.length > 0) {
          const first = subs[0];
          const prefix = first.address.slice(0, first.address.lastIndexOf('.'));
          setStartIp(`${prefix}.1`);
          setEndIp(`${prefix}.254`);
          setMultiInput(subs.map((s) => s.cidr).join(', '));
          appendLog(
            `Live Android network (${fresh.transport || 'Connected'}${fresh.wifiSsid ? ` · ${fresh.wifiSsid}` : ''}${fresh.gateway ? ` · GW ${fresh.gateway}` : ''}): ${subs.map((s) => `${s.name} (${s.cidr})`).join(', ')}`
          );
          return;
        }
        appendLog('No active IPv4 network detected. Connect your phone to Wi-Fi, Ethernet, or VPN and try again.');
        return;
      } catch (err) {
        appendLog(`Could not read Android network interfaces: ${err instanceof Error ? err.message : 'Unknown error'}`);
        return;
      }
    }
    const first = detectedSubnets[0];
    if (first) {
      const base = first.cidr.replace(/\/\d+$/, '');
      const prefix = base.slice(0, base.lastIndexOf('.'));
      setStartIp(`${prefix}.1`);
      setEndIp(`${prefix}.254`);
      setMultiInput(detectedSubnets.map((s) => s.cidr).join(', '));
      appendLog(
        `Detected ${detectedSubnets.length} network(s): ${detectedSubnets.map((s) => `${s.name} (${s.cidr})`).join(', ')}`
      );
    }
  };

  const handleStart = async () => {
    let targets: Array<{ ip: string; ifaceName: string }> = [];
    try {
      if (targetMode === 'all') {
        const seen = new Set<string>();
        for (const sub of detectedSubnets) {
          const ips = expandIpTargets(sub.cidr);
          for (const ip of ips) {
            if (!seen.has(ip)) {
              seen.add(ip);
              targets.push({ ip, ifaceName: sub.name });
            }
          }
        }
      } else if (targetMode === 'range') {
        targets = expandIpTargets(startIp, endIp).map((ip) => ({ ip, ifaceName: 'manual' }));
      } else {
        targets = expandIpTargets(multiInput).map((ip) => ({ ip, ifaceName: 'multi' }));
      }
    } catch (err) {
      appendLog(`Input error: ${err instanceof Error ? err.message : 'Invalid target expression'}`);
      return;
    }

    if (targets.length === 0) {
      appendLog('No valid IP targets parsed.');
      return;
    }

    const nativePlugin = getSheldonNetworkPlugin();
    if (nativePlugin) {
      cancelRef.current = false;
      setScanning(true);
      setSelectedIp(null);
      onHostsChange([]);
      setProgress({ current: 0, total: targets.length });
      onScanStateChange(true, `Scanning (${engine})`);
      setLogs([
        `[1/3] Starting live Android ${engine} scan across ${targets.length.toLocaleString()} address(es)...`,
        `Using ICMP ping, TCP probes, SSDP/UPnP multicast, mDNS, NetBIOS, and banner grabbing on your real network.`,
      ]);

      const liveMap = new Map<string, DiscoveredHost>();
      const enrichHost = (h: DiscoveredHost): DiscoveredHost => {
        const hasRealMac = h.mac && h.mac !== 'N/A' && !h.mac.startsWith('Restricted');
        const vendor = hasRealMac ? lookupMacVendor(h.mac) : h.vendor || 'Unknown';
        return { ...h, vendor };
      };

      let listenerHandle: { remove: () => Promise<void> } | null = null;
      try {
        if (nativePlugin.addListener) {
          listenerHandle = await nativePlugin.addListener('scanProgress', (ev) => {
            if (ev.message) appendLog(ev.message);
            if (typeof ev.current === 'number' && typeof ev.total === 'number') {
              setProgress({ current: ev.current, total: ev.total });
            }
            if (ev.host) {
              const enriched = enrichHost(ev.host);
              liveMap.set(enriched.ip, enriched);
              onHostsChange(Array.from(liveMap.values()));
            }
          });
        }

        const res = await nativePlugin.scanNetwork({
          targets: targets.map((t) => t.ip),
          engine,
          enrich,
          gateway: telemetry?.gateway ?? '',
        });

        const finalHosts = (res.hosts ?? []).map(enrichHost);
        onHostsChange(finalHosts);
        setProgress({ current: res.scannedCount || targets.length, total: targets.length });
        if (res.cancelled) {
          appendLog('Scan stopped by operator.');
        } else {
          appendLog(`[DONE] Found ${finalHosts.length} live device(s) on your real network.`);
          if (res.arpRestricted) {
            appendLog('Note: Android 10+ restricts raw ARP MAC access for non-root apps. Hosts were identified via ICMP, TCP, SSDP, mDNS, and NetBIOS.');
          }
          if (finalHosts.length > 0) setSelectedIp(finalHosts[0].ip);
        }
      } catch (err) {
        appendLog(`Android scan error: ${err instanceof Error ? err.message : 'Unknown error'}`);
      } finally {
        if (listenerHandle) {
          try {
            await listenerHandle.remove();
          } catch {
            // ignore cleanup errors
          }
        }
        setScanning(false);
        onScanStateChange(false, 'Ready');
      }
      return;
    }

    cancelRef.current = false;
    setScanning(true);
    setSelectedIp(null);
    onHostsChange([]);
    setProgress({ current: 0, total: targets.length });
    setLogs([
      `[1/4] Starting ${engine} multi-stage sweep across ${targets.length.toLocaleString()} address(es)...`,
      'Browser preview simulates Layer-2 ARP, ICMP TTL, TCP probes, and NetBIOS/IPv6 enrichment against your exact parsed target list. Run the Android APK, Windows EXE, or Linux .deb for live LAN hardware discovery.',
    ]);
    onScanStateChange(true, `Sweeping (${engine})`);

    const found: DiscoveredHost[] = [];
    const seenIp = new Set<string>();
    const total = targets.length;
    const chunkSize = Math.max(1, Math.ceil(total / 20));
    const templateMap = new Map(LAB_TEMPLATES.map((t) => [t.suffix, t]));
    const nowTime = new Date().toLocaleTimeString();

    for (let i = 0; i < total; i += chunkSize) {
      if (cancelRef.current) {
        appendLog('Sweep stopped by operator.');
        break;
      }
      const slice = targets.slice(i, i + chunkSize);
      for (const { ip, ifaceName } of slice) {
        if (seenIp.has(ip)) continue;
        const isIpv6 = ip.includes(':');
        const isHostname = !isIpv6 && !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip);

        if (isIpv6) {
          if (ip.endsWith('::') || ip.endsWith(':1') || ip.endsWith(':10') || ip.endsWith(':a')) {
            seenIp.add(ip);
            const mac = '00:50:56:8A:11:42';
            found.push({
              ip,
              ipv6: [ip],
              status: 'ONLINE (ICMPv6)',
              mac,
              vendor: lookupMacVendor(mac),
              hostname: ip.endsWith(':1') ? 'gw-v6.local' : 'host-v6.local',
              deviceType: ip.endsWith(':1') ? 'Router' : 'Server',
              osHint: enrich ? 'Linux / IPv6 Dual-Stack' : 'Unknown',
              ttl: 64,
              ifaceName,
              discoveryMethods: ['ICMPv6', 'NEIGH'],
              openPortsHint: enrich ? [22, 443] : [],
              banners: enrich ? { 22: 'SSH-2.0-OpenSSH_9.2', 443: 'HTTPS / TLS' } : {},
              rttMs: 1.4,
              firstSeen: nowTime,
            });
          }
          continue;
        }

        if (isHostname) {
          seenIp.add(ip);
          found.push({
            ip,
            status: 'ONLINE (DNS)',
            mac: 'N/A',
            vendor: 'Unknown',
            hostname: ip,
            deviceType: 'Server',
            osHint: enrich ? 'Linux / Routed Host' : 'Unknown',
            ttl: 58,
            ifaceName,
            discoveryMethods: ['ICMP', 'TCP'],
            openPortsHint: enrich ? [80, 443] : [],
            banners: enrich ? { 443: 'HTTPS / TLS' } : {},
            rttMs: 14.2,
            firstSeen: nowTime,
          });
          continue;
        }

        const octets = ip.split('.');
        const lastOctet = Number(octets[3]);
        const tpl = templateMap.get(lastOctet);
        if (!tpl) continue;

        // Simulate engine-specific visibility (ARP/DEEP catches quiet ICMP-blocked devices)
        if (engine === 'ICMP' && !tpl.methods.includes('ICMP')) continue;
        if (engine === 'TCP' && tpl.ports.length === 0) continue;

        seenIp.add(ip);
        const mac = engine === 'ICMP' ? 'N/A' : tpl.mac;
        const rttMs = Number((0.7 + ((lastOctet * 13) % 85) / 10).toFixed(1));
        const activeMethods =
          engine === 'DEEP'
            ? tpl.methods
            : engine === 'ARP'
            ? ['ARP']
            : engine === 'ICMP'
            ? ['ICMP']
            : ['TCP'];

        found.push({
          ip,
          ipv6: enrich ? [`fe80${tpl.ipv6Suffix}`, `fd00${tpl.ipv6Suffix}`] : [],
          status: `ONLINE (${activeMethods[0]})`,
          mac,
          vendor: mac === 'N/A' ? 'Unknown' : lookupMacVendor(mac),
          hostname: tpl.host,
          netbiosName: enrich ? tpl.netbios : undefined,
          deviceType: tpl.deviceType,
          osHint: enrich ? tpl.os : 'Unknown',
          ttl: tpl.ttl,
          ifaceName,
          discoveryMethods: activeMethods,
          openPortsHint: enrich ? tpl.ports : [],
          banners: enrich ? tpl.banners : {},
          rttMs,
          firstSeen: nowTime,
        });
      }
      onHostsChange([...found]);
      setProgress({ current: Math.min(i + chunkSize, total), total });
      await new Promise((r) => window.setTimeout(r, 55));
    }

    if (!cancelRef.current) {
      appendLog(`[DONE] Deep discovery complete. Found ${found.length} device(s) across ${total.toLocaleString()} address(es).`);
      if (found.length > 0) setSelectedIp(found[0].ip);
    }
    setScanning(false);
    onScanStateChange(false, 'Ready');
  };

  const handleStop = () => {
    cancelRef.current = true;
    const nativePlugin = getSheldonNetworkPlugin();
    if (nativePlugin) {
      void nativePlugin.stopScan().catch(() => {
        // ignore stop errors
      });
    }
  };

  const handleExport = (fmt: 'csv' | 'json' | 'html') => {
    if (hosts.length === 0) return;
    if (fmt === 'csv') {
      const header = [
        'IP Address',
        'IPv6',
        'Device Type',
        'MAC Address',
        'Vendor (OUI)',
        'Hostname',
        'NetBIOS',
        'OS Hint',
        'TTL',
        'Interface',
        'Open Ports',
        'Banners',
        'RTT (ms)',
        'Discovery Methods',
        'First Seen',
      ]
        .map(csvCell)
        .join(',');
      const lines = hosts.map((h) => {
        const bannerText = h.banners
          ? Object.entries(h.banners)
              .map(([p, b]) => `${p}:${b}`)
              .join('; ')
          : '';
        return [
          h.ip,
          (h.ipv6 ?? []).join(', '),
          h.deviceType,
          h.mac,
          h.vendor,
          h.hostname,
          h.netbiosName ?? '',
          h.osHint ?? '',
          h.ttl ?? '',
          h.ifaceName ?? '',
          (h.openPortsHint ?? []).join(', '),
          bannerText,
          h.rttMs,
          h.discoveryMethods.join(', '),
          h.firstSeen,
        ]
          .map(csvCell)
          .join(',');
      });
      downloadTextFile('sheldon_ip_sweep.csv', [header, ...lines].join('\n'), 'text/csv;charset=utf-8');
    } else if (fmt === 'json') {
      downloadTextFile('sheldon_ip_sweep.json', JSON.stringify(hosts, null, 2), 'application/json;charset=utf-8');
    } else {
      const rowsHtml = hosts
        .map((h) => {
          const bannerText = h.banners
            ? Object.entries(h.banners)
                .map(([p, b]) => `${p}:${b}`)
                .join('; ')
            : '';
          return `<tr><td>${escapeHtml(h.ip)}</td><td>${escapeHtml((h.ipv6 ?? []).join(', '))}</td><td>${escapeHtml(h.deviceType)}</td><td>${escapeHtml(h.mac)}</td><td>${escapeHtml(h.vendor)}</td><td>${escapeHtml(h.hostname)}</td><td>${escapeHtml(h.netbiosName ?? '')}</td><td>${escapeHtml(h.osHint ?? '')}</td><td>${h.ttl ?? ''}</td><td>${escapeHtml(h.ifaceName ?? '')}</td><td>${escapeHtml((h.openPortsHint ?? []).join(', '))}</td><td>${escapeHtml(bannerText)}</td><td>${h.rttMs} ms</td><td>${escapeHtml(h.discoveryMethods.join('+'))}</td><td>${escapeHtml(h.firstSeen)}</td></tr>`;
        })
        .join('');
      const doc = `<!doctype html><html><head><meta charset="utf-8"><title>Deep Device Report</title><style>body{background:#090d12;color:#dce6f2;font-family:monospace;padding:24px;}h1{color:#10d9a3;}table{border-collapse:collapse;width:100%;font-size:12px;}th,td{border:1px solid #1d2936;padding:6px 8px;text-align:left;}th{background:#101720;color:#8fa3b8;}</style></head><body><h1>Sheldon IT Tools — Deep Device Report</h1><table><thead><tr><th>IP</th><th>IPv6</th><th>Type</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>NetBIOS</th><th>OS</th><th>TTL</th><th>Interface</th><th>Open Ports</th><th>Banners</th><th>RTT</th><th>Discovery</th><th>First Seen</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
      downloadTextFile('sheldon_ip_sweep.html', doc, 'text/html;charset=utf-8');
    }
  };

  const filteredHosts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return hosts.filter((h) => {
      if (categoryFilter !== 'All' && h.deviceType !== categoryFilter) return false;
      if (!q) return true;
      const hay = [
        h.ip,
        ...(h.ipv6 ?? []),
        h.mac,
        h.vendor,
        h.hostname,
        h.netbiosName ?? '',
        h.deviceType,
        h.osHint ?? '',
        h.ifaceName ?? '',
        ...(h.openPortsHint ?? []).map(String),
        ...h.discoveryMethods,
        ...Object.values(h.banners ?? {}),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [hosts, searchQuery, categoryFilter]);

  const selectedHost = useMemo(
    () => filteredHosts.find((h) => h.ip === selectedIp) ?? hosts.find((h) => h.ip === selectedIp) ?? null,
    [filteredHosts, hosts, selectedIp]
  );

  const progressPct = progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0;

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
        <div
          className={`flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs font-mono ${
            runtimeInfo.isNativeAndroid
              ? 'border-[#1d4e43] bg-[#0d211f] text-[#10d9a3]'
              : 'border-[#5c4319] bg-[#21190c] text-[#fbbf24]'
          }`}
        >
          <span>
            {runtimeInfo.isNativeAndroid
              ? `LIVE SCANNER · ${runtimeInfo.version} · ${telemetry?.transport || 'Connected'}${telemetry?.localIp ? ` · ${telemetry.localIp}` : ''}${telemetry?.gateway ? ` · GW ${telemetry.gateway}` : ''}`
              : `WEB PREVIEW (${runtimeInfo.version}) · Simulated hosts only — open the Android APK (${runtimeInfo.version}) or Desktop app for real network discovery`}
          </span>
          <span className="text-[11px] opacity-80">platform={runtimeInfo.platform}</span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex flex-wrap rounded-md border border-[#1d2936] bg-[#0b1016] p-1 gap-0.5">
            {(
              [
                ['all', 'All Connected Networks'],
                ['range', 'IP Range (Start - End)'],
                ['multi', 'CIDR / Wildcard / Multi / IPv6'],
              ] as Array<[TargetMode, string]>
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => setTargetMode(mode)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  targetMode === mode ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleAutoDetect}
            className="px-3 py-1.5 text-xs font-medium rounded-md border border-[#243445] bg-[#111923] text-[#c5d4e3] hover:border-[#10d9a3] hover:text-[#10d9a3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Auto-Detect All
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          {targetMode === 'all' && (
            <div className="md:col-span-6 rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-xs text-[#c5d4e3] min-h-[38px] flex items-center">
              <span className="font-mono text-[#10d9a3] mr-2 shrink-0">AUTO:</span>
              <span className="truncate">
                {detectedSubnets.length > 0
                  ? detectedSubnets.map((s) => `${s.name} (${s.cidr})`).join(' · ')
                  : 'No active IPv4 network detected — connect to Wi-Fi, Ethernet, or VPN'}
              </span>
            </div>
          )}

          {targetMode === 'range' && (
            <>
              <label className="md:col-span-3 block">
                <span className="block text-xs text-[#7c92a8] mb-1">Start IP (IPv4 or IPv6)</span>
                <input
                  value={startIp}
                  onChange={(e) => setStartIp(e.target.value)}
                  placeholder="192.168.1.1"
                  className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
                />
              </label>
              <label className="md:col-span-3 block">
                <span className="block text-xs text-[#7c92a8] mb-1">End IP (IPv4 or IPv6)</span>
                <input
                  value={endIp}
                  onChange={(e) => setEndIp(e.target.value)}
                  placeholder="192.168.1.254"
                  className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
                />
              </label>
            </>
          )}

          {targetMode === 'multi' && (
            <label className="md:col-span-6 block">
              <span className="block text-xs text-[#7c92a8] mb-1">
                CIDR, Wildcard, Range, IPv6, Hostname (comma or space separated)
              </span>
              <input
                value={multiInput}
                onChange={(e) => setMultiInput(e.target.value)}
                placeholder="192.168.1.*, 10.0.0.1-50, fd00::/124, server.local"
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
          )}

          <label className="md:col-span-3 block">
            <span className="block text-xs text-[#7c92a8] mb-1">Discovery Engine</span>
            <select
              value={engine}
              onChange={(e) => setEngine(e.target.value as SweepEngine)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            >
              <option value="DEEP">Deep Multi-Stage (ARP+ICMP+TCP+Neigh)</option>
              <option value="ARP">ARP Only (Layer-2 LAN)</option>
              <option value="ICMP">ICMP Ping Only</option>
              <option value="TCP">TCP Probe Only (ICMP-Blocked Hosts)</option>
            </select>
          </label>

          <label className="md:col-span-3 flex items-center gap-2 rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-xs text-[#c5d4e3] cursor-pointer min-h-[38px]">
            <input
              type="checkbox"
              checked={enrich}
              onChange={(e) => setEnrich(e.target.checked)}
              className="accent-[#10d9a3]"
            />
            <span className="truncate">Deep Enrichment (Ports · NetBIOS · IPv6)</span>
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={scanning}
              onClick={handleStart}
              className="inline-flex items-center gap-2 rounded-md bg-[#10d9a3] px-4 py-2 text-sm font-semibold text-[#061310] hover:bg-[#24ecb6] disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-4 h-4" />
              Start Deep Sweep
            </button>
            <button
              type="button"
              disabled={!scanning}
              onClick={handleStop}
              className="inline-flex items-center gap-2 rounded-md border border-[#5c242b] bg-[#241215] px-4 py-2 text-sm font-medium text-[#f87171] hover:bg-[#3a1a1f] disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Square className="w-3.5 h-3.5" />
              Stop
            </button>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs text-[#7c92a8] mr-1">Export:</span>
            {(['csv', 'json', 'html'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                disabled={hosts.length === 0}
                onClick={() => handleExport(fmt)}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3 py-1.5 text-xs font-medium uppercase text-[#c5d4e3] hover:border-[#10d9a3] hover:text-[#10d9a3] disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                {fmt}
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs text-[#7c92a8] tabular-nums">
            <span>
              Progress: {progress.current.toLocaleString()} / {(progress.total || 0).toLocaleString()} addresses ({progressPct}%)
            </span>
            <span className="text-[#10d9a3] font-medium">Devices found: {hosts.length}</span>
          </div>
          <div className="h-1.5 w-full rounded bg-[#18222e] overflow-hidden">
            <div
              className="h-full bg-[#10d9a3] transition-transform duration-150 origin-left"
              style={{ transform: `scaleX(${progress.total > 0 ? progressPct / 100 : 0})` }}
            />
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-[#1d2936]">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-sm font-semibold text-[#dce6f2] whitespace-nowrap">Discovered Devices</h2>
            <div className="flex flex-wrap items-center gap-1 text-[11px]">
              {DEVICE_CATEGORIES.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-2 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    categoryFilter === cat
                      ? 'bg-[#132928] text-[#10d9a3] font-semibold'
                      : 'text-[#8fa3b8] hover:text-[#dce6f2]'
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>
          </div>
          <div className="relative w-full sm:w-64">
            <Search className="w-4 h-4 text-[#6f859b] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, IPv6, MAC, OS, port..."
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] pl-9 pr-3 py-1.5 text-xs text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#101720] text-[#8fa3b8] border-b border-[#1d2936]">
              <tr>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">IP Address</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">Type</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">MAC Address</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">Vendor</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">Hostname / NetBIOS</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">OS Guess</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">Open Ports</th>
                <th className="px-4 py-2.5 font-semibold text-right whitespace-nowrap">RTT</th>
                <th className="px-4 py-2.5 font-semibold whitespace-nowrap">Discovery</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#18222e] font-mono tabular-nums">
              {filteredHosts.map((h) => {
                const isSelected = selectedHost?.ip === h.ip;
                const hostLabel =
                  h.netbiosName && h.netbiosName !== h.hostname
                    ? `${h.hostname} · ${h.netbiosName}`
                    : h.hostname;
                return (
                  <tr
                    key={h.ip}
                    onClick={() => setSelectedIp(h.ip)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-[#122625]' : 'hover:bg-[#141d27]'
                    }`}
                  >
                    <td className="px-4 py-2.5 text-[#eef4fb] font-medium whitespace-nowrap">{h.ip}</td>
                    <td className="px-4 py-2.5 font-sans text-[#10d9a3] whitespace-nowrap">{h.deviceType}</td>
                    <td className="px-4 py-2.5 text-[#c5d4e3] whitespace-nowrap">{h.mac}</td>
                    <td className="px-4 py-2.5 font-sans text-[#c5d4e3] whitespace-nowrap">{h.vendor}</td>
                    <td className="px-4 py-2.5 text-[#9fb2c6] whitespace-nowrap">{hostLabel}</td>
                    <td className="px-4 py-2.5 font-sans text-[#9fb2c6] whitespace-nowrap">{h.osHint || 'Unknown'}</td>
                    <td className="px-4 py-2.5 text-[#c5d4e3] whitespace-nowrap">
                      {h.openPortsHint && h.openPortsHint.length > 0 ? h.openPortsHint.join(', ') : '-'}
                    </td>
                    <td className="px-4 py-2.5 text-right text-[#c5d4e3] whitespace-nowrap">
                      {h.rttMs.toFixed(1)} ms
                    </td>
                    <td className="px-4 py-2.5 text-[#8fa3b8] whitespace-nowrap">
                      {h.discoveryMethods.join('+')}
                    </td>
                  </tr>
                );
              })}
              {filteredHosts.length === 0 && (
                <tr>
                  <td colSpan={9} className="px-4 py-10 text-center font-sans text-sm text-[#7c92a8]">
                    {hosts.length === 0
                      ? 'No devices scanned yet. Click Start Deep Sweep to discover every device across your connected networks, IP ranges, wildcards, or IPv6 blocks.'
                      : 'No discovered devices match your current search or category filter.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {selectedHost && (
        <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1d2936] pb-3">
            <div>
              <h3 className="text-sm font-semibold text-[#eef4fb] font-mono">
                {selectedHost.ip}
              </h3>
              <p className="text-xs text-[#8fa3b8] mt-0.5">
                {selectedHost.deviceType} · {selectedHost.vendor} · {selectedHost.osHint || 'Unknown OS'}
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs font-medium">
              <button
                type="button"
                onClick={() => onJumpSsh(selectedHost.ip)}
                className="text-[#10d9a3] hover:text-[#3df0be] cursor-pointer whitespace-nowrap"
              >
                Open SSH
              </button>
              <span className="text-[#334456]">·</span>
              <button
                type="button"
                onClick={() => onJumpNmap(selectedHost.ip)}
                className="text-[#38bdf8] hover:text-[#7dd3fc] cursor-pointer whitespace-nowrap"
              >
                Scan Nmap
              </button>
              <span className="text-[#334456]">·</span>
              <button
                type="button"
                onClick={() => onJumpPing(selectedHost.ip)}
                className="text-[#c5d4e3] hover:text-white cursor-pointer whitespace-nowrap"
              >
                Ping Graph
              </button>
              {selectedHost.mac !== 'N/A' && (
                <>
                  <span className="text-[#334456]">·</span>
                  <button
                    type="button"
                    onClick={() => onJumpWol(selectedHost.mac)}
                    className="text-[#f59e0b] hover:text-[#fbbf24] cursor-pointer whitespace-nowrap"
                  >
                    Wake-on-LAN
                  </button>
                </>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-3 text-xs">
            <div>
              <div className="text-[#7c92a8]">IPv6 Addresses</div>
              <div className="font-mono text-[#dce6f2] mt-0.5 break-all">
                {selectedHost.ipv6 && selectedHost.ipv6.length > 0 ? selectedHost.ipv6.join(', ') : 'None linked'}
              </div>
            </div>
            <div>
              <div className="text-[#7c92a8]">MAC Address</div>
              <div className="font-mono text-[#dce6f2] mt-0.5">{selectedHost.mac}</div>
            </div>
            <div>
              <div className="text-[#7c92a8]">Hostname / NetBIOS</div>
              <div className="font-mono text-[#dce6f2] mt-0.5">
                {selectedHost.hostname}
                {selectedHost.netbiosName ? ` · ${selectedHost.netbiosName}` : ''}
              </div>
            </div>
            <div>
              <div className="text-[#7c92a8]">TTL / RTT / First Seen</div>
              <div className="font-mono text-[#dce6f2] mt-0.5 tabular-nums">
                {selectedHost.ttl ?? 'N/A'} · {selectedHost.rttMs.toFixed(1)} ms · {selectedHost.firstSeen}
              </div>
            </div>
            <div>
              <div className="text-[#7c92a8]">Interface / Discovery Methods</div>
              <div className="font-mono text-[#dce6f2] mt-0.5">
                {selectedHost.ifaceName || 'auto'} · {selectedHost.discoveryMethods.join(', ')}
              </div>
            </div>
            <div>
              <div className="text-[#7c92a8]">Open Ports</div>
              <div className="font-mono text-[#10d9a3] mt-0.5 tabular-nums">
                {selectedHost.openPortsHint && selectedHost.openPortsHint.length > 0
                  ? selectedHost.openPortsHint.join(', ')
                  : 'None detected'}
              </div>
            </div>
          </div>

          <div>
            <div className="text-xs text-[#7c92a8] mb-1.5">Service Banners</div>
            {selectedHost.banners && Object.keys(selectedHost.banners).length > 0 ? (
              <div className="rounded-md border border-[#1d2936] bg-[#0b1016] p-3 font-mono text-xs text-[#c5d4e3] space-y-1">
                {Object.entries(selectedHost.banners).map(([port, banner]) => (
                  <div key={port}>
                    <span className="text-[#10d9a3] mr-2">TCP/{port}</span>
                    {banner}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-xs text-[#6f859b]">No service banners captured for this device.</div>
            )}
          </div>
        </section>
      )}

      <section className="rounded-lg border border-[#1d2936] bg-[#0b1016] p-4">
        <div className="text-xs font-semibold text-[#8fa3b8] mb-2">Sweep Log</div>
        <div className="font-mono text-xs text-[#9fb2c6] space-y-1 max-h-32 overflow-y-auto">
          {logs.map((line, i) => (
            <div key={i}>{line}</div>
          ))}
        </div>
      </section>
    </div>
  );
}
