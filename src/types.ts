export type ModuleId =
  | 'dashboard'
  | 'ip-sweeper'
  | 'nmap'
  | 'sniffer'
  | 'ping-monitor'
  | 'ssh-deployer'
  | 'toolkit'
  | 'packages';

export type DeviceCategory =
  | 'Router'
  | 'Server'
  | 'Computer'
  | 'Mobile'
  | 'Printer'
  | 'Network'
  | 'IoT'
  | 'Virtual'
  | 'Unknown';

export interface DiscoveredHost {
  ip: string;
  ipv6?: string[];
  status: string;
  mac: string;
  vendor: string;
  hostname: string;
  netbiosName?: string;
  deviceType: DeviceCategory;
  osHint?: string;
  ttl?: number;
  ifaceName?: string;
  discoveryMethods: string[];
  openPortsHint?: number[];
  banners?: Record<number, string>;
  rttMs: number;
  firstSeen: string;
}

export interface PortScanRow {
  host: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  state: 'open' | 'closed' | 'filtered';
  service: string;
  version: string;
}

export interface PacketLayer {
  name: string;
  bytes: number;
  fields: Array<{ key: string; value: string }>;
}

export interface CapturedPacket {
  id: number;
  timestamp: string;
  source: string;
  destination: string;
  protocol: string;
  length: number;
  info: string;
  rawBytes: Uint8Array;
  layers: PacketLayer[];
}

export interface SSHProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  keyPath: string;
  rosDistro?: 'humble' | 'jazzy' | 'iron' | 'none';
  x11Forward?: boolean;
}

export interface TelemetryData {
  hostname: string;
  platform: string;
  arch: string;
  nodeVersion: string;
  uptimeSeconds: number;
  cpuCount: number;
  cpuModel: string;
  loadAvg: number[];
  memoryTotalBytes: number;
  memoryUsedBytes: number;
  memoryPercent: number;
  localIp: string;
  gateway?: string;
  transport?: string;
  wifiSsid?: string;
  wifiLinkMbps?: number;
  dnsServers?: string[];
  androidApi?: number;
  subnets?: Array<{
    name: string;
    address: string;
    prefix: number;
    netmask: string;
    cidr: string;
  }>;
  interfaces: Array<{
    name: string;
    address: string;
    netmask: string;
    prefix?: number;
    mac: string;
    internal: boolean;
  }>;
}

export interface SSLInspectResult {
  hostname: string;
  port: number;
  commonName: string;
  issuer: string;
  validFrom: string;
  validUntil: string;
  daysLeft: number;
  status: 'VALID' | 'EXPIRING_SOON' | 'EXPIRED';
  protocol: string;
  cipher: string;
  sans: string[];
  fingerprint256: string;
}

export interface DNSLookupResult {
  hostname: string;
  records: {
    A: string[];
    AAAA: string[];
    MX: Array<{ exchange: string; priority: number }>;
    TXT: string[];
    NS: string[];
    CNAME: string[];
  };
}
