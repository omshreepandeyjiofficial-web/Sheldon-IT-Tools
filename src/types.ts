export type ModuleId =
  | 'dashboard'
  | 'ip-sweeper'
  | 'nmap'
  | 'sniffer'
  | 'ping-monitor'
  | 'ssh-deployer'
  | 'toolkit'
  | 'packages';

export interface DiscoveredHost {
  ip: string;
  status: string;
  mac: string;
  vendor: string;
  hostname: string;
  rttMs: number;
  openPortsHint?: number[];
  osHint?: string;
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
  interfaces: Array<{
    name: string;
    address: string;
    netmask: string;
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
