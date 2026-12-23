import type { DNSLookupResult, DiscoveredHost, PortScanRow, SSLInspectResult, TelemetryData } from '../types';

export interface AndroidTelemetry extends TelemetryData {
  gateway?: string;
  transport?: string;
  wifiSsid?: string;
  wifiLinkMbps?: number;
  dnsServers?: string[];
  subnets?: Array<{
    name: string;
    address: string;
    prefix: number;
    netmask: string;
    cidr: string;
  }>;
  androidApi?: number;
}

export interface ScanProgressEvent {
  current: number;
  total: number;
  message?: string;
  host?: DiscoveredHost;
}

interface NativePluginLike {
  getNetworkTelemetry(): Promise<AndroidTelemetry>;
  scanNetwork(options: {
    targets: string[];
    engine: string;
    enrich: boolean;
    gateway?: string;
  }): Promise<{
    hosts: DiscoveredHost[];
    cancelled: boolean;
    arpRestricted: boolean;
    scannedCount: number;
  }>;
  stopScan(): Promise<{ stopped: boolean }>;
  scanPorts(options: { host: string; ports?: number[] }): Promise<{
    resolvedIp: string;
    hostname: string;
    elapsedSeconds: number;
    scannedPorts: number;
    rows: PortScanRow[];
  }>;
  pingHost(options: { host: string; timeoutMs?: number }): Promise<{
    alive: boolean;
    rttMs: number;
    ttl: number;
    method: string;
  }>;
  sendWolPacket(options: { mac: string; broadcast: string; port: number }): Promise<{
    sent: boolean;
    target: string;
  }>;
  dnsLookup(options: { hostname: string }): Promise<DNSLookupResult>;
  inspectSsl(options: { hostname: string; port: number }): Promise<SSLInspectResult>;
  saveTextFile(options: { filename: string; content: string; mimeType: string }): Promise<{
    saved: boolean;
    location: string;
  }>;
  addListener?(
    eventName: string,
    listenerFunc: (event: ScanProgressEvent) => void
  ): Promise<{ remove: () => Promise<void> }>;
}

interface CapacitorWindow {
  Capacitor?: {
    isNativePlatform?: () => boolean;
    getPlatform?: () => string;
    Plugins?: {
      SheldonNetwork?: NativePluginLike;
    };
    nativePromise?: <T>(pluginName: string, methodName: string, options?: unknown) => Promise<T>;
  };
}

function getCap() {
  return (window as unknown as CapacitorWindow).Capacitor;
}

export function isNativeAndroid(): boolean {
  const cap = getCap();
  if (!cap) return false;
  const isNative = cap.isNativePlatform?.() ?? false;
  const platform = cap.getPlatform?.() ?? '';
  return Boolean(isNative && platform === 'android');
}

export function getSheldonNetworkPlugin(): NativePluginLike | null {
  if (!isNativeAndroid()) return null;
  const cap = getCap();
  if (cap?.Plugins?.SheldonNetwork) return cap.Plugins.SheldonNetwork;
  if (cap?.nativePromise) {
    const np = cap.nativePromise;
    return {
      getNetworkTelemetry: () => np('SheldonNetwork', 'getNetworkTelemetry', {}),
      scanNetwork: (opts) => np('SheldonNetwork', 'scanNetwork', opts),
      stopScan: () => np('SheldonNetwork', 'stopScan', {}),
      scanPorts: (opts) => np('SheldonNetwork', 'scanPorts', opts),
      pingHost: (opts) => np('SheldonNetwork', 'pingHost', opts),
      sendWolPacket: (opts) => np('SheldonNetwork', 'sendWolPacket', opts),
      dnsLookup: (opts) => np('SheldonNetwork', 'dnsLookup', opts),
      inspectSsl: (opts) => np('SheldonNetwork', 'inspectSsl', opts),
      saveTextFile: (opts) => np('SheldonNetwork', 'saveTextFile', opts),
    };
  }
  return null;
}

export async function androidDnsLookupFull(hostname: string): Promise<DNSLookupResult> {
  const plugin = getSheldonNetworkPlugin();
  const base: DNSLookupResult = plugin
    ? await plugin.dnsLookup({ hostname })
    : {
        hostname,
        records: { A: [], AAAA: [], MX: [], TXT: [], NS: [], CNAME: [] },
      };

  // Enrich MX / NS / TXT / CNAME via Cloudflare DNS-over-HTTPS (no API key needed)
  const dohTypes = ['MX', 'NS', 'TXT', 'CNAME'] as const;
  await Promise.all(
    dohTypes.map(async (type) => {
      try {
        const res = await fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${type}`,
          { headers: { Accept: 'application/dns-json' } }
        );
        if (!res.ok) return;
        const json = (await res.json()) as { Answer?: Array<{ type: number; data: string }> };
        for (const ans of json.Answer ?? []) {
          if (type === 'MX' && ans.type === 15) {
            const parts = ans.data.trim().split(/\s+/);
            const prio = Number(parts[0]) || 0;
            const exchange = parts.slice(1).join(' ').replace(/\.$/, '');
            if (exchange) base.records.MX.push({ priority: prio, exchange });
          } else if (type === 'NS' && ans.type === 2) {
            base.records.NS.push(ans.data.replace(/\.$/, ''));
          } else if (type === 'TXT' && ans.type === 16) {
            base.records.TXT.push(ans.data.replace(/^"|"$/g, ''));
          } else if (type === 'CNAME' && ans.type === 5) {
            base.records.CNAME.push(ans.data.replace(/\.$/, ''));
          }
        }
      } catch {
        // Ignore offline/firewall DoH failures; native A/AAAA results still returned
      }
    })
  );

  return base;
}

export function parseCustomPorts(flags: string): number[] | undefined {
  const m = flags.match(/(?:^|\s)-p\s*([0-9,\-]+)/);
  if (!m) return undefined;
  const spec = m[1];
  if (spec === '-') {
    // Cap -p- on mobile to high-value TCP ports
    return undefined;
  }
  const set = new Set<number>();
  for (const part of spec.split(',')) {
    if (part.includes('-')) {
      const [a, b] = part.split('-').map(Number);
      if (Number.isInteger(a) && Number.isInteger(b) && a >= 1 && b >= a) {
        const end = Math.min(65535, b, a + 255);
        for (let p = a; p <= end; p++) set.add(p);
      }
    } else {
      const p = Number(part);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) set.add(p);
    }
    if (set.size >= 256) break;
  }
  return set.size > 0 ? Array.from(set).sort((a, b) => a - b) : undefined;
}
