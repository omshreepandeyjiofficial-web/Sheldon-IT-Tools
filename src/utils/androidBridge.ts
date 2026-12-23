import { Capacitor, registerPlugin } from '@capacitor/core';
import type { DNSLookupResult, DiscoveredHost, PortScanRow, SSLInspectResult, TelemetryData } from '../types';

export const APP_BUILD_VERSION = 'v1.5.0';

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

export interface SshOutputEvent {
  data: string;
}

export interface SshClosedEvent {
  reason: string;
}

export interface PluginListenerHandleLike {
  remove: () => Promise<void>;
}

export interface SheldonNetworkPluginInterface {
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
  sshConnect(options: {
    host: string;
    port: number;
    username: string;
    password?: string;
    privateKey?: string;
  }): Promise<{
    connected: boolean;
    fingerprint: string;
    host: string;
    username: string;
    port: number;
  }>;
  sshSend(options: { data: string }): Promise<{ sent: boolean }>;
  sshDisconnect(): Promise<{ disconnected: boolean }>;
  addListener(
    eventName: 'scanProgress',
    listenerFunc: (event: ScanProgressEvent) => void
  ): Promise<PluginListenerHandleLike>;
  addListener(
    eventName: 'sshOutput',
    listenerFunc: (event: SshOutputEvent) => void
  ): Promise<PluginListenerHandleLike>;
  addListener(
    eventName: 'sshClosed',
    listenerFunc: (event: SshClosedEvent) => void
  ): Promise<PluginListenerHandleLike>;
}

// Official Capacitor 7 plugin registration (replaces unreliable window.Capacitor.Plugins lookup)
export const SheldonNetwork = registerPlugin<SheldonNetworkPluginInterface>('SheldonNetwork');

export function isNativeAndroid(): boolean {
  try {
    return Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android';
  } catch {
    return false;
  }
}

export function getSheldonNetworkPlugin(): SheldonNetworkPluginInterface | null {
  if (!isNativeAndroid()) return null;
  return SheldonNetwork;
}

export function getAndroidRuntimeInfo(): {
  isNativeAndroid: boolean;
  platform: string;
  version: string;
  pluginAvailable: boolean;
} {
  let platform = 'web';
  let native = false;
  let pluginAvailable = false;
  try {
    platform = Capacitor.getPlatform();
    native = Capacitor.isNativePlatform();
    pluginAvailable = native && platform === 'android';
  } catch {
    // non-Capacitor browser
  }
  return {
    isNativeAndroid: native && platform === 'android',
    platform,
    version: APP_BUILD_VERSION,
    pluginAvailable,
  };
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
