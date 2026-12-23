import { ArrowRight, Download } from 'lucide-react';
import type { ModuleId, TelemetryData } from '../types';
import { formatBytes, formatUptime } from '../utils/network';
import { MatrixHeaderStrip, RadarCanvas } from './CyberAnimations';

interface DashboardViewProps {
  telemetry: TelemetryData | null;
  discoveredCount: number;
  onNavigate: (id: ModuleId) => void;
  onExportScanData: (fmt: 'csv' | 'json' | 'html') => void;
}

const MODULES: Array<{ id: ModuleId; title: string; summary: string; detail: string }> = [
  {
    id: 'ip-sweeper',
    title: 'IP & ARP Sweeper',
    summary: 'Start-to-end IP range and CIDR discovery',
    detail: 'OUI vendor lookup · CSV, JSON, HTML export',
  },
  {
    id: 'nmap',
    title: 'Nmap Port Scanner',
    summary: 'Service detection and custom script flags',
    detail: 'Copyable CLI · CSV, HTML, XML reports',
  },
  {
    id: 'sniffer',
    title: 'Packet Sniffer',
    summary: 'Real .pcap parser, protocol tree, and hex dump',
    detail: 'Open & save standard libpcap files',
  },
  {
    id: 'ping-monitor',
    title: 'Ping Graph Monitor',
    summary: 'Live round-trip latency and packet loss chart',
    detail: 'Real server RTT probe or lab target trace',
  },
  {
    id: 'ssh-deployer',
    title: 'SSH & ROS 2 Deployer',
    summary: 'Saved host profiles, terminal, and APT scripts',
    detail: 'ROS 2 Humble/Jazzy · Air-gapped .deb bundler',
  },
  {
    id: 'toolkit',
    title: 'IT Admin Toolkit',
    summary: 'Live SSL inspector, DNS records, and subnet math',
    detail: 'Wake-on-LAN builder · Password & hash lab',
  },
];

export function DashboardView({ telemetry, discoveredCount, onNavigate, onExportScanData }: DashboardViewProps) {
  const cpuLoadPct = telemetry
    ? Math.min(100, Math.round((telemetry.loadAvg[0] / Math.max(1, telemetry.cpuCount)) * 100))
    : 0;

  return (
    <div className="space-y-6">
      {/* Subtle Matrix Header Banner */}
      <section className="relative overflow-hidden rounded-lg border border-[#1d2936] bg-[#0c1118] px-6 py-7">
        <MatrixHeaderStrip />
        <div className="relative z-10 flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1.5 max-w-2xl">
            <h1 className="text-2xl font-semibold tracking-tight text-[#eef4fb] [text-wrap:balance]">
              Unified Network &amp; Systems Administration
            </h1>
            <p className="text-sm text-[#8fa3b8] leading-relaxed">
              Sweep IP ranges, inspect live TLS certificates and DNS records, dissect real .pcap captures,
              and generate ROS 2 or offline Linux deployment scripts from one console.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {discoveredCount > 0 ? (
              (['csv', 'json', 'html'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => onExportScanData(fmt)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#234d42] bg-[#102624] px-3.5 py-2 text-xs font-semibold uppercase text-[#10d9a3] hover:bg-[#10d9a3] hover:text-[#061310] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export {fmt}
                </button>
              ))
            ) : (
              <button
                type="button"
                onClick={() => onNavigate('ip-sweeper')}
                className="inline-flex items-center gap-2 rounded-md bg-[#10d9a3] px-4 py-2 text-sm font-semibold text-[#061310] hover:bg-[#23ecb6] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Start IP Sweep
                <ArrowRight className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Top Row: Animated Radar + Live Server Telemetry */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <section className="lg:col-span-5 rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 flex flex-col">
          <div className="flex items-baseline justify-between mb-3">
            <h2 className="text-sm font-semibold text-[#dce6f2]">Local Sweep Radar</h2>
            <span className="text-xs font-mono text-[#7c92a8] tabular-nums">
              {discoveredCount} cached hosts
            </span>
          </div>
          <div className="flex-1 flex items-center justify-center">
            <RadarCanvas active blipsCount={Math.max(4, Math.min(12, discoveredCount || 6))} />
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-[#7c92a8] border-t border-[#1a2531] pt-3">
            <span className="font-mono">{telemetry?.localIp ?? '127.0.0.1'}</span>
            <button
              type="button"
              onClick={() => onNavigate('ip-sweeper')}
              className="text-[#10d9a3] hover:text-[#3df0be] font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open IP Sweeper
            </button>
          </div>
        </section>

        <section className="lg:col-span-7 rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-baseline justify-between mb-4">
              <h2 className="text-sm font-semibold text-[#dce6f2]">Host System Telemetry</h2>
              <span className="text-xs text-[#7c92a8] font-mono tabular-nums">
                {telemetry ? `Uptime ${formatUptime(telemetry.uptimeSeconds)}` : 'Loading...'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-5 border-b border-[#1a2531] pb-4">
              <div>
                <div className="text-xs text-[#7c92a8]">Hostname</div>
                <div className="mt-1 text-sm font-mono font-medium text-[#eef4fb] truncate">
                  {telemetry?.hostname ?? '—'}
                </div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Platform</div>
                <div className="mt-1 text-sm font-mono font-medium text-[#eef4fb] truncate">
                  {telemetry ? `${telemetry.platform}` : '—'}
                </div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Runtime</div>
                <div className="mt-1 text-sm font-mono font-medium text-[#eef4fb] truncate tabular-nums">
                  {telemetry
                    ? telemetry.nodeVersion === 'Native'
                      ? `${telemetry.transport || 'Connected'} · ${telemetry.cpuCount} cores`
                      : `Node ${telemetry.nodeVersion} · ${telemetry.cpuCount} vCPU`
                    : '—'}
                </div>
              </div>
            </div>

            <div className="space-y-4">
              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-[#8fa3b8]">CPU Load (1m avg)</span>
                  <span className="font-mono text-[#dce6f2] tabular-nums">
                    {telemetry ? `${telemetry.loadAvg[0].toFixed(2)} (${cpuLoadPct}%)` : '—'}
                  </span>
                </div>
                <div className="h-2 w-full rounded bg-[#18222e] overflow-hidden">
                  <div
                    className="h-full bg-[#10d9a3] transition-transform duration-300 origin-left"
                    style={{ transform: `scaleX(${Math.max(0.02, cpuLoadPct / 100)})` }}
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-[#8fa3b8]">Memory Usage</span>
                  <span className="font-mono text-[#dce6f2] tabular-nums">
                    {telemetry
                      ? `${formatBytes(telemetry.memoryUsedBytes)} / ${formatBytes(telemetry.memoryTotalBytes)} (${telemetry.memoryPercent}%)`
                      : '—'}
                  </span>
                </div>
                <div className="h-2 w-full rounded bg-[#18222e] overflow-hidden">
                  <div
                    className="h-full bg-[#38bdf8] transition-transform duration-300 origin-left"
                    style={{ transform: `scaleX(${Math.max(0.02, (telemetry?.memoryPercent ?? 0) / 100)})` }}
                  />
                </div>
              </div>
            </div>
          </div>

          <div className="mt-5 pt-3 border-t border-[#1a2531]">
            <div className="text-xs text-[#7c92a8] mb-2">
              {telemetry?.gateway
                ? `Detected Network Interfaces · Gateway ${telemetry.gateway}`
                : 'Detected IPv4 Interfaces'}
            </div>
            <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs font-mono text-[#c5d4e3]">
              {(telemetry?.interfaces ?? []).filter((i) => !i.internal).slice(0, 4).map((iface) => (
                <span key={`${iface.name}-${iface.address}`}>
                  {iface.name}: <span className="text-[#10d9a3]">{iface.address}</span>
                </span>
              ))}
              {telemetry?.wifiSsid && (
                <span>
                  Wi-Fi: <span className="text-[#38bdf8]">{telemetry.wifiSsid}</span>
                  {telemetry.wifiLinkMbps ? ` (${telemetry.wifiLinkMbps} Mbps)` : ''}
                </span>
              )}
              {(!telemetry || telemetry.interfaces.filter((i) => !i.internal).length === 0) && (
                <span className="text-[#7c92a8]">Detecting interfaces...</span>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Module Launcher Grid */}
      <section>
        <div className="flex items-baseline justify-between mb-3">
          <h2 className="text-sm font-semibold text-[#dce6f2]">Workbench Modules</h2>
          <span className="text-xs text-[#7c92a8]">Select a tool to launch</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {MODULES.map((mod) => (
            <button
              key={mod.id}
              type="button"
              onClick={() => onNavigate(mod.id)}
              className="group text-left rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 hover:border-[#2a4a46] hover:bg-[#121a24] transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-base font-semibold text-[#eef4fb] group-hover:text-[#10d9a3] transition-colors">
                  {mod.title}
                </h3>
                <ArrowRight className="w-4 h-4 text-[#5f7489] group-hover:text-[#10d9a3] group-hover:translate-x-0.5 transition-all shrink-0" />
              </div>
              <p className="mt-1.5 text-sm text-[#8fa3b8]">{mod.summary}</p>
              <div className="mt-3 text-xs text-[#6f859b]">{mod.detail}</div>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}
