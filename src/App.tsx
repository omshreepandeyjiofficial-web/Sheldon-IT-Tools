/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ChevronDown,
  Download,
  LayoutDashboard,
  Menu,
  Network,
  Package,
  Radar,
  Shield,
  Terminal,
  Wrench,
  X,
} from 'lucide-react';
import type { DiscoveredHost, ModuleId, TelemetryData } from './types';
import { csvCell, downloadTextFile, escapeHtml } from './utils/network';
import { getAndroidRuntimeInfo, getSheldonNetworkPlugin } from './utils/androidBridge';
import { DashboardView } from './components/DashboardView';
import { IPSweeperView } from './components/IPSweeperView';
import { NmapView } from './components/NmapView';
import { SnifferView } from './components/SnifferView';
import { PingMonitorView } from './components/PingMonitorView';
import { SSHDeployerView } from './components/SSHDeployerView';
import { ToolkitView } from './components/ToolkitView';
import { PackagesView } from './components/PackagesView';
import { PWAInstallButton } from './components/PWAInstallButton';

const NAV_ITEMS: Array<{ id: ModuleId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'ip-sweeper', label: 'IP & ARP Sweeper', icon: Radar },
  { id: 'nmap', label: 'Nmap Scanner', icon: Shield },
  { id: 'sniffer', label: 'Packet Sniffer', icon: Network },
  { id: 'ping-monitor', label: 'Ping Monitor', icon: Activity },
  { id: 'ssh-deployer', label: 'SSH & ROS 2', icon: Terminal },
  { id: 'toolkit', label: 'Admin Toolkit', icon: Wrench },
  { id: 'packages', label: 'Installers', icon: Package },
];

export default function App() {
  const [activeModule, setActiveModule] = useState<ModuleId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [telemetry, setTelemetry] = useState<TelemetryData | null>(null);
  const [discoveredHosts, setDiscoveredHosts] = useState<DiscoveredHost[]>([]);
  const [nmapTarget, setNmapTarget] = useState('');
  const [pingTarget, setPingTarget] = useState('');
  const [sshHost, setSshHost] = useState('');
  const [wolMac, setWolMac] = useState('');
  const [scanActive, setScanActive] = useState(false);
  const [scanLabel, setScanLabel] = useState('Ready');
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [exportNotice, setExportNotice] = useState('');
  const exportMenuRef = useRef<HTMLDivElement | null>(null);
  const runtimeInfo = getAndroidRuntimeInfo();

  useEffect(() => {
    let active = true;
    const loadTelemetry = async () => {
      const nativePlugin = getSheldonNetworkPlugin();
      if (nativePlugin) {
        try {
          const data = await nativePlugin.getNetworkTelemetry();
          if (active) setTelemetry(data);
        } catch {
          // ignore transient native bridge errors
        }
        return;
      }
      try {
        const res = await fetch('/api/telemetry', { cache: 'no-store' });
        if (!res.ok) return;
        const data = (await res.json()) as TelemetryData;
        if (active) setTelemetry(data);
      } catch {
        // ignore transient network errors
      }
    };
    void loadTelemetry();
    const id = window.setInterval(() => {
      void loadTelemetry();
    }, 3000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, []);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const handleScanState = useCallback((isRunning: boolean, label: string) => {
    setScanActive(isRunning);
    setScanLabel(label);
  }, []);

  const handleExportScanData = (fmt: 'csv' | 'json' | 'html') => {
    setExportMenuOpen(false);
    if (discoveredHosts.length === 0) {
      setExportNotice('Run an IP sweep first');
      window.setTimeout(() => setExportNotice(''), 2200);
      setActiveModule('ip-sweeper');
      return;
    }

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
      const lines = discoveredHosts.map((h) => {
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
      downloadTextFile('sheldon_scanned_data.csv', [header, ...lines].join('\n'), 'text/csv;charset=utf-8');
    } else if (fmt === 'json') {
      downloadTextFile('sheldon_scanned_data.json', JSON.stringify(discoveredHosts, null, 2), 'application/json;charset=utf-8');
    } else {
      const rowsHtml = discoveredHosts
        .map((h) => {
          const bannerText = h.banners
            ? Object.entries(h.banners)
                .map(([p, b]) => `${p}:${b}`)
                .join('; ')
            : '';
          return `<tr><td>${escapeHtml(h.ip)}</td><td>${escapeHtml((h.ipv6 ?? []).join(', '))}</td><td>${escapeHtml(h.deviceType)}</td><td>${escapeHtml(h.mac)}</td><td>${escapeHtml(h.vendor)}</td><td>${escapeHtml(h.hostname)}</td><td>${escapeHtml(h.netbiosName ?? '')}</td><td>${escapeHtml(h.osHint ?? '')}</td><td>${h.ttl ?? ''}</td><td>${escapeHtml(h.ifaceName ?? '')}</td><td>${escapeHtml((h.openPortsHint ?? []).join(', '))}</td><td>${escapeHtml(bannerText)}</td><td>${h.rttMs} ms</td><td>${escapeHtml(h.discoveryMethods.join('+'))}</td><td>${escapeHtml(h.firstSeen)}</td></tr>`;
        })
        .join('');
      const doc = `<!doctype html><html><head><meta charset="utf-8"><title>Scanned Data Report</title><style>body{background:#090d12;color:#dce6f2;font-family:monospace;padding:24px;}h1{color:#10d9a3;}table{border-collapse:collapse;width:100%;font-size:12px;}th,td{border:1px solid #1d2936;padding:6px 8px;text-align:left;}th{background:#101720;color:#8fa3b8;}</style></head><body><h1>Sheldon IT Tools — Scanned Data Report</h1><table><thead><tr><th>IP</th><th>IPv6</th><th>Type</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>NetBIOS</th><th>OS</th><th>TTL</th><th>Interface</th><th>Open Ports</th><th>Banners</th><th>RTT</th><th>Discovery</th><th>First Seen</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
      downloadTextFile('sheldon_scanned_data.html', doc, 'text/html;charset=utf-8');
    }

    setExportNotice(`Exported ${fmt.toUpperCase()}`);
    window.setTimeout(() => setExportNotice(''), 2000);
  };

  const navigate = (id: ModuleId) => {
    setActiveModule(id);
    setMobileMenuOpen(false);
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeModule) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#090d12] text-[#dce6f2] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col w-60 shrink-0 border-r border-[#1a2531] bg-[#0c1118]">
        <div className="h-14 px-5 flex items-center border-b border-[#1a2531]">
          <span className="text-base font-bold tracking-tight text-[#eef4fb] whitespace-nowrap">
            Sheldon IT Tools
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeModule === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-[#122a28] text-[#10d9a3]'
                    : 'text-[#8fa3b8] hover:bg-[#131c26] hover:text-[#dce6f2]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-4 py-3 border-t border-[#1a2531] text-xs text-[#7c92a8] space-y-1">
          <div className="flex items-center justify-between">
            <span>Worker State</span>
            <span className={`font-mono ${scanActive ? 'text-[#f59e0b]' : 'text-[#10d9a3]'}`}>
              {scanLabel}
            </span>
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span>{runtimeInfo.isNativeAndroid ? 'Android Native' : 'Web Preview'}</span>
            <span className="text-[#c5d4e3]">{runtimeInfo.version}</span>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-[#0c1118] border-r border-[#1a2531] flex flex-col">
            <div className="h-14 px-4 flex items-center justify-between border-b border-[#1a2531]">
              <span className="text-base font-bold text-[#eef4fb]">Sheldon IT Tools</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-[#8fa3b8] hover:text-white cursor-pointer"
                aria-label="Close navigation"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeModule === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-[#122a28] text-[#10d9a3]'
                        : 'text-[#8fa3b8] hover:bg-[#131c26] hover:text-[#dce6f2]'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="px-4 py-3 border-t border-[#1a2531] text-[11px] font-mono text-[#7c92a8] flex items-center justify-between">
              <span>{runtimeInfo.isNativeAndroid ? 'Android Native' : 'Web Preview'}</span>
              <span className="text-[#10d9a3]">{runtimeInfo.version}</span>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 sticky top-0 z-30 border-b border-[#1a2531] bg-[#090d12]/95 backdrop-blur px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-[#1d2936] text-[#c5d4e3] hover:text-white cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-sm font-medium text-[#dce6f2] truncate">
              <span className="text-[#7c92a8] hidden sm:inline">Sheldon IT Tools / </span>
              <span>{currentNav.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <PWAInstallButton />
            <div className="relative shrink-0" ref={exportMenuRef}>
            <button
              type="button"
              onClick={() => setExportMenuOpen((v) => !v)}
              className="inline-flex items-center gap-2 rounded-md border border-[#234d42] bg-[#102624] px-3.5 py-1.5 text-xs font-semibold text-[#10d9a3] hover:bg-[#10d9a3] hover:text-[#061310] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              {exportNotice || 'Export Scan Data'}
              <ChevronDown className="w-3.5 h-3.5" />
            </button>

            {exportMenuOpen && (
              <div className="absolute right-0 mt-1.5 w-48 rounded-md border border-[#1d2936] bg-[#0f151d] py-1 shadow-lg z-40">
                <div className="px-3 py-1.5 text-[11px] text-[#7c92a8] border-b border-[#1a2531] tabular-nums">
                  {discoveredHosts.length} scanned host{discoveredHosts.length === 1 ? '' : 's'}
                </div>
                {(['csv', 'json', 'html'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => handleExportScanData(fmt)}
                    className="w-full text-left px-3 py-2 text-xs text-[#dce6f2] hover:bg-[#142525] hover:text-[#10d9a3] transition-colors cursor-pointer"
                  >
                    Export as {fmt.toUpperCase()}
                  </button>
                ))}
              </div>
            )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1400px] w-full mx-auto">
          {activeModule === 'dashboard' && (
            <DashboardView
              telemetry={telemetry}
              discoveredCount={discoveredHosts.length}
              onNavigate={navigate}
              onExportScanData={handleExportScanData}
            />
          )}
          {activeModule === 'ip-sweeper' && (
            <IPSweeperView
              hosts={discoveredHosts}
              telemetry={telemetry}
              onHostsChange={setDiscoveredHosts}
              onScanStateChange={handleScanState}
              onJumpNmap={(ip) => {
                setNmapTarget(ip);
                setActiveModule('nmap');
              }}
              onJumpPing={(ip) => {
                setPingTarget(ip);
                setActiveModule('ping-monitor');
              }}
              onJumpSsh={(ip) => {
                setSshHost(ip);
                setActiveModule('ssh-deployer');
              }}
              onJumpWol={(mac) => {
                setWolMac(mac);
                setActiveModule('toolkit');
              }}
            />
          )}
          {activeModule === 'nmap' && (
            <NmapView
              initialTarget={nmapTarget}
              knownHosts={discoveredHosts}
              onScanStateChange={handleScanState}
            />
          )}
          {activeModule === 'sniffer' && (
            <SnifferView onScanStateChange={handleScanState} />
          )}
          {activeModule === 'ping-monitor' && (
            <PingMonitorView initialTarget={pingTarget} />
          )}
          {activeModule === 'ssh-deployer' && (
            <SSHDeployerView initialHost={sshHost} />
          )}
          {activeModule === 'toolkit' && <ToolkitView initialMac={wolMac} />}
          {activeModule === 'packages' && <PackagesView />}
        </main>
      </div>
    </div>
  );
}
