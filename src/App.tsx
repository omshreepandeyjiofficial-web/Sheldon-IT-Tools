/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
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
import { DashboardView } from './components/DashboardView';
import { IPSweeperView } from './components/IPSweeperView';
import { NmapView } from './components/NmapView';
import { SnifferView } from './components/SnifferView';
import { PingMonitorView } from './components/PingMonitorView';
import { SSHDeployerView } from './components/SSHDeployerView';
import { ToolkitView } from './components/ToolkitView';
import { PackagesView } from './components/PackagesView';

const NAV_ITEMS: Array<{ id: ModuleId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'ip-sweeper', label: 'IP & ARP Sweeper', icon: Radar },
  { id: 'nmap', label: 'Nmap Scanner', icon: Shield },
  { id: 'sniffer', label: 'Packet Sniffer', icon: Network },
  { id: 'ping-monitor', label: 'Ping Monitor', icon: Activity },
  { id: 'ssh-deployer', label: 'SSH & ROS 2', icon: Terminal },
  { id: 'toolkit', label: 'Admin Toolkit', icon: Wrench },
  { id: 'packages', label: 'Desktop ZIP & CI', icon: Package },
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
  const [downloadNotice, setDownloadNotice] = useState('');

  useEffect(() => {
    let active = true;
    const loadTelemetry = async () => {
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

  const handleScanState = useCallback((isRunning: boolean, label: string) => {
    setScanActive(isRunning);
    setScanLabel(label);
  }, []);

  const handleDownloadBundle = async () => {
    setDownloadNotice('Preparing ZIP...');
    try {
      const res = await fetch('/api/download-desktop-bundle');
      if (!res.ok) throw new Error('Download failed');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'SheldonITTools-Complete-Bundle.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setDownloadNotice('Downloaded');
      window.setTimeout(() => setDownloadNotice(''), 2200);
    } catch {
      setDownloadNotice('Download failed');
      window.setTimeout(() => setDownloadNotice(''), 2500);
    }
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

        <div className="px-4 py-3 border-t border-[#1a2531] text-xs text-[#7c92a8] flex items-center justify-between">
          <span>Worker State</span>
          <span className={`font-mono ${scanActive ? 'text-[#f59e0b]' : 'text-[#10d9a3]'}`}>
            {scanLabel}
          </span>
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

          <button
            type="button"
            onClick={handleDownloadBundle}
            className="inline-flex items-center gap-2 rounded-md border border-[#234d42] bg-[#102624] px-3.5 py-1.5 text-xs font-semibold text-[#10d9a3] hover:bg-[#10d9a3] hover:text-[#061310] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            {downloadNotice || 'Download Desktop ZIP'}
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1400px] w-full mx-auto">
          {activeModule === 'dashboard' && (
            <DashboardView
              telemetry={telemetry}
              discoveredCount={discoveredHosts.length}
              onNavigate={navigate}
              onDownloadBundle={handleDownloadBundle}
            />
          )}
          {activeModule === 'ip-sweeper' && (
            <IPSweeperView
              hosts={discoveredHosts}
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
          {activeModule === 'packages' && (
            <PackagesView onDownloadBundle={handleDownloadBundle} />
          )}
        </main>
      </div>
    </div>
  );
}
