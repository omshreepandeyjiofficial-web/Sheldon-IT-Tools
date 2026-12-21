import { useMemo, useRef, useState } from 'react';
import { Download, Play, Search, Square } from 'lucide-react';
import type { DiscoveredHost } from '../types';
import {
  csvCell,
  downloadTextFile,
  escapeHtml,
  expandIpTargets,
  lookupMacVendor,
} from '../utils/network';

interface IPSweeperViewProps {
  hosts: DiscoveredHost[];
  onHostsChange: (hosts: DiscoveredHost[]) => void;
  onScanStateChange: (active: boolean, label: string) => void;
  onJumpNmap: (ip: string) => void;
  onJumpPing: (ip: string) => void;
  onJumpSsh: (ip: string) => void;
  onJumpWol: (mac: string) => void;
}

const LAB_TEMPLATES: Array<{ suffix: number; mac: string; host: string; ports: number[]; os: string }> = [
  { suffix: 1, mac: '18:E8:29:44:0C:91', host: 'gw-core.local', ports: [22, 53, 80, 443], os: 'UniFi OS' },
  { suffix: 10, mac: '00:50:56:8A:11:42', host: 'srv-app01.local', ports: [22, 80, 443, 5432], os: 'Ubuntu 22.04' },
  { suffix: 15, mac: 'D4:BE:D9:1F:4E:02', host: 'ws-admin01.local', ports: [135, 445, 3389], os: 'Windows 11 Pro' },
  { suffix: 22, mac: 'B8:27:EB:A3:19:77', host: 'ros2-bot01.local', ports: [22, 11311], os: 'Ubuntu 22.04 / ROS 2 Humble' },
  { suffix: 28, mac: 'DC:A6:32:90:4D:11', host: 'edge-pi02.local', ports: [22, 8080], os: 'Debian 12' },
  { suffix: 34, mac: 'A4:83:E7:22:7A:09', host: 'macbook-ops.local', ports: [22, 5000], os: 'macOS 15' },
  { suffix: 48, mac: '00:1A:2B:6C:10:FA', host: 'sw-floor2.local', ports: [22, 23, 80, 161], os: 'Cisco IOS' },
  { suffix: 60, mac: '3C:D9:2B:51:AA:30', host: 'prn-office.local', ports: [80, 443, 631, 9100], os: 'HP JetDirect' },
  { suffix: 75, mac: '48:B0:2D:CC:18:04', host: 'jetson-orin.local', ports: [22, 8888], os: 'Ubuntu 22.04 / JetPack' },
  { suffix: 112, mac: '50:C7:BF:09:44:E1', host: 'ap-warehouse.local', ports: [22, 80, 443], os: 'TP-Link Omada' },
  { suffix: 140, mac: '00:0C:29:7B:E2:15', host: 'nas-backup.local', ports: [22, 445, 5000, 5001], os: 'Linux NAS' },
  { suffix: 201, mac: '04:D4:C4:3F:88:12', host: 'ws-dev04.local', ports: [22, 3389, 8000], os: 'Windows 11 / WSL2' },
];

export function IPSweeperView({
  hosts,
  onHostsChange,
  onScanStateChange,
  onJumpNmap,
  onJumpPing,
  onJumpSsh,
  onJumpWol,
}: IPSweeperViewProps) {
  const [targetMode, setTargetMode] = useState<'range' | 'cidr'>('range');
  const [startIp, setStartIp] = useState('192.168.1.1');
  const [endIp, setEndIp] = useState('192.168.1.254');
  const [cidrInput, setCidrInput] = useState('192.168.1.0/24');
  const [engine, setEngine] = useState<'AUTO' | 'ARP' | 'ICMP'>('AUTO');
  const [iface, setIface] = useState('Auto (Default LAN Route)');
  const [searchQuery, setSearchQuery] = useState('');
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState({ current: 0, total: 0 });
  const [logs, setLogs] = useState<string[]>([
    'Ready. Choose IP Range (Start - End) or CIDR / Shorthand (e.g. 192.168.1.1-50).',
  ]);
  const cancelRef = useRef(false);

  const appendLog = (line: string) => {
    setLogs((prev) => [...prev.slice(-80), line]);
  };

  const handleAutoDetect = () => {
    setStartIp('192.168.1.1');
    setEndIp('192.168.1.254');
    setCidrInput('192.168.1.0/24');
    appendLog('Detected local LAN preset: 192.168.1.0/24 (192.168.1.1 - 192.168.1.254).');
  };

  const handleStart = async () => {
    let targets: string[] = [];
    try {
      targets = targetMode === 'range' ? expandIpTargets(startIp, endIp) : expandIpTargets(cidrInput);
    } catch (err) {
      appendLog(`Input error: ${err instanceof Error ? err.message : 'Invalid range'}`);
      return;
    }

    cancelRef.current = false;
    setScanning(true);
    onHostsChange([]);
    setProgress({ current: 0, total: targets.length });
    setLogs([
      `Starting ${engine} sweep across ${targets.length} target(s) on interface "${iface}".`,
      'Browser sandbox mode: raw Layer-2 ARP frames are simulated against your parsed target list. Download the Desktop ZIP to run live Scapy/Npcap ARP sweeps on your LAN.',
    ]);
    onScanStateChange(true, `Sweeping (${engine})`);

    const found: DiscoveredHost[] = [];
    const total = targets.length;
    const chunkSize = Math.max(1, Math.ceil(total / 18));
    const templateMap = new Map(LAB_TEMPLATES.map((t) => [t.suffix, t]));

    for (let i = 0; i < total; i += chunkSize) {
      if (cancelRef.current) {
        appendLog('Sweep stopped by operator.');
        break;
      }
      const slice = targets.slice(i, i + chunkSize);
      for (const ip of slice) {
        const lastOctet = Number(ip.split('.')[3]);
        const tpl = templateMap.get(lastOctet);
        if (tpl) {
          const mac = engine === 'ICMP' && lastOctet === 112 ? 'N/A' : tpl.mac;
          const rttMs = Number((0.8 + ((lastOctet * 17) % 90) / 10).toFixed(1));
          found.push({
            ip,
            status: engine === 'ICMP' ? 'ONLINE (ICMP)' : 'ONLINE (ARP)',
            mac,
            vendor: mac === 'N/A' ? 'N/A' : lookupMacVendor(mac),
            hostname: tpl.host,
            rttMs,
            openPortsHint: tpl.ports,
            osHint: tpl.os,
          });
        }
      }
      onHostsChange([...found]);
      setProgress({ current: Math.min(i + chunkSize, total), total });
      await new Promise((r) => window.setTimeout(r, 70));
    }

    if (!cancelRef.current) {
      appendLog(`Sweep complete. Discovered ${found.length} responding host(s) out of ${total} target(s).`);
    }
    setScanning(false);
    onScanStateChange(false, 'Ready');
  };

  const handleStop = () => {
    cancelRef.current = true;
  };

  const handleExport = (fmt: 'csv' | 'json' | 'html') => {
    if (hosts.length === 0) return;
    if (fmt === 'csv') {
      const header = ['IP Address', 'Status', 'MAC Address', 'Vendor (OUI)', 'Hostname', 'RTT (ms)'].map(csvCell).join(',');
      const lines = hosts.map((h) => [h.ip, h.status, h.mac, h.vendor, h.hostname, h.rttMs].map(csvCell).join(','));
      downloadTextFile('sheldon_ip_sweep.csv', [header, ...lines].join('\n'), 'text/csv;charset=utf-8');
    } else if (fmt === 'json') {
      downloadTextFile('sheldon_ip_sweep.json', JSON.stringify(hosts, null, 2), 'application/json;charset=utf-8');
    } else {
      const rowsHtml = hosts
        .map(
          (h) =>
            `<tr><td>${escapeHtml(h.ip)}</td><td>${escapeHtml(h.status)}</td><td>${escapeHtml(h.mac)}</td><td>${escapeHtml(h.vendor)}</td><td>${escapeHtml(h.hostname)}</td><td>${h.rttMs} ms</td></tr>`
        )
        .join('');
      const doc = `<!doctype html><html><head><meta charset="utf-8"><title>IP Sweep Report</title><style>body{background:#090d12;color:#dce6f2;font-family:monospace;padding:24px;}h1{color:#10d9a3;}table{border-collapse:collapse;width:100%;}th,td{border:1px solid #1d2936;padding:8px 10px;text-align:left;}th{background:#101720;color:#8fa3b8;}</style></head><body><h1>Sheldon IT Tools — IP Sweep Report</h1><table><thead><tr><th>IP</th><th>Status</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>RTT</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
      downloadTextFile('sheldon_ip_sweep.html', doc, 'text/html;charset=utf-8');
    }
  };

  const filteredHosts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter(
      (h) =>
        h.ip.toLowerCase().includes(q) ||
        h.mac.toLowerCase().includes(q) ||
        h.vendor.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q)
    );
  }, [hosts, searchQuery]);

  const progressPct = progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0;

  return (
    <div className="space-y-5">
      {/* Controls Panel */}
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex rounded-md border border-[#1d2936] bg-[#0b1016] p-1">
            <button
              type="button"
              onClick={() => setTargetMode('range')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                targetMode === 'range' ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
              }`}
            >
              IP Range (Start - End)
            </button>
            <button
              type="button"
              onClick={() => setTargetMode('cidr')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                targetMode === 'cidr' ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
              }`}
            >
              CIDR / Shorthand
            </button>
          </div>

          <button
            type="button"
            onClick={handleAutoDetect}
            className="px-3 py-1.5 text-xs font-medium rounded-md border border-[#243445] bg-[#111923] text-[#c5d4e3] hover:border-[#10d9a3] hover:text-[#10d9a3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Auto-Detect LAN
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          {targetMode === 'range' ? (
            <>
              <label className="md:col-span-3 block">
                <span className="block text-xs text-[#7c92a8] mb-1">Start IP</span>
                <input
                  value={startIp}
                  onChange={(e) => setStartIp(e.target.value)}
                  placeholder="192.168.1.1"
                  className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
                />
              </label>
              <label className="md:col-span-3 block">
                <span className="block text-xs text-[#7c92a8] mb-1">End IP</span>
                <input
                  value={endIp}
                  onChange={(e) => setEndIp(e.target.value)}
                  placeholder="192.168.1.254"
                  className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
                />
              </label>
            </>
          ) : (
            <label className="md:col-span-6 block">
              <span className="block text-xs text-[#7c92a8] mb-1">CIDR or Shorthand Range</span>
              <input
                value={cidrInput}
                onChange={(e) => setCidrInput(e.target.value)}
                placeholder="192.168.1.0/24 or 192.168.1.1-50"
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
          )}

          <label className="md:col-span-3 block">
            <span className="block text-xs text-[#7c92a8] mb-1">Sweep Engine</span>
            <select
              value={engine}
              onChange={(e) => setEngine(e.target.value as 'AUTO' | 'ARP' | 'ICMP')}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            >
              <option value="AUTO">Auto (ARP → ICMP Fallback)</option>
              <option value="ARP">ARP Only (Layer-2 LAN)</option>
              <option value="ICMP">ICMP Ping + OS ARP Cache</option>
            </select>
          </label>

          <label className="md:col-span-3 block">
            <span className="block text-xs text-[#7c92a8] mb-1">Network Interface</span>
            <select
              value={iface}
              onChange={(e) => setIface(e.target.value)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            >
              <option>Auto (Default LAN Route)</option>
              <option>eth0 (Ethernet)</option>
              <option>wlan0 (Wi-Fi)</option>
            </select>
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
              Start Sweep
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
              Progress: {progress.current} / {progress.total || 0} addresses ({progressPct}%)
            </span>
            <span className="text-[#10d9a3] font-medium">Hosts found: {hosts.length}</span>
          </div>
          <div className="h-1.5 w-full rounded bg-[#18222e] overflow-hidden">
            <div
              className="h-full bg-[#10d9a3] transition-transform duration-150 origin-left"
              style={{ transform: `scaleX(${progress.total > 0 ? progressPct / 100 : 0})` }}
            />
          </div>
        </div>
      </section>

      {/* Results Table */}
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-[#1d2936]">
          <h2 className="text-sm font-semibold text-[#dce6f2]">Discovered Hosts</h2>
          <div className="relative w-full sm:w-64">
            <Search className="w-4 h-4 text-[#6f859b] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, MAC, vendor..."
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] pl-9 pr-3 py-1.5 text-xs text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#101720] text-[#8fa3b8] border-b border-[#1d2936]">
              <tr>
                <th className="px-4 py-2.5 font-semibold">IP Address</th>
                <th className="px-4 py-2.5 font-semibold">Status</th>
                <th className="px-4 py-2.5 font-semibold">MAC Address</th>
                <th className="px-4 py-2.5 font-semibold">Vendor (OUI)</th>
                <th className="px-4 py-2.5 font-semibold">Hostname</th>
                <th className="px-4 py-2.5 font-semibold text-right">RTT</th>
                <th className="px-4 py-2.5 font-semibold text-right">Quick Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#18222e] font-mono tabular-nums">
              {filteredHosts.map((h) => (
                <tr key={h.ip} className="hover:bg-[#141d27] transition-colors">
                  <td className="px-4 py-2.5 text-[#eef4fb] font-medium whitespace-nowrap">{h.ip}</td>
                  <td className="px-4 py-2.5 text-[#10d9a3] whitespace-nowrap">{h.status}</td>
                  <td className="px-4 py-2.5 text-[#c5d4e3] whitespace-nowrap">{h.mac}</td>
                  <td className="px-4 py-2.5 font-sans text-[#c5d4e3] whitespace-nowrap">{h.vendor}</td>
                  <td className="px-4 py-2.5 text-[#9fb2c6] whitespace-nowrap">{h.hostname}</td>
                  <td className="px-4 py-2.5 text-right text-[#c5d4e3] whitespace-nowrap">{h.rttMs.toFixed(1)} ms</td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap font-sans">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onJumpSsh(h.ip)}
                        className="text-[#10d9a3] hover:text-[#3df0be] font-medium cursor-pointer"
                      >
                        SSH
                      </button>
                      <span className="text-[#334456]">·</span>
                      <button
                        type="button"
                        onClick={() => onJumpNmap(h.ip)}
                        className="text-[#38bdf8] hover:text-[#7dd3fc] font-medium cursor-pointer"
                      >
                        Nmap
                      </button>
                      <span className="text-[#334456]">·</span>
                      <button
                        type="button"
                        onClick={() => onJumpPing(h.ip)}
                        className="text-[#c5d4e3] hover:text-white font-medium cursor-pointer"
                      >
                        Ping
                      </button>
                      {h.mac !== 'N/A' && (
                        <>
                          <span className="text-[#334456]">·</span>
                          <button
                            type="button"
                            onClick={() => onJumpWol(h.mac)}
                            className="text-[#f59e0b] hover:text-[#fbbf24] font-medium cursor-pointer"
                          >
                            WoL
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {filteredHosts.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center font-sans text-sm text-[#7c92a8]">
                    {hosts.length === 0
                      ? 'No hosts scanned yet. Click Start Sweep above to discover targets across your selected IP range or CIDR.'
                      : 'No discovered hosts match your filter.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Diagnostic Log */}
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
