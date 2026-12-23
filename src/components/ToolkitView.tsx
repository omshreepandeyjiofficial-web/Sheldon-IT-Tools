import { useEffect, useState } from 'react';
import { Check, Copy, Download, RefreshCw } from 'lucide-react';
import type { DNSLookupResult, SSLInspectResult } from '../types';
import {
  buildWolMagicPacket,
  calculateSubnet,
  computeOfflineHashes,
  downloadTextFile,
  generatePassword,
} from '../utils/network';
import { androidDnsLookupFull, getSheldonNetworkPlugin, isNativeAndroid } from '../utils/androidBridge';

interface ToolkitViewProps {
  initialMac: string;
}

type ToolTab = 'ssl' | 'dns' | 'subnet' | 'security' | 'wol';

export function ToolkitView({ initialMac }: ToolkitViewProps) {
  const [tab, setTab] = useState<ToolTab>(initialMac ? 'wol' : 'ssl');

  // SSL State
  const [sslHost, setSslHost] = useState('google.com');
  const [sslPort, setSslPort] = useState(443);
  const [sslLoading, setSslLoading] = useState(false);
  const [sslError, setSslError] = useState('');
  const [sslResult, setSslResult] = useState<SSLInspectResult | null>(null);

  // DNS State
  const [dnsHost, setDnsHost] = useState('example.com');
  const [dnsLoading, setDnsLoading] = useState(false);
  const [dnsError, setDnsError] = useState('');
  const [dnsResult, setDnsResult] = useState<DNSLookupResult | null>(null);

  // Subnet State
  const [subnetInput, setSubnetInput] = useState('192.168.10.42/22');
  const [subnetError, setSubnetError] = useState('');
  const [subnetInfo, setSubnetInfo] = useState(() => calculateSubnet('192.168.10.42/22'));

  // Security / Password / Hash State
  const [pwLength, setPwLength] = useState(20);
  const [pwSymbols, setPwSymbols] = useState(true);
  const [pwNumbers, setPwNumbers] = useState(true);
  const [password, setPassword] = useState(() => generatePassword(20, true, true));
  const [hashInput, setHashInput] = useState('SheldonITTools');
  const [hashes, setHashes] = useState<Record<string, string> | null>(null);
  const [hashLoading, setHashLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');

  // WoL State
  const [wolMac, setWolMac] = useState(initialMac || 'AA:BB:CC:DD:EE:FF');
  const [wolBroadcast, setWolBroadcast] = useState('255.255.255.255');
  const [wolPort, setWolPort] = useState(9);
  const [wolStatus, setWolStatus] = useState('');

  useEffect(() => {
    if (initialMac) {
      setWolMac(initialMac);
      setTab('wol');
    }
  }, [initialMac]);

  const handleInspectSsl = async (e: React.FormEvent) => {
    e.preventDefault();
    setSslLoading(true);
    setSslError('');
    setSslResult(null);
    try {
      const nativePlugin = getSheldonNetworkPlugin();
      if (nativePlugin) {
        const data = await nativePlugin.inspectSsl({ hostname: sslHost.trim(), port: sslPort });
        setSslResult(data);
        return;
      }
      const res = await fetch('/api/ssl-inspect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname: sslHost.trim(), port: sslPort }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'SSL inspection failed');
      setSslResult(data as SSLInspectResult);
    } catch (err) {
      setSslError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setSslLoading(false);
    }
  };

  const handleDnsLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setDnsLoading(true);
    setDnsError('');
    setDnsResult(null);
    try {
      if (isNativeAndroid()) {
        const data = await androidDnsLookupFull(dnsHost.trim());
        setDnsResult(data);
        return;
      }
      const res = await fetch('/api/dns-lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname: dnsHost.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'DNS lookup failed');
      setDnsResult(data as DNSLookupResult);
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setDnsLoading(false);
    }
  };

  const handleCalcSubnet = (val: string) => {
    setSubnetInput(val);
    try {
      setSubnetInfo(calculateSubnet(val));
      setSubnetError('');
    } catch (err) {
      setSubnetError(err instanceof Error ? err.message : 'Invalid CIDR');
    }
  };

  const handleComputeHashes = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setHashLoading(true);
    try {
      const res = await fetch('/api/hash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: hashInput }),
      });
      if (!res.ok) throw new Error('API unavailable');
      const data = await res.json();
      setHashes(data as Record<string, string>);
    } catch {
      const localHashes = await computeOfflineHashes(hashInput);
      setHashes(localHashes);
    } finally {
      setHashLoading(false);
    }
  };

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(''), 1400);
  };

  let wolPreview: { cleanMac: string; hexLines: string; byteLength: number } | null = null;
  try {
    wolPreview = buildWolMagicPacket(wolMac);
  } catch {
    wolPreview = null;
  }

  return (
    <div className="space-y-5">
      <div className="inline-flex flex-wrap rounded-md border border-[#1d2936] bg-[#0b1016] p-1 gap-1">
        {(
          [
            ['ssl', 'SSL Cert Inspector'],
            ['dns', 'DNS Lookup'],
            ['subnet', 'Subnet Calculator'],
            ['security', 'Password & Hash Lab'],
            ['wol', 'Wake-on-LAN'],
          ] as Array<[ToolTab, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              tab === id ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'ssl' && (
        <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-5">
          <form onSubmit={handleInspectSsl} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <label className="md:col-span-7 block">
              <span className="block text-xs text-[#7c92a8] mb-1">Public Hostname</span>
              <input
                value={sslHost}
                onChange={(e) => setSslHost(e.target.value)}
                placeholder="google.com"
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
            <label className="md:col-span-2 block">
              <span className="block text-xs text-[#7c92a8] mb-1">Port</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={sslPort}
                onChange={(e) => setSslPort(Number(e.target.value) || 443)}
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
            <button
              type="submit"
              disabled={sslLoading}
              className="md:col-span-3 rounded-md bg-[#10d9a3] px-4 py-2 text-sm font-semibold text-[#061310] hover:bg-[#24ecb6] disabled:opacity-50 transition-colors cursor-pointer"
            >
              {sslLoading ? 'Inspecting...' : 'Inspect Certificate'}
            </button>
          </form>

          {sslError && <div className="text-sm text-[#f87171]">{sslError}</div>}

          {sslResult && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-4 border-t border-[#1a2531] text-sm">
              <div>
                <div className="text-xs text-[#7c92a8]">Status</div>
                <div
                  className={`mt-1 font-mono font-semibold ${
                    sslResult.status === 'VALID' ? 'text-[#10d9a3]' : sslResult.status === 'EXPIRING_SOON' ? 'text-[#f59e0b]' : 'text-[#f87171]'
                  }`}
                >
                  {sslResult.status.replace('_', ' ')} ({sslResult.daysLeft} days remaining)
                </div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Common Name</div>
                <div className="mt-1 font-mono text-[#eef4fb]">{sslResult.commonName}</div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Issuer</div>
                <div className="mt-1 text-[#dce6f2]">{sslResult.issuer}</div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Protocol &amp; Cipher</div>
                <div className="mt-1 font-mono text-[#c5d4e3]">{sslResult.protocol} · {sslResult.cipher}</div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Valid From</div>
                <div className="mt-1 font-mono text-xs text-[#c5d4e3]">{sslResult.validFrom}</div>
              </div>
              <div>
                <div className="text-xs text-[#7c92a8]">Valid Until</div>
                <div className="mt-1 font-mono text-xs text-[#c5d4e3]">{sslResult.validUntil}</div>
              </div>
              <div className="md:col-span-2">
                <div className="text-xs text-[#7c92a8]">Subject Alternative Names</div>
                <div className="mt-1 font-mono text-xs text-[#9fb2c6] break-all">
                  {sslResult.sans.join(', ') || '—'}
                </div>
              </div>
              <div className="md:col-span-2">
                <div className="text-xs text-[#7c92a8]">SHA-256 Fingerprint</div>
                <div className="mt-1 font-mono text-xs text-[#9fb2c6] break-all">{sslResult.fingerprint256}</div>
              </div>
            </div>
          )}
        </section>
      )}

      {tab === 'dns' && (
        <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-5">
          <form onSubmit={handleDnsLookup} className="flex flex-wrap gap-3 items-end">
            <label className="flex-1 min-w-[220px] block">
              <span className="block text-xs text-[#7c92a8] mb-1">Domain Name</span>
              <input
                value={dnsHost}
                onChange={(e) => setDnsHost(e.target.value)}
                placeholder="example.com"
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
            <button
              type="submit"
              disabled={dnsLoading}
              className="rounded-md bg-[#10d9a3] px-5 py-2 text-sm font-semibold text-[#061310] hover:bg-[#24ecb6] disabled:opacity-50 transition-colors cursor-pointer"
            >
              {dnsLoading ? 'Resolving...' : 'Resolve DNS'}
            </button>
          </form>

          {dnsError && <div className="text-sm text-[#f87171]">{dnsError}</div>}

          {dnsResult && (
            <div className="divide-y divide-[#1a2531] border-t border-[#1a2531]">
              {(
                [
                  ['A (IPv4)', dnsResult.records.A],
                  ['AAAA (IPv6)', dnsResult.records.AAAA],
                  ['MX', dnsResult.records.MX.map((m) => `${m.priority} ${m.exchange}`)],
                  ['NS', dnsResult.records.NS],
                  ['CNAME', dnsResult.records.CNAME],
                  ['TXT', dnsResult.records.TXT],
                ] as Array<[string, string[]]>
              ).map(([label, values]) => (
                <div key={label} className="py-3 grid grid-cols-1 md:grid-cols-12 gap-2 text-xs">
                  <div className="md:col-span-2 font-semibold text-[#8fa3b8]">{label}</div>
                  <div className="md:col-span-10 font-mono text-[#dce6f2] space-y-1">
                    {values.length > 0 ? values.map((v, i) => <div key={i} className="break-all">{v}</div>) : <span className="text-[#5f7489]">None</span>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === 'subnet' && (
        <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-5">
          <label className="block max-w-md">
            <span className="block text-xs text-[#7c92a8] mb-1">IPv4 Address / CIDR Prefix</span>
            <input
              value={subnetInput}
              onChange={(e) => handleCalcSubnet(e.target.value)}
              placeholder="192.168.10.42/22"
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </label>
          {subnetError ? (
            <div className="text-sm text-[#f87171]">{subnetError}</div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 pt-3 border-t border-[#1a2531]">
              {[
                ['Normalized CIDR', subnetInfo.cidr],
                ['Network Address', subnetInfo.networkAddress],
                ['Broadcast Address', subnetInfo.broadcastAddress],
                ['Subnet Mask', subnetInfo.netmask],
                ['Wildcard Mask', subnetInfo.wildcardMask],
                ['IP Class', subnetInfo.ipClass],
                ['First Usable Host', subnetInfo.firstUsable],
                ['Last Usable Host', subnetInfo.lastUsable],
                ['Usable / Total IPs', `${subnetInfo.usableHosts.toLocaleString()} / ${subnetInfo.totalAddresses.toLocaleString()}`],
                ['Binary Netmask', subnetInfo.binaryMask],
              ].map(([k, v]) => (
                <div key={k}>
                  <div className="text-xs text-[#7c92a8]">{k}</div>
                  <div className="mt-1 text-sm font-mono text-[#eef4fb] tabular-nums break-all">{v}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === 'security' && (
        <div className="space-y-5">
          <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
            <h3 className="text-sm font-semibold text-[#dce6f2]">Cryptographic Password Generator</h3>
            <div className="flex flex-wrap items-center gap-5 text-sm text-[#c5d4e3]">
              <label className="flex items-center gap-2">
                <span className="text-xs text-[#7c92a8]">Length ({pwLength})</span>
                <input
                  type="range"
                  min={8}
                  max={64}
                  value={pwLength}
                  onChange={(e) => {
                    const n = Number(e.target.value);
                    setPwLength(n);
                    setPassword(generatePassword(n, pwSymbols, pwNumbers));
                  }}
                  className="accent-[#10d9a3]"
                />
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={pwNumbers}
                  onChange={(e) => {
                    setPwNumbers(e.target.checked);
                    setPassword(generatePassword(pwLength, pwSymbols, e.target.checked));
                  }}
                  className="accent-[#10d9a3]"
                />
                Numbers
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={pwSymbols}
                  onChange={(e) => {
                    setPwSymbols(e.target.checked);
                    setPassword(generatePassword(pwLength, e.target.checked, pwNumbers));
                  }}
                  className="accent-[#10d9a3]"
                />
                Symbols
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                readOnly
                value={password}
                className="flex-1 min-w-[240px] rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#10d9a3]"
              />
              <button
                type="button"
                onClick={() => setPassword(generatePassword(pwLength, pwSymbols, pwNumbers))}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3.5 py-2 text-xs font-medium text-[#dce6f2] hover:border-[#10d9a3] hover:text-[#10d9a3] cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Regenerate
              </button>
              <button
                type="button"
                onClick={() => copyText('pw', password)}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#10d9a3] px-3.5 py-2 text-xs font-semibold text-[#061310] hover:bg-[#24ecb6] cursor-pointer"
              >
                {copiedKey === 'pw' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === 'pw' ? 'Copied' : 'Copy'}
              </button>
            </div>
          </section>

          <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
            <h3 className="text-sm font-semibold text-[#dce6f2]">Hash Generator (MD5 / SHA-1 / SHA-256 / SHA-512)</h3>
            <form onSubmit={handleComputeHashes} className="flex gap-2">
              <input
                value={hashInput}
                onChange={(e) => setHashInput(e.target.value)}
                placeholder="Enter text to hash..."
                className="flex-1 rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
              <button
                type="submit"
                disabled={hashLoading}
                className="rounded-md bg-[#10d9a3] px-4 py-2 text-sm font-semibold text-[#061310] hover:bg-[#24ecb6] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {hashLoading ? 'Hashing...' : 'Compute Hashes'}
              </button>
            </form>
            {hashes && (
              <div className="divide-y divide-[#1a2531] border-t border-[#1a2531]">
                {Object.entries(hashes).map(([algo, digest]) => (
                  <div key={algo} className="py-2.5 flex items-center justify-between gap-4 text-xs">
                    <div className="min-w-0">
                      <span className="font-semibold text-[#8fa3b8] inline-block w-16">{algo}</span>
                      <span className="font-mono text-[#dce6f2] break-all">{digest}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText(algo, digest)}
                      className="text-[#10d9a3] hover:text-[#3df0be] shrink-0 cursor-pointer"
                    >
                      {copiedKey === algo ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'wol' && (
        <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <label className="md:col-span-5 block">
              <span className="block text-xs text-[#7c92a8] mb-1">Target MAC Address</span>
              <input
                value={wolMac}
                onChange={(e) => setWolMac(e.target.value)}
                placeholder="AA:BB:CC:DD:EE:FF"
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
            <label className="md:col-span-5 block">
              <span className="block text-xs text-[#7c92a8] mb-1">Broadcast IP</span>
              <input
                value={wolBroadcast}
                onChange={(e) => setWolBroadcast(e.target.value)}
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
            <label className="md:col-span-2 block">
              <span className="block text-xs text-[#7c92a8] mb-1">UDP Port</span>
              <input
                type="number"
                value={wolPort}
                onChange={(e) => setWolPort(Number(e.target.value) || 9)}
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>
          </div>

          {!wolPreview ? (
            <div className="text-sm text-[#f87171]">Enter a valid 12-hex-character MAC address (e.g. AA:BB:CC:DD:EE:FF).</div>
          ) : (
            <div className="space-y-4 pt-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs text-[#8fa3b8]">
                  Generated Magic Packet ({wolPreview.byteLength} bytes) for <span className="font-mono text-[#10d9a3]">{wolPreview.cleanMac}</span>
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  {isNativeAndroid() && (
                    <button
                      type="button"
                      onClick={async () => {
                        const plugin = getSheldonNetworkPlugin();
                        if (!plugin) return;
                        setWolStatus('Sending...');
                        try {
                          const res = await plugin.sendWolPacket({
                            mac: wolPreview!.cleanMac,
                            broadcast: wolBroadcast,
                            port: wolPort,
                          });
                          setWolStatus(`Magic Packet sent to ${res.target}`);
                        } catch (err) {
                          setWolStatus(err instanceof Error ? err.message : 'Failed to send');
                        }
                      }}
                      className="inline-flex items-center gap-1.5 rounded-md bg-[#10d9a3] px-3 py-1.5 text-xs font-semibold text-[#061310] hover:bg-[#24ecb6] cursor-pointer"
                    >
                      Send Magic Packet (UDP)
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      const pyScript = `import socket\nmac = "${wolPreview!.cleanMac.replace(/:/g, '')}"\npayload = bytes.fromhex("FF"*6 + mac*16)\nwith socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:\n    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)\n    s.sendto(payload, ("${wolBroadcast}", ${wolPort}))\nprint("Magic Packet sent!")\n`;
                      downloadTextFile(`wol_${wolPreview!.cleanMac.replace(/:/g, '')}.py`, pyScript, 'text/x-python');
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3 py-1.5 text-xs font-medium text-[#dce6f2] hover:border-[#10d9a3] hover:text-[#10d9a3] cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download Sender (.py)
                  </button>
                </div>
              </div>
              {wolStatus && <div className="text-xs font-mono text-[#10d9a3]">{wolStatus}</div>}
              <pre className="rounded-md border border-[#1a2531] bg-[#0b1016] p-4 font-mono text-xs text-[#a9bdd1] overflow-x-auto">
                {wolPreview.hexLines}
              </pre>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
