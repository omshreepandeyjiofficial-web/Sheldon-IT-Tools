import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Download, FolderOpen, Play, Square, Trash2 } from 'lucide-react';
import type { CapturedPacket } from '../types';
import {
  buildSyntheticFrame,
  dissectEthernetFrame,
  downloadBinaryFile,
  exportPcapBuffer,
  formatHexDump,
  parsePcapBuffer,
} from '../utils/network';

interface SnifferViewProps {
  onScanStateChange: (active: boolean, label: string) => void;
}

const SAMPLE_TEMPLATES: Array<{ src: string; dst: string; proto: 'TCP' | 'UDP' | 'ICMP' | 'ARP'; sport: number; dport: number; syn: boolean }> = [
  { src: '192.168.1.15', dst: '192.168.1.1', proto: 'ARP', sport: 0, dport: 0, syn: true },
  { src: '192.168.1.15', dst: '192.168.1.10', proto: 'TCP', sport: 51420, dport: 22, syn: true },
  { src: '192.168.1.10', dst: '192.168.1.15', proto: 'TCP', sport: 22, dport: 51420, syn: false },
  { src: '192.168.1.15', dst: '1.1.1.1', proto: 'UDP', sport: 49201, dport: 53, syn: true },
  { src: '192.168.1.22', dst: '192.168.1.10', proto: 'TCP', sport: 43812, dport: 443, syn: true },
  { src: '192.168.1.15', dst: '8.8.8.8', proto: 'ICMP', sport: 0, dport: 0, syn: true },
  { src: '8.8.8.8', dst: '192.168.1.15', proto: 'ICMP', sport: 0, dport: 0, syn: false },
  { src: '192.168.1.48', dst: '192.168.1.10', proto: 'TCP', sport: 60120, dport: 80, syn: true },
];

export function SnifferView({ onScanStateChange }: SnifferViewProps) {
  const [packets, setPackets] = useState<CapturedPacket[]>(() =>
    SAMPLE_TEMPLATES.map((tpl, i) =>
      dissectEthernetFrame(
        i + 1,
        `0.00${(i * 14).toString().padStart(2, '0')}`,
        buildSyntheticFrame(tpl.src, tpl.dst, tpl.proto, tpl.sport, tpl.dport, tpl.syn)
      )
    )
  );
  const [selectedId, setSelectedId] = useState<number>(1);
  const [filterText, setFilterText] = useState('');
  const [capturing, setCapturing] = useState(false);
  const [expandedLayers, setExpandedLayers] = useState<Record<string, boolean>>({
    'Ethernet II': true,
    'Internet Protocol Version 4': true,
    'Transmission Control Protocol': true,
    'User Datagram Protocol': true,
    'Address Resolution Protocol (ARP)': true,
    'Internet Control Message Protocol': true,
  });
  const [statusMsg, setStatusMsg] = useState(
    'Loaded sample frames. Open any real .pcap file from Wireshark or tcpdump to dissect it offline.'
  );
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const counterRef = useRef(SAMPLE_TEMPLATES.length);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearInterval(timerRef.current);
    };
  }, []);

  const handleToggleCapture = () => {
    if (capturing) {
      if (timerRef.current) window.clearInterval(timerRef.current);
      timerRef.current = null;
      setCapturing(false);
      onScanStateChange(false, 'Ready');
      setStatusMsg('Lab packet capture stopped.');
      return;
    }

    setCapturing(true);
    onScanStateChange(true, 'Capturing');
    setStatusMsg('Streaming synthetic lab frames (browser cannot open raw sockets; use Desktop ZIP for live Npcap/libpcap capture).');
    timerRef.current = window.setInterval(() => {
      const tpl = SAMPLE_TEMPLATES[counterRef.current % SAMPLE_TEMPLATES.length];
      counterRef.current += 1;
      const nextId = counterRef.current;
      const ts = (nextId * 0.125).toFixed(3);
      const pkt = dissectEthernetFrame(
        nextId,
        ts,
        buildSyntheticFrame(tpl.src, tpl.dst, tpl.proto, tpl.sport + (nextId % 9), tpl.dport, tpl.syn)
      );
      setPackets((prev) => [...prev.slice(-199), pkt]);
    }, 650);
  };

  const handleOpenPcap = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const buffer = await file.arrayBuffer();
      const parsed = parsePcapBuffer(buffer);
      if (parsed.length === 0) {
        setStatusMsg(`No packets found inside ${file.name}.`);
        return;
      }
      setPackets(parsed);
      setSelectedId(parsed[0].id);
      counterRef.current = parsed.length;
      setStatusMsg(`Parsed ${parsed.length} packet(s) from ${file.name}.`);
    } catch (err) {
      setStatusMsg(`Failed to read PCAP: ${err instanceof Error ? err.message : 'Unsupported format'}`);
    } finally {
      e.target.value = '';
    }
  };

  const handleSavePcap = () => {
    if (packets.length === 0) return;
    const buffer = exportPcapBuffer(packets);
    downloadBinaryFile('sheldon_capture.pcap', buffer, 'application/vnd.tcpdump.pcap');
    setStatusMsg(`Exported ${packets.length} packet(s) to sheldon_capture.pcap.`);
  };

  const handleClear = () => {
    setPackets([]);
    setSelectedId(0);
    setStatusMsg('Capture buffer cleared.');
  };

  const filteredPackets = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return packets;
    return packets.filter(
      (p) =>
        p.protocol.toLowerCase().includes(q) ||
        p.source.toLowerCase().includes(q) ||
        p.destination.toLowerCase().includes(q) ||
        p.info.toLowerCase().includes(q)
    );
  }, [packets, filterText]);

  const selectedPacket = useMemo(
    () => packets.find((p) => p.id === selectedId) ?? filteredPackets[0] ?? null,
    [packets, filteredPackets, selectedId]
  );

  const toggleLayer = (name: string) => {
    setExpandedLayers((prev) => ({ ...prev, [name]: !prev[name] }));
  };

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <input
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Display filter (e.g. tcp, arp, dns, 192.168.1.10)"
            className="flex-1 min-w-[220px] rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
          />

          <button
            type="button"
            onClick={handleToggleCapture}
            className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              capturing
                ? 'border border-[#5c242b] bg-[#241215] text-[#f87171] hover:bg-[#3a1a1f]'
                : 'bg-[#10d9a3] text-[#061310] hover:bg-[#24ecb6]'
            }`}
          >
            {capturing ? <Square className="w-3.5 h-3.5" /> : <Play className="w-4 h-4" />}
            {capturing ? 'Stop Capture' : 'Start Lab Stream'}
          </button>

          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,.cap"
            onChange={handleOpenPcap}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3 py-2 text-xs font-medium text-[#dce6f2] hover:border-[#10d9a3] hover:text-[#10d9a3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FolderOpen className="w-3.5 h-3.5" />
            Open .pcap
          </button>

          <button
            type="button"
            disabled={packets.length === 0}
            onClick={handleSavePcap}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3 py-2 text-xs font-medium text-[#dce6f2] hover:border-[#10d9a3] hover:text-[#10d9a3] disabled:opacity-40 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Save .pcap
          </button>

          <button
            type="button"
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3 py-2 text-xs font-medium text-[#9fb2c6] hover:text-[#f87171] hover:border-[#5c242b] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            aria-label="Clear packets"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
        </div>

        <p className="text-xs text-[#7c92a8]">{statusMsg}</p>
      </section>

      {/* Packet Table */}
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] overflow-hidden">
        <div className="max-h-72 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-[#101720] text-[#8fa3b8] border-b border-[#1d2936]">
              <tr>
                <th className="px-3 py-2 font-semibold w-14">No.</th>
                <th className="px-3 py-2 font-semibold w-24">Time</th>
                <th className="px-3 py-2 font-semibold">Source</th>
                <th className="px-3 py-2 font-semibold">Destination</th>
                <th className="px-3 py-2 font-semibold w-20">Protocol</th>
                <th className="px-3 py-2 font-semibold w-16 text-right">Len</th>
                <th className="px-3 py-2 font-semibold">Info</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#18222e] font-mono tabular-nums">
              {filteredPackets.map((pkt) => {
                const isSelected = selectedPacket?.id === pkt.id;
                const protoColor =
                  pkt.protocol === 'ARP'
                    ? 'text-[#f59e0b]'
                    : pkt.protocol === 'ICMP'
                      ? 'text-[#f472b6]'
                      : pkt.protocol === 'DNS' || pkt.protocol === 'UDP'
                        ? 'text-[#38bdf8]'
                        : 'text-[#10d9a3]';
                return (
                  <tr
                    key={pkt.id}
                    onClick={() => setSelectedId(pkt.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-[#12302f]' : 'hover:bg-[#141d27]'
                    }`}
                  >
                    <td className="px-3 py-1.5 text-[#7c92a8]">{pkt.id}</td>
                    <td className="px-3 py-1.5 text-[#9fb2c6]">{pkt.timestamp}</td>
                    <td className="px-3 py-1.5 text-[#eef4fb] whitespace-nowrap">{pkt.source}</td>
                    <td className="px-3 py-1.5 text-[#eef4fb] whitespace-nowrap">{pkt.destination}</td>
                    <td className={`px-3 py-1.5 font-medium ${protoColor}`}>{pkt.protocol}</td>
                    <td className="px-3 py-1.5 text-right text-[#9fb2c6]">{pkt.length}</td>
                    <td className="px-3 py-1.5 text-[#c5d4e3] truncate max-w-md">{pkt.info}</td>
                  </tr>
                );
              })}
              {filteredPackets.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center font-sans text-sm text-[#7c92a8]">
                    No packets match the current view.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Bottom Split: Layer Tree + Hex Dump */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
        <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-4 flex flex-col">
          <div className="text-xs font-semibold text-[#8fa3b8] mb-3">
            Packet Detail Tree {selectedPacket ? `· Frame #${selectedPacket.id}` : ''}
          </div>
          <div className="flex-1 overflow-auto max-h-64 space-y-1.5 font-mono text-xs">
            {selectedPacket ? (
              selectedPacket.layers.map((layer) => {
                const open = !!expandedLayers[layer.name];
                return (
                  <div key={layer.name} className="border border-[#1a2531] rounded bg-[#0b1016]">
                    <button
                      type="button"
                      onClick={() => toggleLayer(layer.name)}
                      className="w-full flex items-center justify-between px-3 py-2 text-left text-[#dce6f2] hover:bg-[#131c26] cursor-pointer"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        {open ? <ChevronDown className="w-3.5 h-3.5 text-[#10d9a3]" /> : <ChevronRight className="w-3.5 h-3.5 text-[#7c92a8]" />}
                        {layer.name}
                      </span>
                      <span className="text-[#7c92a8]">{layer.bytes} bytes</span>
                    </button>
                    {open && (
                      <div className="px-7 pb-2.5 pt-0.5 space-y-1 border-t border-[#16202b]">
                        {layer.fields.map((f) => (
                          <div key={f.key} className="flex gap-2">
                            <span className="text-[#7c92a8] shrink-0">{f.key}:</span>
                            <span className="text-[#c5d4e3] break-all">{f.value}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })
            ) : (
              <div className="text-[#7c92a8] font-sans">Select a packet row to inspect its protocol layers.</div>
            )}
          </div>
        </section>

        <section className="rounded-lg border border-[#1d2936] bg-[#0b1016] p-4 flex flex-col">
          <div className="text-xs font-semibold text-[#8fa3b8] mb-3">Raw Bytes (Hex &amp; ASCII Dump)</div>
          <pre className="flex-1 overflow-auto max-h-64 font-mono text-[11px] leading-relaxed text-[#a9bdd1] whitespace-pre">
            {selectedPacket ? formatHexDump(selectedPacket.rawBytes) : 'No packet selected.'}
          </pre>
        </section>
      </div>
    </div>
  );
}
