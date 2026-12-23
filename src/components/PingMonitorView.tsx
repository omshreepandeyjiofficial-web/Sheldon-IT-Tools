import { useEffect, useRef, useState } from 'react';
import { Play, Square, Trash2 } from 'lucide-react';
import { getSheldonNetworkPlugin, isNativeAndroid } from '../utils/androidBridge';

interface PingMonitorViewProps {
  initialTarget: string;
}

interface SamplePoint {
  seq: number;
  ms: number | null;
  ts: string;
}

export function PingMonitorView({ initialTarget }: PingMonitorViewProps) {
  const nativeAndroid = isNativeAndroid();
  const [target, setTarget] = useState(initialTarget || (nativeAndroid ? '8.8.8.8' : 'Server (/api/health)'));
  const [probeMode, setProbeMode] = useState<'server' | 'lab'>(nativeAndroid ? 'lab' : 'server');
  const [running, setRunning] = useState(false);
  const [samples, setSamples] = useState<SamplePoint[]>([]);
  const [logs, setLogs] = useState<string[]>([]);
  const timerRef = useRef<number | null>(null);
  const seqRef = useRef(0);

  useEffect(() => {
    if (initialTarget) {
      setTarget(initialTarget);
      setProbeMode('lab');
    }
  }, [initialTarget]);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearInterval(timerRef.current);
    };
  }, []);

  const runSingleProbe = async () => {
    seqRef.current += 1;
    const seq = seqRef.current;
    const ts = new Date().toLocaleTimeString();

    const nativePlugin = getSheldonNetworkPlugin();
    if (nativePlugin) {
      const host = target.trim();
      try {
        const res = await nativePlugin.pingHost({ host, timeoutMs: 1500 });
        if (res.alive) {
          setSamples((prev) => [...prev.slice(-59), { seq, ms: res.rttMs, ts }]);
          setLogs((prev) => [
            ...prev.slice(-50),
            `[${ts}] #${seq} Reply from ${host}: time=${res.rttMs.toFixed(1)} ms${res.ttl ? ` ttl=${res.ttl}` : ''} (${res.method})`,
          ]);
        } else {
          setSamples((prev) => [...prev.slice(-59), { seq, ms: null, ts }]);
          setLogs((prev) => [...prev.slice(-50), `[${ts}] #${seq} Request timed out for ${host}`]);
        }
      } catch (err) {
        setSamples((prev) => [...prev.slice(-59), { seq, ms: null, ts }]);
        setLogs((prev) => [
          ...prev.slice(-50),
          `[${ts}] #${seq} Ping error: ${err instanceof Error ? err.message : 'Failed'}`,
        ]);
      }
      return;
    }

    if (probeMode === 'server') {
      const start = performance.now();
      try {
        const res = await fetch('/api/health', { cache: 'no-store' });
        const ms = Number((performance.now() - start).toFixed(1));
        if (!res.ok) throw new Error('HTTP error');
        setSamples((prev) => [...prev.slice(-59), { seq, ms, ts }]);
        setLogs((prev) => [...prev.slice(-50), `[${ts}] #${seq} HTTP health probe: ${ms.toFixed(1)} ms`]);
      } catch {
        setSamples((prev) => [...prev.slice(-59), { seq, ms: null, ts }]);
        setLogs((prev) => [...prev.slice(-50), `[${ts}] #${seq} Request timed out`]);
      }
    } else {
      const isTimeout = seq % 23 === 0;
      const ms = isTimeout ? null : Number((12 + Math.sin(seq * 0.5) * 4.5 + Math.random() * 6).toFixed(1));
      setSamples((prev) => [...prev.slice(-59), { seq, ms, ts }]);
      setLogs((prev) => [
        ...prev.slice(-50),
        ms === null
          ? `[${ts}] #${seq} Request timed out for ${target} (lab)`
          : `[${ts}] #${seq} Reply from ${target}: time=${ms.toFixed(1)} ms (lab)`,
      ]);
    }
  };

  const handleToggle = () => {
    if (running) {
      if (timerRef.current) window.clearInterval(timerRef.current);
      timerRef.current = null;
      setRunning(false);
      return;
    }
    setRunning(true);
    void runSingleProbe();
    timerRef.current = window.setInterval(() => {
      void runSingleProbe();
    }, 1000);
  };

  const handleClear = () => {
    seqRef.current = 0;
    setSamples([]);
    setLogs([]);
  };

  const valid = samples.map((s) => s.ms).filter((v): v is number => v !== null);
  const lossCount = samples.filter((s) => s.ms === null).length;
  const lossPct = samples.length > 0 ? (lossCount / samples.length) * 100 : 0;
  const avg = valid.length > 0 ? valid.reduce((a, b) => a + b, 0) / valid.length : 0;
  const min = valid.length > 0 ? Math.min(...valid) : 0;
  const max = valid.length > 0 ? Math.max(...valid) : 0;

  // Build SVG path
  const width = 760;
  const height = 220;
  const pad = { top: 18, right: 16, bottom: 26, left: 46 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const maxY = Math.max(20, Math.ceil(max * 1.25));

  const points = samples
    .map((s, i) => {
      if (s.ms === null) return null;
      const x = samples.length <= 1 ? pad.left : pad.left + (i / (samples.length - 1)) * plotW;
      const y = pad.top + plotH - (Math.min(s.ms, maxY) / maxY) * plotH;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .filter((p): p is string => p !== null);

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
        <div className="flex flex-wrap items-end gap-3">
          {!nativeAndroid && (
            <div className="inline-flex rounded-md border border-[#1d2936] bg-[#0b1016] p-1">
              <button
                type="button"
                onClick={() => {
                  setProbeMode('server');
                  setTarget('Server (/api/health)');
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  probeMode === 'server' ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
                }`}
              >
                Real App RTT Probe
              </button>
              <button
                type="button"
                onClick={() => {
                  setProbeMode('lab');
                  if (target === 'Server (/api/health)') setTarget('8.8.8.8');
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  probeMode === 'lab' ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
                }`}
              >
                Lab Host Series
              </button>
            </div>
          )}

          <label className="flex-1 min-w-[200px] block">
            <span className="block text-xs text-[#7c92a8] mb-1">Target</span>
            <input
              value={target}
              disabled={probeMode === 'server'}
              onChange={(e) => setTarget(e.target.value)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] disabled:opacity-60 focus:border-[#10d9a3] focus:outline-none"
            />
          </label>

          <button
            type="button"
            onClick={handleToggle}
            className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              running
                ? 'border border-[#5c242b] bg-[#241215] text-[#f87171]'
                : 'bg-[#10d9a3] text-[#061310] hover:bg-[#24ecb6]'
            }`}
          >
            {running ? <Square className="w-3.5 h-3.5" /> : <Play className="w-4 h-4" />}
            {running ? 'Stop' : 'Start Monitor'}
          </button>

          <button
            type="button"
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3 py-2 text-xs font-medium text-[#c5d4e3] hover:text-[#f87171] hover:border-[#5c242b] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Reset
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 pt-3 border-t border-[#1a2531] text-xs">
          <div>
            <div className="text-[#7c92a8]">Sent</div>
            <div className="mt-1 text-base font-mono font-semibold text-[#eef4fb] tabular-nums">{samples.length}</div>
          </div>
          <div>
            <div className="text-[#7c92a8]">Packet Loss</div>
            <div className={`mt-1 text-base font-mono font-semibold tabular-nums ${lossPct > 0 ? 'text-[#f87171]' : 'text-[#10d9a3]'}`}>
              {lossPct.toFixed(1)}%
            </div>
          </div>
          <div>
            <div className="text-[#7c92a8]">Min RTT</div>
            <div className="mt-1 text-base font-mono font-semibold text-[#dce6f2] tabular-nums">{min.toFixed(1)} ms</div>
          </div>
          <div>
            <div className="text-[#7c92a8]">Avg RTT</div>
            <div className="mt-1 text-base font-mono font-semibold text-[#10d9a3] tabular-nums">{avg.toFixed(1)} ms</div>
          </div>
          <div>
            <div className="text-[#7c92a8]">Max RTT</div>
            <div className="mt-1 text-base font-mono font-semibold text-[#38bdf8] tabular-nums">{max.toFixed(1)} ms</div>
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5">
        <div className="text-sm font-semibold text-[#dce6f2] mb-3">Latency Over Time (ms)</div>
        <div className="w-full overflow-x-auto">
          <svg viewBox={`0 0 ${width} ${height}`} className="w-full min-w-[520px] h-56 block">
            {[0, 0.25, 0.5, 0.75, 1].map((f) => {
              const y = pad.top + plotH * f;
              const val = Math.round(maxY * (1 - f));
              return (
                <g key={f}>
                  <line x1={pad.left} y1={y} x2={width - pad.right} y2={y} stroke="#1a2531" strokeWidth="1" />
                  <text x={pad.left - 8} y={y + 4} textAnchor="end" fontSize="10" fill="#6f859b" fontFamily="JetBrains Mono, monospace">
                    {val}
                  </text>
                </g>
              );
            })}
            {points.length > 1 && (
              <polyline fill="none" stroke="#10d9a3" strokeWidth="2" points={points.join(' ')} />
            )}
            {samples.map((s, i) => {
              const x = samples.length <= 1 ? pad.left : pad.left + (i / (samples.length - 1)) * plotW;
              if (s.ms === null) {
                return <circle key={s.seq} cx={x} cy={pad.top + plotH} r="3.5" fill="#ef4444" />;
              }
              const y = pad.top + plotH - (Math.min(s.ms, maxY) / maxY) * plotH;
              return <circle key={s.seq} cx={x} cy={y} r="2.8" fill="#10d9a3" />;
            })}
            {samples.length === 0 && (
              <text x={width / 2} y={height / 2} textAnchor="middle" fontSize="13" fill="#6f859b" fontFamily="Plus Jakarta Sans, sans-serif">
                Click Start Monitor to begin plotting live round-trip latency
              </text>
            )}
          </svg>
        </div>
      </section>

      <section className="rounded-lg border border-[#1d2936] bg-[#0b1016] p-4">
        <div className="text-xs font-semibold text-[#8fa3b8] mb-2">Probe Log</div>
        <div className="font-mono text-xs text-[#9fb2c6] space-y-1 max-h-40 overflow-y-auto">
          {logs.length > 0 ? logs.map((l, i) => <div key={i}>{l}</div>) : <div className="text-[#6f859b]">No probes recorded yet.</div>}
        </div>
      </section>
    </div>
  );
}
