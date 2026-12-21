import { useEffect, useRef } from 'react';

interface RadarCanvasProps {
  active?: boolean;
  blipsCount?: number;
}

export function RadarCanvas({ active = true, blipsCount = 6 }: RadarCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let rafId = 0;
    let angle = 0;
    const blips = Array.from({ length: blipsCount }, (_, i) => ({
      dist: 0.25 + ((i * 0.13) % 0.62),
      deg: (i * 67 + 22) % 360,
    }));

    const draw = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = canvas.getBoundingClientRect();
      const w = Math.max(200, Math.floor(rect.width));
      const h = Math.max(200, Math.floor(rect.height));
      if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const cx = w / 2;
      const cy = h / 2;
      const radius = Math.min(w, h) / 2 - 14;

      // Subtle concentric rings
      ctx.strokeStyle = 'rgba(16, 217, 163, 0.16)';
      ctx.lineWidth = 1;
      for (const f of [1, 0.75, 0.5, 0.25]) {
        ctx.beginPath();
        ctx.arc(cx, cy, radius * f, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Crosshairs
      ctx.strokeStyle = 'rgba(16, 217, 163, 0.12)';
      ctx.beginPath();
      ctx.moveTo(cx - radius, cy);
      ctx.lineTo(cx + radius, cy);
      ctx.moveTo(cx, cy - radius);
      ctx.lineTo(cx, cy + radius);
      ctx.stroke();

      // Rotating sweep wedge
      const rad = (angle * Math.PI) / 180;
      const sweepSpan = 0.62;
      for (let i = 0; i < 18; i += 1) {
        const a0 = rad - sweepSpan * (i / 18);
        const a1 = rad - sweepSpan * ((i + 1) / 18);
        const alpha = (1 - i / 18) * 0.24;
        ctx.fillStyle = `rgba(16, 217, 163, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, radius, a1, a0);
        ctx.closePath();
        ctx.fill();
      }

      // Leading edge
      ctx.strokeStyle = 'rgba(16, 217, 163, 0.85)';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + radius * Math.cos(rad), cy + radius * Math.sin(rad));
      ctx.stroke();

      // Node blips illuminate as the beam passes
      for (const blip of blips) {
        const bRad = (blip.deg * Math.PI) / 180;
        const bx = cx + radius * blip.dist * Math.cos(bRad);
        const by = cy + radius * blip.dist * Math.sin(bRad);
        let diff = (angle - blip.deg + 360) % 360;
        if (diff > 360) diff -= 360;
        const intensity = prefersReduced ? 0.85 : Math.max(0.28, 1 - diff / 220);

        ctx.fillStyle = `rgba(16, 217, 163, ${intensity.toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(bx, by, 3.5, 0, Math.PI * 2);
        ctx.fill();

        if (intensity > 0.72) {
          ctx.strokeStyle = `rgba(16, 217, 163, ${((intensity - 0.5) * 0.9).toFixed(2)})`;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.arc(bx, by, 8 + (1 - intensity) * 14, 0, Math.PI * 2);
          ctx.stroke();
        }
      }

      // Center anchor dot
      ctx.fillStyle = '#10d9a3';
      ctx.beginPath();
      ctx.arc(cx, cy, 3, 0, Math.PI * 2);
      ctx.fill();

      if (active && !prefersReduced) {
        angle = (angle + 1.6) % 360;
        rafId = window.requestAnimationFrame(draw);
      }
    };

    draw();
    return () => window.cancelAnimationFrame(rafId);
  }, [active, blipsCount]);

  return <canvas ref={canvasRef} className="w-full h-56 block" aria-label="Network sweep radar animation" />;
}

export function MatrixHeaderStrip() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) return;

    const chars = '0123456789ABCDEF';
    let drops: number[] = [];
    let timer = 0;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      canvas.width = Math.max(300, Math.floor(rect.width));
      canvas.height = Math.max(88, Math.floor(rect.height));
      const cols = Math.floor(canvas.width / 18);
      drops = Array.from({ length: cols }, (_, i) => (i * 3) % Math.max(1, Math.floor(canvas.height / 14)));
    };
    resize();
    window.addEventListener('resize', resize);

    const draw = () => {
      ctx.fillStyle = 'rgba(11, 16, 22, 0.24)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = '11px "JetBrains Mono", monospace';

      for (let i = 0; i < drops.length; i += 1) {
        const ch = chars[Math.floor(Math.random() * chars.length)];
        const x = i * 18;
        const y = drops[i] * 14;
        ctx.fillStyle = 'rgba(16, 217, 163, 0.22)';
        ctx.fillText(ch, x, y);
        if (y > canvas.height && Math.random() > 0.92) {
          drops[i] = 0;
        } else {
          drops[i] += 1;
        }
      }
      timer = window.setTimeout(() => requestAnimationFrame(draw), 85);
    };
    draw();

    return () => {
      window.removeEventListener('resize', resize);
      window.clearTimeout(timer);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="absolute inset-0 w-full h-full pointer-events-none opacity-80"
    />
  );
}
