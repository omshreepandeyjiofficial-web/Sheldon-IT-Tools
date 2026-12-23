import express from 'express';
import { createServer as createViteServer } from 'vite';
import http from 'node:http';
import os from 'node:os';
import tls from 'node:tls';
import dns from 'node:dns/promises';
import net from 'node:net';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import JSZip from 'jszip';
import { DESKTOP_BUNDLE_FILES } from './src/desktopBundle.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;

function isPrivateOrBlockedIP(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    if (norm === '::1' || norm === '::') return true;
    if (norm.startsWith('fc') || norm.startsWith('fd') || norm.startsWith('fe80') || norm.startsWith('ff')) return true;
    if (norm.startsWith('::ffff:')) {
      return isPrivateOrBlockedIP(norm.slice(7));
    }
    return false;
  }
  return true;
}

const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function validateHostname(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!HOSTNAME_RE.test(trimmed)) return null;
  return trimmed;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, timestamp: Date.now() });
  });

  app.get('/api/telemetry', (_req, res) => {
    const cpus = os.cpus();
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const rawIfaces = os.networkInterfaces();
    const interfaces: Array<{
      name: string;
      address: string;
      netmask: string;
      mac: string;
      internal: boolean;
    }> = [];
    let localIp = '127.0.0.1';

    for (const [name, list] of Object.entries(rawIfaces)) {
      if (!list) continue;
      for (const entry of list) {
        if (entry.family === 'IPv4') {
          interfaces.push({
            name,
            address: entry.address,
            netmask: entry.netmask,
            mac: entry.mac,
            internal: entry.internal,
          });
          if (!entry.internal && localIp === '127.0.0.1') {
            localIp = entry.address;
          }
        }
      }
    }

    res.json({
      hostname: os.hostname(),
      platform: `${os.platform()} ${os.release()}`,
      arch: os.arch(),
      nodeVersion: process.version,
      uptimeSeconds: Math.floor(os.uptime()),
      cpuCount: cpus.length,
      cpuModel: cpus[0]?.model ?? 'Virtual CPU',
      loadAvg: os.loadavg().map((v) => Number(v.toFixed(2))),
      memoryTotalBytes: totalMem,
      memoryUsedBytes: usedMem,
      memoryPercent: totalMem > 0 ? Math.round((usedMem / totalMem) * 100) : 0,
      localIp,
      interfaces,
    });
  });

  app.post('/api/dns-lookup', async (req, res) => {
    const hostname = validateHostname(req.body?.hostname);
    if (!hostname) {
      res.status(400).json({ error: 'Enter a valid public domain name (for example, example.com).' });
      return;
    }

    const safe = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
      try {
        return await fn();
      } catch {
        return fallback;
      }
    };

    const [A, AAAA, MX, TXT_RAW, NS, CNAME] = await Promise.all([
      safe(() => dns.resolve4(hostname), [] as string[]),
      safe(() => dns.resolve6(hostname), [] as string[]),
      safe(() => dns.resolveMx(hostname), [] as Array<{ exchange: string; priority: number }>),
      safe(() => dns.resolveTxt(hostname), [] as string[][]),
      safe(() => dns.resolveNs(hostname), [] as string[]),
      safe(() => dns.resolveCname(hostname), [] as string[]),
    ]);

    res.json({
      hostname,
      records: {
        A,
        AAAA,
        MX: [...MX].sort((a, b) => a.priority - b.priority),
        TXT: TXT_RAW.map((chunks) => chunks.join('')),
        NS,
        CNAME,
      },
    });
  });

  app.post('/api/ssl-inspect', async (req, res) => {
    const hostname = validateHostname(req.body?.hostname);
    const portNum = Number(req.body?.port ?? 443);
    if (!hostname) {
      res.status(400).json({ error: 'Enter a valid public domain name (for example, google.com).' });
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      res.status(400).json({ error: 'Port must be an integer between 1 and 65535.' });
      return;
    }

    let resolvedIp = '';
    try {
      const addresses = await dns.lookup(hostname, { all: true });
      const publicAddr = addresses.find((a) => !isPrivateOrBlockedIP(a.address));
      if (!publicAddr) {
        res.status(403).json({ error: 'Private, loopback, and link-local hosts cannot be inspected from the cloud server.' });
        return;
      }
      resolvedIp = publicAddr.address;
    } catch {
      res.status(404).json({ error: `Could not resolve hostname: ${hostname}` });
      return;
    }

    try {
      const result = await new Promise<Record<string, unknown>>((resolve, reject) => {
        const socket = tls.connect(
          {
            host: resolvedIp,
            port: portNum,
            servername: hostname,
            rejectUnauthorized: false,
            timeout: 6000,
          },
          () => {
            try {
              const cert = socket.getPeerCertificate(true);
              if (!cert || Object.keys(cert).length === 0) {
                socket.destroy();
                reject(new Error('No peer certificate returned by server.'));
                return;
              }
              const validUntilDate = new Date(cert.valid_to);
              const daysLeft = Math.floor((validUntilDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
              const cipherInfo = socket.getCipher();
              const sanRaw = typeof cert.subjectaltname === 'string' ? cert.subjectaltname : '';
              const sans = sanRaw
                .split(',')
                .map((s) => s.trim().replace(/^DNS:/i, ''))
                .filter(Boolean)
                .slice(0, 16);

              const issuerObj = cert.issuer ?? {};
              const subjectObj = cert.subject ?? {};
              const status = daysLeft < 0 ? 'EXPIRED' : daysLeft <= 21 ? 'EXPIRING_SOON' : 'VALID';

              socket.end();
              resolve({
                hostname,
                port: portNum,
                commonName: String(subjectObj.CN ?? hostname),
                issuer: String(issuerObj.O ?? issuerObj.CN ?? 'Unknown Issuer'),
                validFrom: cert.valid_from,
                validUntil: cert.valid_to,
                daysLeft,
                status,
                protocol: socket.getProtocol() ?? 'TLS',
                cipher: cipherInfo?.name ?? 'Unknown',
                sans,
                fingerprint256: cert.fingerprint256 ?? 'N/A',
              });
            } catch (err) {
              socket.destroy();
              reject(err);
            }
          }
        );

        socket.on('timeout', () => {
          socket.destroy();
          reject(new Error('TLS handshake timed out.'));
        });
        socket.on('error', (err) => {
          socket.destroy();
          reject(err);
        });
      });

      res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'TLS inspection failed.';
      res.status(502).json({ error: msg });
    }
  });

  app.post('/api/hash', (req, res) => {
    const text = typeof req.body?.text === 'string' ? req.body.text : '';
    if (text.length > 500_000) {
      res.status(413).json({ error: 'Input exceeds 500 KB limit.' });
      return;
    }
    res.json({
      MD5: crypto.createHash('md5').update(text, 'utf8').digest('hex'),
      'SHA-1': crypto.createHash('sha1').update(text, 'utf8').digest('hex'),
      'SHA-256': crypto.createHash('sha256').update(text, 'utf8').digest('hex'),
      'SHA-512': crypto.createHash('sha512').update(text, 'utf8').digest('hex'),
    });
  });

  app.get('/api/download-desktop-bundle', async (_req, res) => {
    try {
      const zip = new JSZip();
      const root = zip.folder('sheldon-it-tools');
      if (root) {
        for (const file of DESKTOP_BUNDLE_FILES) {
          root.file(file.path, file.content);
        }
      }
      const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE', compressionOptions: { level: 6 } });
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="SheldonITTools-Complete-Bundle.zip"');
      res.setHeader('Content-Length', String(buffer.length));
      res.send(buffer);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to build ZIP bundle.' });
    }
  });

  const httpServer = http.createServer(app);
  let viteServer: Awaited<ReturnType<typeof createViteServer>> | null = null;

  if (process.env.NODE_ENV === 'production') {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    process.env.DISABLE_HMR = process.env.DISABLE_HMR ?? 'true';
    app.get('/@vite/client', (_req, res) => {
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.send(`
const sheetsMap = new Map();
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  }
  style.textContent = content;
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
export function injectQuery(url) {
  return url;
}
export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    invalidate() {},
    decline() {},
    on() {},
    off() {},
    send() {},
  };
}
export class ErrorOverlay extends HTMLElement {}
`);
    });
    viteServer = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
      },
      appType: 'spa',
    });
    app.use(viteServer.middlewares);
  }

  const shutdown = async () => {
    try {
      if (viteServer) await viteServer.close();
    } catch {
      // ignore close errors during shutdown
    }
    httpServer.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  };
  process.on('SIGTERM', () => { void shutdown(); });
  process.on('SIGINT', () => { void shutdown(); });

  httpServer.on('error', (err) => {
    console.error('Server listen error:', err);
    process.exit(1);
  });

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Sheldon IT Tools server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
