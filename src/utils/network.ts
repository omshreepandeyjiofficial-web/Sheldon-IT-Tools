import type { CapturedPacket, PacketLayer } from '../types';

export const OFFLINE_OUI: Record<string, string> = {
  '00:0C:29': 'VMware, Inc.',
  '00:50:56': 'VMware, Inc.',
  '08:00:27': 'Oracle VirtualBox',
  '00:15:5D': 'Microsoft Hyper-V',
  'B8:27:EB': 'Raspberry Pi Foundation',
  'DC:A6:32': 'Raspberry Pi Trading',
  'E4:5F:01': 'Raspberry Pi Trading',
  '28:CD:C1': 'Raspberry Pi Trading',
  '00:1B:63': 'Apple, Inc.',
  '3C:22:FB': 'Apple, Inc.',
  'A4:83:E7': 'Apple, Inc.',
  'F0:18:98': 'Apple, Inc.',
  'AC:DE:48': 'Apple, Inc.',
  'D0:81:7A': 'Apple, Inc.',
  '00:1A:2B': 'Cisco Systems',
  '00:40:96': 'Cisco Systems',
  'F4:CF:E2': 'Cisco Systems',
  '00:14:22': 'Dell Inc.',
  'D4:BE:D9': 'Dell Inc.',
  'F8:BC:12': 'Dell Inc.',
  '3C:D9:2B': 'Hewlett Packard',
  '00:25:B3': 'Hewlett Packard',
  '9C:B6:D0': 'Rivet Networks / Killer',
  '18:E8:29': 'Ubiquiti Networks',
  '78:8A:20': 'Ubiquiti Networks',
  'FC:EC:DA': 'Ubiquiti Networks',
  '50:C7:BF': 'TP-Link Technologies',
  'C0:25:E9': 'TP-Link Technologies',
  '30:B5:C2': 'TP-Link Technologies',
  'B0:BE:76': 'TP-Link Technologies',
  '00:1E:58': 'D-Link Corporation',
  '00:24:B2': 'NETGEAR',
  'A0:40:A0': 'NETGEAR',
  '00:1B:21': 'Intel Corporate',
  'A4:C4:94': 'Intel Corporate',
  'F4:8C:50': 'Intel Corporate',
  '00:E0:4C': 'Realtek Semiconductor',
  'D8:BB:C1': 'Micro-Star INTL (MSI)',
  '2C:F0:5D': 'Micro-Star INTL (MSI)',
  '04:D4:C4': 'ASUSTek COMPUTER',
  '24:4B:FE': 'ASUSTek COMPUTER',
  '74:DA:38': 'Edimax Technology',
  '48:B0:2D': 'NVIDIA Corporation',
  '00:04:4B': 'NVIDIA Corporation',
  '24:6F:28': 'Espressif (ESP32 IoT)',
  '30:AE:A4': 'Espressif (ESP32 IoT)',
  'A4:CF:12': 'Espressif (ESP32 IoT)',
  '54:60:09': 'Google LLC',
  '3C:5A:B4': 'Google LLC',
  '50:B7:C3': 'Samsung Electronics',
  'BC:14:85': 'Samsung Electronics',
  'FC:64:BA': 'Xiaomi Communications',
  '64:CC:2E': 'Xiaomi Communications',
  '00:11:32': 'Synology Inc.',
  '24:5E:BE': 'QNAP Systems',
  '3C:1E:04': 'D-Link / IoT',
  'E8:9F:80': 'Lenovo',
  '00:50:B6': 'Lenovo / Realtek',
  '74:83:C2': 'Ubiquiti Inc.',
  '90:09:D0': 'Synology Inc.',
};

export function lookupMacVendor(mac: string): string {
  if (!mac || mac === 'N/A' || mac === 'Unknown') return 'Unknown';
  const norm = mac.toUpperCase().replace(/-/g, ':');
  const prefix = norm.slice(0, 8);
  if (OFFLINE_OUI[prefix]) return OFFLINE_OUI[prefix];
  const firstOctet = parseInt(norm.slice(0, 2), 16);
  if (!Number.isNaN(firstOctet) && (firstOctet & 0x02) !== 0) {
    return 'Locally Administered / Randomized MAC';
  }
  return 'Unknown Vendor';
}

export function ipv4ToInt(ip: string): number {
  const trimmed = ip.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  let out = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      throw new Error(`Invalid IPv4 octet "${part}" in ${ip}`);
    }
    const num = Number(part);
    if (num < 0 || num > 255) {
      throw new Error(`Octet out of range (${num}) in ${ip}`);
    }
    out = out * 256 + num;
  }
  return out >>> 0;
}

export function intToIpv4(num: number): string {
  const v = num >>> 0;
  return `${(v >>> 24) & 255}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`;
}

export function expandIpv6ToBigInt(ip: string): bigint {
  const clean = ip.trim().split('%')[0];
  if (!clean.includes(':')) throw new Error(`Invalid IPv6 address: ${ip}`);
  const halves = clean.split('::');
  if (halves.length > 2) throw new Error(`Invalid IPv6 address: ${ip}`);
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) throw new Error(`Invalid IPv6 address: ${ip}`);
  if (missing < 0) throw new Error(`Invalid IPv6 address: ${ip}`);
  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) throw new Error(`Invalid IPv6 group "${g}" in ${ip}`);
    out = (out << 16n) | BigInt(parseInt(g, 16));
  }
  return out;
}

export function bigIntToIpv6(val: bigint): string {
  const parts: string[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    parts.push(((val >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  // Compress longest zero run
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (parts[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen >= 2) {
    const before = parts.slice(0, bestStart).join(':');
    const after = parts.slice(bestStart + bestLen).join(':');
    return `${before}::${after}`;
  }
  return parts.join(':');
}

function expandWildcardOctet(token: string): number[] {
  const t = token.trim();
  if (t === '*') return Array.from({ length: 254 }, (_, i) => i + 1);
  if (t.includes('-')) {
    const [aStr, bStr] = t.split('-', 2);
    const a = Number(aStr);
    const b = Number(bStr);
    if (!Number.isInteger(a) || !Number.isInteger(b) || a < 0 || b > 255 || a > b) {
      throw new Error(`Invalid wildcard range "${t}"`);
    }
    const out: number[] = [];
    for (let i = a; i <= b; i += 1) out.push(i);
    return out;
  }
  const n = Number(t);
  if (!Number.isInteger(n) || n < 0 || n > 255) throw new Error(`Invalid IPv4 octet "${t}"`);
  return [n];
}

function expandSingleToken(raw: string, remainingBudget: number): string[] {
  const token = raw.trim();
  if (!token) return [];

  // IPv6 handling
  if (token.includes(':')) {
    if (token.includes('/')) {
      const [addrPart, prefixStr] = token.split('/');
      const prefix = Number(prefixStr);
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
        throw new Error(`Invalid IPv6 prefix: /${prefixStr}`);
      }
      const hostBits = 128 - prefix;
      const base = expandIpv6ToBigInt(addrPart);
      const mask = prefix === 0 ? 0n : (((1n << BigInt(prefix)) - 1n) << BigInt(hostBits));
      const network = base & mask;
      const count = hostBits >= 16 ? remainingBudget : Math.min(remainingBudget, Number(1n << BigInt(hostBits)));
      const out: string[] = [];
      for (let i = 0; i < count; i += 1) {
        out.push(bigIntToIpv6(network + BigInt(i)));
      }
      return out;
    }
    return [bigIntToIpv6(expandIpv6ToBigInt(token))];
  }

  // IPv4 Wildcard (e.g. 192.168.1.* or 10.0.1-2.1-10)
  if (token.includes('*') || (token.split('.').length === 4 && token.split('.').some((o) => o.includes('-')) && !token.includes('/'))) {
    const octets = token.split('.');
    if (octets.length === 4 && octets.every((o) => /^(\*|\d{1,3}|\d{1,3}-\d{1,3})$/.test(o))) {
      const hasRangeOrWild = octets.some((o) => o.includes('*') || o.includes('-'));
      if (hasRangeOrWild) {
        const lists = octets.map((o, idx) => (o === '*' && idx < 3 ? Array.from({ length: 256 }, (_, i) => i) : expandWildcardOctet(o)));
        const out: string[] = [];
        for (const a of lists[0]) {
          for (const b of lists[1]) {
            for (const c of lists[2]) {
              for (const d of lists[3]) {
                if (out.length >= remainingBudget) return out;
                out.push(`${a}.${b}.${c}.${d}`);
              }
            }
          }
        }
        return out;
      }
    }
  }

  // IPv4 dash range (e.g. 192.168.1.10-192.168.1.50 or 192.168.1.10-50)
  if (token.includes('-') && !token.includes('/')) {
    const [leftRaw, rightRaw] = token.split('-', 2);
    const left = leftRaw.trim();
    let right = rightRaw.trim();
    if (!right.includes('.')) {
      const prefix = left.slice(0, left.lastIndexOf('.'));
      right = `${prefix}.${right}`;
    }
    const start = ipv4ToInt(left);
    const end = ipv4ToInt(right);
    if (start > end) throw new Error(`Start IP (${left}) must be <= End IP (${right}).`);
    const count = end - start + 1;
    if (count > remainingBudget) {
      throw new Error(`Range contains ${count.toLocaleString()} IPs, exceeding the ${remainingBudget.toLocaleString()} browser limit.`);
    }
    const out: string[] = [];
    for (let i = start; i <= end; i += 1) out.push(intToIpv4(i));
    return out;
  }

  // IPv4 CIDR
  if (token.includes('/')) {
    const [ipPart, prefixPart] = token.split('/');
    const prefix = Number(prefixPart);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      throw new Error(`Invalid CIDR prefix: /${prefixPart}`);
    }
    const baseInt = ipv4ToInt(ipPart);
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const network = (baseInt & mask) >>> 0;
    const size = Math.pow(2, 32 - prefix);
    if (size > remainingBudget) {
      throw new Error(`Subnet /${prefix} contains ${size.toLocaleString()} addresses. Use /20 or smaller in the browser preview.`);
    }
    if (prefix === 32) return [intToIpv4(network)];
    if (prefix === 31) return [intToIpv4(network), intToIpv4(network + 1)];
    const out: string[] = [];
    for (let i = 1; i < size - 1; i += 1) out.push(intToIpv4(network + i));
    return out;
  }

  // Single IPv4
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(token)) {
    return [intToIpv4(ipv4ToInt(token))];
  }

  // Domain / Hostname fallback (kept as-is)
  if (/^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$/.test(token)) {
    return [token];
  }

  throw new Error(`Unsupported target format: "${token}"`);
}

export function expandIpTargets(textOrStart: string, endIp = ''): string[] {
  const MAX_HOSTS = 4096;
  if (endIp.trim()) {
    if (textOrStart.includes(':') || endIp.includes(':')) {
      const start = expandIpv6ToBigInt(textOrStart);
      const end = expandIpv6ToBigInt(endIp);
      if (start > end) throw new Error('Start IPv6 must be <= End IPv6.');
      const count = end - start + 1n;
      if (count > BigInt(MAX_HOSTS)) {
        throw new Error(`IPv6 range exceeds ${MAX_HOSTS.toLocaleString()} browser limit.`);
      }
      const out: string[] = [];
      for (let i = start; i <= end; i += 1n) out.push(bigIntToIpv6(i));
      return out;
    }
    const start = ipv4ToInt(textOrStart);
    const end = ipv4ToInt(endIp);
    if (start > end) throw new Error('Start IP must be less than or equal to End IP.');
    const count = end - start + 1;
    if (count > MAX_HOSTS) {
      throw new Error(`Range contains ${count.toLocaleString()} IPs. Browser preview caps sweeps at ${MAX_HOSTS.toLocaleString()} hosts.`);
    }
    const out: string[] = [];
    for (let i = start; i <= end; i += 1) out.push(intToIpv4(i));
    return out;
  }

  const raw = textOrStart.trim();
  if (!raw) throw new Error('Enter a CIDR block, IPv4/IPv6 range, wildcard, or comma-separated list.');

  const tokens = raw.split(/[\s,;]+/).filter(Boolean);
  const seen = new Set<string>();
  const results: string[] = [];
  for (const token of tokens) {
    const remaining = MAX_HOSTS - results.length;
    if (remaining <= 0) break;
    const expanded = expandSingleToken(token, remaining);
    for (const ip of expanded) {
      if (!seen.has(ip)) {
        seen.add(ip);
        results.push(ip);
        if (results.length >= MAX_HOSTS) return results;
      }
    }
  }
  return results;
}

export interface SubnetInfo {
  cidr: string;
  networkAddress: string;
  broadcastAddress: string;
  netmask: string;
  wildcardMask: string;
  firstUsable: string;
  lastUsable: string;
  totalAddresses: number;
  usableHosts: number;
  ipClass: string;
  binaryMask: string;
}

export function calculateSubnet(input: string): SubnetInfo {
  const raw = input.trim();
  const [ipStr, prefixStr] = raw.includes('/') ? raw.split('/') : [raw, '24'];
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error('CIDR prefix must be an integer between 0 and 32.');
  }
  const ipInt = ipv4ToInt(ipStr);
  const maskInt = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wildcardInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;
  const totalAddresses = Math.pow(2, 32 - prefix);
  const usableHosts = prefix >= 31 ? totalAddresses : Math.max(0, totalAddresses - 2);
  const firstOctet = (ipInt >>> 24) & 255;
  const ipClass =
    firstOctet < 128 ? 'Class A' : firstOctet < 192 ? 'Class B' : firstOctet < 224 ? 'Class C' : firstOctet < 240 ? 'Class D (Multicast)' : 'Class E (Reserved)';

  const binaryMask = [24, 16, 8, 0]
    .map((shift) => ((maskInt >>> shift) & 255).toString(2).padStart(8, '0'))
    .join('.');

  return {
    cidr: `${intToIpv4(networkInt)}/${prefix}`,
    networkAddress: intToIpv4(networkInt),
    broadcastAddress: intToIpv4(broadcastInt),
    netmask: intToIpv4(maskInt),
    wildcardMask: intToIpv4(wildcardInt),
    firstUsable: prefix >= 31 ? intToIpv4(networkInt) : intToIpv4(networkInt + 1),
    lastUsable: prefix >= 31 ? intToIpv4(broadcastInt) : intToIpv4(broadcastInt - 1),
    totalAddresses,
    usableHosts,
    ipClass,
    binaryMask,
  };
}

export function formatHexDump(bytes: Uint8Array): string {
  const lines: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const slice = bytes.slice(offset, offset + 16);
    const hexParts: string[] = [];
    const asciiParts: string[] = [];
    for (let i = 0; i < 16; i += 1) {
      if (i < slice.length) {
        const b = slice[i];
        hexParts.push(b.toString(16).padStart(2, '0'));
        asciiParts.push(b >= 32 && b <= 126 ? String.fromCharCode(b) : '.');
      } else {
        hexParts.push('  ');
      }
      if (i === 7) hexParts.push('');
    }
    lines.push(`${offset.toString(16).padStart(4, '0')}  ${hexParts.join(' ')}  |${asciiParts.join('')}|`);
  }
  return lines.join('\n');
}

function formatMac(bytes: Uint8Array, offset: number): string {
  return Array.from(bytes.slice(offset, offset + 6))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(':');
}

function formatIp(bytes: Uint8Array, offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

export function dissectEthernetFrame(id: number, timestamp: string, raw: Uint8Array): CapturedPacket {
  const layers: PacketLayer[] = [];
  let source = 'L2';
  let destination = 'L2';
  let protocol = 'ETH';
  let info = `Ethernet Frame (${raw.length} bytes)`;

  if (raw.length >= 14) {
    const dstMac = formatMac(raw, 0);
    const srcMac = formatMac(raw, 6);
    const etherType = (raw[12] << 8) | raw[13];
    const ethTypeHex = `0x${etherType.toString(16).padStart(4, '0')}`;
    source = srcMac;
    destination = dstMac;
    layers.push({
      name: 'Ethernet II',
      bytes: 14,
      fields: [
        { key: 'Destination', value: `${dstMac} (${lookupMacVendor(dstMac)})` },
        { key: 'Source', value: `${srcMac} (${lookupMacVendor(srcMac)})` },
        { key: 'Type', value: etherType === 0x0800 ? `IPv4 (${ethTypeHex})` : etherType === 0x0806 ? `ARP (${ethTypeHex})` : ethTypeHex },
      ],
    });

    if (etherType === 0x0806 && raw.length >= 42) {
      const oper = (raw[20] << 8) | raw[21];
      const sha = formatMac(raw, 22);
      const spa = formatIp(raw, 28);
      const tha = formatMac(raw, 32);
      const tpa = formatIp(raw, 38);
      source = spa;
      destination = tpa;
      protocol = 'ARP';
      info = oper === 1 ? `Who has ${tpa}? Tell ${spa}` : `${spa} is at ${sha}`;
      layers.push({
        name: 'Address Resolution Protocol (ARP)',
        bytes: 28,
        fields: [
          { key: 'Opcode', value: oper === 1 ? 'request (1)' : `reply (${oper})` },
          { key: 'Sender MAC', value: sha },
          { key: 'Sender IP', value: spa },
          { key: 'Target MAC', value: tha },
          { key: 'Target IP', value: tpa },
        ],
      });
    } else if (etherType === 0x0800 && raw.length >= 34) {
      const ihl = (raw[14] & 0x0f) * 4;
      const ttl = raw[22];
      const ipProto = raw[23];
      const srcIp = formatIp(raw, 26);
      const dstIp = formatIp(raw, 30);
      source = srcIp;
      destination = dstIp;
      const ipTotalLen = (raw[16] << 8) | raw[17];
      layers.push({
        name: 'Internet Protocol Version 4',
        bytes: ihl,
        fields: [
          { key: 'Source Address', value: srcIp },
          { key: 'Destination Address', value: dstIp },
          { key: 'Header Length', value: `${ihl} bytes` },
          { key: 'Total Length', value: String(ipTotalLen) },
          { key: 'TTL', value: String(ttl) },
          { key: 'Protocol', value: ipProto === 6 ? 'TCP (6)' : ipProto === 17 ? 'UDP (17)' : ipProto === 1 ? 'ICMP (1)' : String(ipProto) },
        ],
      });

      const l4 = 14 + ihl;
      if (ipProto === 6 && raw.length >= l4 + 20) {
        const sport = (raw[l4] << 8) | raw[l4 + 1];
        const dport = (raw[l4 + 2] << 8) | raw[l4 + 3];
        const seq = ((raw[l4 + 4] << 24) | (raw[l4 + 5] << 16) | (raw[l4 + 6] << 8) | raw[l4 + 7]) >>> 0;
        const flagsByte = raw[l4 + 13];
        const flagNames: string[] = [];
        if (flagsByte & 0x02) flagNames.push('SYN');
        if (flagsByte & 0x10) flagNames.push('ACK');
        if (flagsByte & 0x01) flagNames.push('FIN');
        if (flagsByte & 0x04) flagNames.push('RST');
        if (flagsByte & 0x08) flagNames.push('PSH');
        protocol = dport === 443 || sport === 443 ? 'TLS' : dport === 22 || sport === 22 ? 'SSH' : dport === 80 || sport === 80 ? 'HTTP' : 'TCP';
        info = `${sport} -> ${dport} [${flagNames.join(', ') || 'DATA'}] Seq=${seq} Len=${Math.max(0, raw.length - l4 - 20)}`;
        layers.push({
          name: 'Transmission Control Protocol',
          bytes: Math.min(20, raw.length - l4),
          fields: [
            { key: 'Source Port', value: String(sport) },
            { key: 'Destination Port', value: String(dport) },
            { key: 'Sequence Number', value: String(seq) },
            { key: 'Flags', value: flagNames.join(', ') || 'None' },
          ],
        });
      } else if (ipProto === 17 && raw.length >= l4 + 8) {
        const sport = (raw[l4] << 8) | raw[l4 + 1];
        const dport = (raw[l4 + 2] << 8) | raw[l4 + 3];
        const udpLen = (raw[l4 + 4] << 8) | raw[l4 + 5];
        protocol = dport === 53 || sport === 53 ? 'DNS' : 'UDP';
        info = `${sport} -> ${dport} Len=${Math.max(0, udpLen - 8)}`;
        layers.push({
          name: 'User Datagram Protocol',
          bytes: 8,
          fields: [
            { key: 'Source Port', value: String(sport) },
            { key: 'Destination Port', value: String(dport) },
            { key: 'Length', value: String(udpLen) },
          ],
        });
      } else if (ipProto === 1 && raw.length >= l4 + 4) {
        const type = raw[l4];
        const code = raw[l4 + 1];
        protocol = 'ICMP';
        info = type === 8 ? 'Echo (ping) request' : type === 0 ? 'Echo (ping) reply' : `Type ${type} Code ${code}`;
        layers.push({
          name: 'Internet Control Message Protocol',
          bytes: raw.length - l4,
          fields: [
            { key: 'Type', value: `${type} (${type === 8 ? 'Echo Request' : type === 0 ? 'Echo Reply' : 'Other'})` },
            { key: 'Code', value: String(code) },
          ],
        });
      }
    }
  }

  return {
    id,
    timestamp,
    source,
    destination,
    protocol,
    length: raw.length,
    info,
    rawBytes: raw,
    layers,
  };
}

export function parsePcapBuffer(buffer: ArrayBuffer): CapturedPacket[] {
  const view = new DataView(buffer);
  if (buffer.byteLength < 24) {
    throw new Error('File is too small to be a valid .pcap capture.');
  }
  const magic = view.getUint32(0, true);
  let littleEndian = true;
  if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) {
    littleEndian = true;
  } else if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) {
    littleEndian = false;
  } else {
    throw new Error('Unsupported capture header. Please upload a standard libpcap (.pcap) file.');
  }

  const packets: CapturedPacket[] = [];
  let offset = 24;
  let index = 1;
  while (offset + 16 <= buffer.byteLength && index <= 2000) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsUsec = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    offset += 16;
    if (offset + inclLen > buffer.byteLength) break;
    const raw = new Uint8Array(buffer.slice(offset, offset + inclLen));
    const ts = `${tsSec}.${String(tsUsec).padStart(6, '0').slice(0, 3)}`;
    packets.push(dissectEthernetFrame(index, ts, raw));
    offset += inclLen;
    index += 1;
  }
  return packets;
}

export function exportPcapBuffer(packets: CapturedPacket[]): ArrayBuffer {
  const totalPayload = packets.reduce((sum, p) => sum + 16 + p.rawBytes.length, 0);
  const buffer = new ArrayBuffer(24 + totalPayload);
  const view = new DataView(buffer);
  const out = new Uint8Array(buffer);

  // Global libpcap header (little-endian, v2.4, Ethernet linktype=1)
  view.setUint32(0, 0xa1b2c3d4, true);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setInt32(8, 0, true);
  view.setUint32(12, 0, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 1, true);

  let offset = 24;
  const nowSec = Math.floor(Date.now() / 1000);
  packets.forEach((pkt, i) => {
    view.setUint32(offset, nowSec + Math.floor(i / 4), true);
    view.setUint32(offset + 4, (i % 4) * 250000, true);
    view.setUint32(offset + 8, pkt.rawBytes.length, true);
    view.setUint32(offset + 12, pkt.rawBytes.length, true);
    out.set(pkt.rawBytes, offset + 16);
    offset += 16 + pkt.rawBytes.length;
  });

  return buffer;
}

export function buildSyntheticFrame(
  srcIp: string,
  dstIp: string,
  proto: 'TCP' | 'UDP' | 'ICMP' | 'ARP',
  srcPort = 52411,
  dstPort = 443,
  syn = true
): Uint8Array {
  const ipBytes = (ip: string) => ip.split('.').map((n) => Number(n) & 255);
  const srcMac = [0x00, 0x50, 0x56, 0x8a, 0x11, 0x42];
  const dstMac = proto === 'ARP' ? [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] : [0x18, 0xe8, 0x29, 0x44, 0x0c, 0x91];

  if (proto === 'ARP') {
    const arr = new Uint8Array(42);
    arr.set(dstMac, 0);
    arr.set(srcMac, 6);
    arr[12] = 0x08;
    arr[13] = 0x06;
    arr[15] = 0x01; // Ethernet
    arr[16] = 0x08;
    arr[17] = 0x00; // IPv4
    arr[18] = 6;
    arr[19] = 4;
    arr[21] = 1; // request
    arr.set(srcMac, 22);
    arr.set(ipBytes(srcIp), 28);
    arr.set(ipBytes(dstIp), 38);
    return arr;
  }

  const l4Len = proto === 'TCP' ? 20 : 8;
  const totalIp = 20 + l4Len;
  const arr = new Uint8Array(14 + totalIp);
  arr.set(dstMac, 0);
  arr.set(srcMac, 6);
  arr[12] = 0x08;
  arr[13] = 0x00;
  arr[14] = 0x45;
  arr[16] = (totalIp >> 8) & 255;
  arr[17] = totalIp & 255;
  arr[22] = 64;
  arr[23] = proto === 'TCP' ? 6 : proto === 'UDP' ? 17 : 1;
  arr.set(ipBytes(srcIp), 26);
  arr.set(ipBytes(dstIp), 30);

  if (proto === 'TCP') {
    arr[34] = (srcPort >> 8) & 255;
    arr[35] = srcPort & 255;
    arr[36] = (dstPort >> 8) & 255;
    arr[37] = dstPort & 255;
    arr[47] = syn ? 0x02 : 0x10;
  } else if (proto === 'UDP') {
    arr[34] = (srcPort >> 8) & 255;
    arr[35] = srcPort & 255;
    arr[36] = (dstPort >> 8) & 255;
    arr[37] = dstPort & 255;
    arr[38] = 0;
    arr[39] = 16;
  } else {
    arr[34] = syn ? 8 : 0;
    arr[35] = 0;
  }
  return arr;
}

export function buildWolMagicPacket(mac: string): { cleanMac: string; hexLines: string; byteLength: number } {
  const clean = mac.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (clean.length !== 12) {
    throw new Error('MAC address must contain exactly 12 hexadecimal characters (e.g. AA:BB:CC:DD:EE:FF).');
  }
  const fullHex = 'FF'.repeat(6) + clean.repeat(16);
  const bytes = fullHex.match(/.{2}/g) ?? [];
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    lines.push(`${i.toString(16).padStart(4, '0')}  ${bytes.slice(i, i + 16).join(' ')}`);
  }
  return {
    cleanMac: clean.match(/.{2}/g)?.join(':') ?? mac,
    hexLines: lines.join('\n'),
    byteLength: bytes.length,
  };
}

export function generatePassword(length: number, includeSymbols: boolean, includeNumbers: boolean): string {
  let alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ';
  if (includeNumbers) alphabet += '23456789';
  if (includeSymbols) alphabet += '!@#$%^&*()-_=+[]{}?';
  const buf = new Uint32Array(length);
  crypto.getRandomValues(buf);
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += alphabet[buf[i] % alphabet.length];
  }
  return out;
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8') {
  const cap = (window as unknown as {
    Capacitor?: {
      isNativePlatform?: () => boolean;
      getPlatform?: () => string;
      Plugins?: {
        SheldonNetwork?: {
          saveTextFile(opts: { filename: string; content: string; mimeType: string }): Promise<unknown>;
        };
      };
    };
  }).Capacitor;
  if (cap?.isNativePlatform?.() && cap.getPlatform?.() === 'android' && cap.Plugins?.SheldonNetwork) {
    void cap.Plugins.SheldonNetwork.saveTextFile({ filename, content, mimeType }).catch(() => {
      // Fallback to web anchor if native save fails
      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });
    return;
  }
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function downloadBinaryFile(filename: string, buffer: ArrayBuffer, mimeType = 'application/octet-stream') {
  const blob = new Blob([buffer], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function escapeHtml(str: string): string {
  return str
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function csvCell(value: string | number): string {
  const s = String(value);
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${neutralized.replaceAll('"', '""')}"`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val.toFixed(1)} ${units[i]}`;
}

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function md5Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const len = bytes.length;
  const wordsLen = (((len + 8) >>> 6) + 1) << 4;
  const words = new Uint32Array(wordsLen);
  for (let i = 0; i < len; i += 1) {
    words[i >> 2] |= bytes[i] << ((i % 4) * 8);
  }
  words[len >> 2] |= 0x80 << ((len % 4) * 8);
  words[wordsLen - 2] = (len * 8) >>> 0;
  words[wordsLen - 1] = Math.floor((len * 8) / 0x100000000);

  const s = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const k = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let offset = 0; offset < wordsLen; offset += 16) {
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    for (let i = 0; i < 64; i += 1) {
      let f = 0;
      let g = 0;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }
      const temp = d;
      d = c;
      c = b;
      const sum = (a + f + k[i] + words[offset + g]) >>> 0;
      b = (b + ((sum << s[i]) | (sum >>> (32 - s[i])))) >>> 0;
      a = temp;
    }
    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  return [a0, b0, c0, d0]
    .map((v) =>
      [0, 8, 16, 24].map((shift) => ((v >>> shift) & 0xff).toString(16).padStart(2, '0')).join('')
    )
    .join('');
}

export async function computeOfflineHashes(text: string): Promise<Record<string, string>> {
  const bytes = new TextEncoder().encode(text);
  const digestHex = async (algo: 'SHA-1' | 'SHA-256' | 'SHA-512') => {
    const buf = await crypto.subtle.digest(algo, bytes);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  };
  const [sha1, sha256, sha512] = await Promise.all([
    digestHex('SHA-1'),
    digestHex('SHA-256'),
    digestHex('SHA-512'),
  ]);
  return {
    MD5: md5Hex(text),
    'SHA-1': sha1,
    'SHA-256': sha256,
    'SHA-512': sha512,
  };
}

