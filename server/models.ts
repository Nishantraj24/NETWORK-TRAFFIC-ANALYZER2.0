import { isIP } from 'node:net';

export const PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'HTTP', 'DNS', 'TLS', 'OTHER'] as const;
export type Protocol = (typeof PROTOCOLS)[number];

export const SOURCES = ['demo', 'live'] as const;
export type TrafficSource = (typeof SOURCES)[number];

export interface PacketRecord {
  src_ip: string;
  dst_ip: string;
  protocol: Protocol;
  src_port: number | null;
  dst_port: number | null;
  size: number;
  timestamp: string;
  source: TrafficSource;
  network: string;
  sensor: string;
}

const PROTOCOL_ALIASES: Record<string, Protocol> = {
  TCP: 'TCP',
  UDP: 'UDP',
  ICMP: 'ICMP',
  ICMPV6: 'ICMP',
  HTTP: 'HTTP',
  HTTPS: 'TLS',
  TLS: 'TLS',
  SSL: 'TLS',
  DNS: 'DNS',
  OTHER: 'OTHER',
};

const ALLOWED_PACKET_KEYS = new Set([
  'src_ip',
  'dst_ip',
  'protocol',
  'src_port',
  'dst_port',
  'size',
  'timestamp',
  'network',
  'sensor',
  'source',
]);

function cleanLabel(value: unknown, fallback: string, label: string): string {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (typeof value !== 'string') {
    throw new Error(`${label} must be a string`);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 64) {
    throw new Error(`${label} must be 1 to 64 characters`);
  }
  if (!/^[a-zA-Z0-9._:/-]+$/.test(trimmed)) {
    throw new Error(`${label} contains unsupported characters`);
  }
  return trimmed;
}

function parsePort(value: unknown, label: string): number | null {
  if (value === undefined || value === null || value === '') {
    return null;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 65535) {
    throw new Error(`${label} must be an integer from 0 to 65535`);
  }
  return value;
}

function parseSize(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 262144) {
    throw new Error('size must be an integer from 1 to 262144');
  }
  return value;
}

export function normalizeIpAddress(raw: unknown, label: string): string {
  if (typeof raw !== 'string') {
    throw new Error(`${label} must be an IP string`);
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('%') || trimmed.length > 45) {
    throw new Error(`Invalid ${label}`);
  }
  const version = isIP(trimmed);
  if (version === 0) {
    throw new Error(`Invalid IP address for ${label}: ${trimmed}`);
  }
  return version === 6 ? expandOrCanonicalizeIpv6(trimmed) : trimmed;
}

function expandOrCanonicalizeIpv6(ip: string): string {
  return ip.toLowerCase();
}

export function ipv4ToInt(ip: string): number | null {
  if (isIP(ip) !== 4) return null;
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function ipv6ToBigInt(ip: string): bigint | null {
  if (isIP(ip) !== 6) return null;
  const lower = ip.toLowerCase();
  const [leftPart, rightPart] = lower.split('::');
  const parseGroupList = (part: string): number[] => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (const token of tokens) {
      if (token.includes('.')) {
        const v4 = ipv4ToInt(token);
        if (v4 === null) return [];
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        out.push(parseInt(token, 16));
      }
    }
    return out;
  };
  const left = parseGroupList(leftPart ?? '');
  const right = rightPart !== undefined ? parseGroupList(rightPart) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (rightPart === undefined && missing !== 0)) return null;
  const full = [...left, ...Array<number>(missing).fill(0), ...right];
  if (full.length !== 8) return null;
  let value = 0n;
  for (const group of full) {
    value = (value << 16n) | BigInt(group & 0xffff);
  }
  return value;
}

export function ipMatchesCidr(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf('/');
  if (slashIdx === -1) return false;
  const baseIp = cidr.slice(0, slashIdx).trim();
  const prefixRaw = cidr.slice(slashIdx + 1).trim();
  const prefix = Number(prefixRaw);
  const ipVer = isIP(ip);
  const baseVer = isIP(baseIp);
  if (ipVer === 0 || ipVer !== baseVer || !Number.isInteger(prefix)) {
    return false;
  }
  if (ipVer === 4) {
    if (prefix < 0 || prefix > 32) return false;
    const ipNum = ipv4ToInt(ip);
    const baseNum = ipv4ToInt(baseIp);
    if (ipNum === null || baseNum === null) return false;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (ipNum & mask) === (baseNum & mask);
  }
  if (prefix < 0 || prefix > 128) return false;
  const ipBig = ipv6ToBigInt(ip);
  const baseBig = ipv6ToBigInt(baseIp);
  if (ipBig === null || baseBig === null) return false;
  const shift = BigInt(128 - prefix);
  return (ipBig >> shift) === (baseBig >> shift);
}

export function classifyIpScope(ip: string): string {
  const ver = isIP(ip);
  if (ver === 4) {
    if (ipMatchesCidr(ip, '127.0.0.0/8')) return 'IPv4 Loopback';
    if (ipMatchesCidr(ip, '10.0.0.0/8') || ipMatchesCidr(ip, '172.16.0.0/12') || ipMatchesCidr(ip, '192.168.0.0/16')) {
      return 'IPv4 Private LAN';
    }
    if (ipMatchesCidr(ip, '100.64.0.0/10')) return 'IPv4 CGNAT';
    if (ipMatchesCidr(ip, '169.254.0.0/16')) return 'IPv4 Link-Local';
    if (
      ipMatchesCidr(ip, '192.0.2.0/24') ||
      ipMatchesCidr(ip, '198.51.100.0/24') ||
      ipMatchesCidr(ip, '203.0.113.0/24')
    ) {
      return 'IPv4 Documentation';
    }
    return 'IPv4 Public';
  }
  if (ver === 6) {
    if (ipMatchesCidr(ip, '::1/128')) return 'IPv6 Loopback';
    if (ipMatchesCidr(ip, 'fc00::/7')) return 'IPv6 Unique Local';
    if (ipMatchesCidr(ip, 'fe80::/10')) return 'IPv6 Link-Local';
    if (ipMatchesCidr(ip, '2001:db8::/32')) return 'IPv6 Documentation';
    return 'IPv6 Global';
  }
  return 'Unknown';
}

export function inferNetworkName(srcIp: string, dstIp: string, explicitNetwork?: string): string {
  if (explicitNetwork && explicitNetwork !== 'default') {
    return explicitNetwork;
  }
  const srcScope = classifyIpScope(srcIp);
  const dstScope = classifyIpScope(dstIp);
  if (srcScope === 'IPv4 Documentation' || dstScope === 'IPv4 Documentation') {
    return 'doc-lab-v4';
  }
  if (srcScope === 'IPv6 Documentation' || dstScope === 'IPv6 Documentation') {
    return 'doc-lab-v6';
  }
  if (srcScope === 'IPv4 Private LAN' || dstScope === 'IPv4 Private LAN') {
    return 'private-lan';
  }
  if (srcScope === 'IPv4 Loopback' || srcScope === 'IPv6 Loopback') {
    return 'loopback';
  }
  if (srcScope.startsWith('IPv6') || dstScope.startsWith('IPv6')) {
    return 'ipv6-network';
  }
  return 'public-wan';
}

export function parsePacket(
  raw: unknown,
  defaultSource: TrafficSource,
  batchNetwork?: string,
  batchSensor?: string,
): PacketRecord {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Packet record must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_PACKET_KEYS.has(key)) {
      throw new Error(`Unknown field "${key}"; only packet metadata is accepted`);
    }
  }

  const srcIp = normalizeIpAddress(obj.src_ip, 'src_ip');
  const dstIp = normalizeIpAddress(obj.dst_ip, 'dst_ip');

  if (typeof obj.protocol !== 'string') {
    throw new Error('protocol must be a string');
  }
  const protocol = PROTOCOL_ALIASES[obj.protocol.trim().toUpperCase()];
  if (!protocol) {
    throw new Error(`Unsupported protocol "${obj.protocol}"`);
  }

  const srcPort = parsePort(obj.src_port, 'src_port');
  const dstPort = parsePort(obj.dst_port, 'dst_port');
  if (protocol === 'ICMP' && (srcPort !== null || dstPort !== null)) {
    throw new Error('ICMP packets do not carry transport ports');
  }

  const size = parseSize(obj.size);

  let parsedDate: Date;
  if (obj.timestamp === undefined || obj.timestamp === null || obj.timestamp === '') {
    parsedDate = new Date();
  } else if (typeof obj.timestamp === 'number' && Number.isFinite(obj.timestamp)) {
    const ms = obj.timestamp > 1e12 ? obj.timestamp : obj.timestamp * 1000;
    parsedDate = new Date(ms);
  } else if (typeof obj.timestamp === 'string') {
    const tsStr = obj.timestamp.trim();
    if (tsStr.length > 40) {
      throw new Error('Invalid timestamp length');
    }
    if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(tsStr)) {
      throw new Error('Timestamp must include a timezone offset or Z');
    }
    parsedDate = new Date(tsStr);
  } else {
    throw new Error('Invalid timestamp format');
  }

  if (Number.isNaN(parsedDate.getTime())) {
    throw new Error('Unparseable timestamp');
  }

  const source: TrafficSource = defaultSource;
  const rawNetwork = cleanLabel(obj.network, batchNetwork || 'default', 'network');
  const network = inferNetworkName(srcIp, dstIp, rawNetwork);
  const sensor = cleanLabel(obj.sensor, batchSensor || (source === 'demo' ? 'simulator' : 'api-ingest'), 'sensor');

  return {
    src_ip: srcIp,
    dst_ip: dstIp,
    protocol,
    src_port: srcPort,
    dst_port: dstPort,
    size,
    timestamp: parsedDate.toISOString(),
    source,
    network,
    sensor,
  };
}
