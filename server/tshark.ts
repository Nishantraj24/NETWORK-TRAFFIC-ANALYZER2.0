import { isIP } from 'node:net';
import type { RawPacketInput } from './demo.ts';

const PROTOCOL_TAGS: Array<[string, string]> = [
  ['dns', 'DNS'],
  ['http', 'HTTP'],
  ['tls', 'TLS'],
  ['icmp', 'ICMP'],
  ['icmpv6', 'ICMP'],
  ['tcp', 'TCP'],
  ['udp', 'UDP'],
];

/**
 * Decodes a tab-separated TShark output line matching fields:
 * frame.time_epoch, ip.src, ipv6.src, ip.dst, ipv6.dst,
 * tcp.srcport, udp.srcport, tcp.dstport, udp.dstport,
 * frame.len, frame.protocols
 */
export function decodeTsharkLine(
  line: string,
  network = 'tshark-live',
  sensor = 'tshark',
): RawPacketInput | null {
  const cols = line.replace(/\r?\n$/, '').split('\t');
  if (cols.length !== 11) {
    return null;
  }
  const [epoch, src4, src6, dst4, dst6, tcpS, udpS, tcpD, udpD, lengthStr, protocolsStr] = cols;
  const srcRaw = src4 || src6;
  const dstRaw = dst4 || dst6;
  if (!srcRaw || !dstRaw || isIP(srcRaw) === 0 || isIP(dstRaw) === 0) {
    return null;
  }

  const tokens = new Set(protocolsStr.toLowerCase().split(':'));
  let proto = 'OTHER';
  for (const [tag, label] of PROTOCOL_TAGS) {
    if (tokens.has(tag)) {
      proto = label;
      break;
    }
  }

  let sport = tcpS || udpS;
  let dport = tcpD || udpD;
  if (proto === 'ICMP') {
    sport = '';
    dport = '';
  }

  const epochSec = Number(epoch);
  const size = Number(lengthStr);
  if (!Number.isFinite(epochSec) || !Number.isInteger(size) || size < 1) {
    return null;
  }

  return {
    src_ip: srcRaw,
    dst_ip: dstRaw,
    protocol: proto,
    src_port: sport ? Number(sport) : null,
    dst_port: dport ? Number(dport) : null,
    size,
    timestamp: new Date(epochSec * 1000).toISOString(),
    network,
    sensor,
  };
}
