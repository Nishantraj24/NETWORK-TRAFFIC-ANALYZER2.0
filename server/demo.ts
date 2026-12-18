export const SCENARIOS = ['baseline', 'spike', 'scan', 'watched', 'all'] as const;
export type DemoScenarioName = (typeof SCENARIOS)[number];

export interface RawPacketInput {
  src_ip: string;
  dst_ip: string;
  protocol: string;
  src_port: number | null;
  dst_port: number | null;
  size: number;
  timestamp: string;
  network?: string;
  sensor?: string;
}

function makeTimestamp(offsetMs: number): string {
  return new Date(Date.now() - offsetMs).toISOString();
}

function buildBaselineScenario(): RawPacketInput[] {
  const clients = ['192.0.2.10', '192.0.2.14', '192.0.2.25', '198.51.100.12', '2001:db8:1::10'];
  const servers = ['198.51.100.40', '203.0.113.8', '203.0.113.53', '2001:db8:2::443'];
  const templates: Array<{ protocol: string; dstPort: number | null; size: number; network: string }> = [
    { protocol: 'TLS', dstPort: 443, size: 1280, network: 'corp-lan' },
    { protocol: 'HTTPS', dstPort: 443, size: 940, network: 'corp-lan' },
    { protocol: 'DNS', dstPort: 53, size: 78, network: 'edge-dns' },
    { protocol: 'HTTP', dstPort: 80, size: 620, network: 'dmz-web' },
    { protocol: 'UDP', dstPort: 123, size: 90, network: 'corp-lan' },
    { protocol: 'TCP', dstPort: 8443, size: 480, network: 'cloud-vpc' },
    { protocol: 'ICMP', dstPort: null, size: 64, network: 'edge-wan' },
  ];

  const packets: RawPacketInput[] = [];
  for (let i = 0; i < 60; i++) {
    const src = clients[i % clients.length];
    const isV6 = src.includes(':');
    const dst = isV6 ? '2001:db8:2::443' : servers[i % 3];
    const tpl = isV6 && templates[i % templates.length].protocol === 'ICMP'
      ? templates[0]
      : templates[i % templates.length];

    packets.push({
      src_ip: src,
      dst_ip: dst,
      protocol: tpl.protocol,
      src_port: tpl.protocol === 'ICMP' ? null : 49152 + ((i * 73) % 14000),
      dst_port: tpl.dstPort,
      size: tpl.size + ((i * 19) % 240),
      timestamp: makeTimestamp((60 - i) * 350),
      network: tpl.network,
      sensor: 'demo-simulator',
    });
  }
  return packets;
}

function buildSpikeScenario(): RawPacketInput[] {
  const packets: RawPacketInput[] = [];
  for (let i = 0; i < 42; i++) {
    packets.push({
      src_ip: '198.51.100.77',
      dst_ip: '203.0.113.20',
      protocol: i % 3 === 0 ? 'UDP' : 'TCP',
      src_port: 51000 + i,
      dst_port: 443,
      size: 512 + (i % 64),
      timestamp: makeTimestamp((42 - i) * 40),
      network: 'dmz-web',
      sensor: 'demo-simulator',
    });
  }
  return packets;
}

function buildScanScenario(): RawPacketInput[] {
  const targetPorts = [21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 1433, 3306, 5432, 8080, 8443];
  return targetPorts.map((port, idx) => ({
    src_ip: '203.0.113.99',
    dst_ip: '192.0.2.50',
    protocol: 'TCP',
    src_port: 41200 + idx,
    dst_port: port,
    size: 64,
    timestamp: makeTimestamp((targetPorts.length - idx) * 90),
    network: 'corp-lan',
    sensor: 'demo-simulator',
  }));
}

function buildWatchedScenario(): RawPacketInput[] {
  return [
    {
      src_ip: '192.0.2.88',
      dst_ip: '198.51.100.105',
      protocol: 'TCP',
      src_port: 55412,
      dst_port: 23,
      size: 74,
      timestamp: makeTimestamp(120),
      network: 'ot-segment',
      sensor: 'demo-simulator',
    },
  ];
}

export function getDemoScenarioPackets(name: string): RawPacketInput[] {
  if (!SCENARIOS.includes(name as DemoScenarioName)) {
    throw new Error('Unknown simulation scenario');
  }
  switch (name as DemoScenarioName) {
    case 'baseline':
      return buildBaselineScenario();
    case 'spike':
      return buildSpikeScenario();
    case 'scan':
      return buildScanScenario();
    case 'watched':
      return buildWatchedScenario();
    case 'all':
      return [
        ...buildBaselineScenario(),
        ...buildSpikeScenario(),
        ...buildScanScenario(),
        ...buildWatchedScenario(),
      ];
  }
}
