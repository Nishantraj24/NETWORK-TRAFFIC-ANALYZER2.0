export type ViewTab = 'overview' | 'packets' | 'alerts' | 'networks';

export interface PacketItem {
  id: number;
  timestamp: string;
  source: 'demo' | 'live';
  network: string;
  sensor: string;
  src_ip: string;
  dst_ip: string;
  protocol: string;
  src_port: number | null;
  dst_port: number | null;
  size: number;
}

export interface AlertItem {
  id: number;
  packet_id: number;
  source: 'demo' | 'live';
  network: string;
  rule: 'RATE' | 'SCAN' | 'WATCH';
  severity: 'High' | 'Medium';
  title: string;
  evidence: string;
  guidance: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number | null;
}

export interface ProtocolStat {
  protocol: string;
  count: number;
}

export interface TopIpStat {
  ip: string;
  count: number;
  bytes: number;
}

export interface NetworkStat {
  network: string;
  packets: number;
  bytes: number;
  sources: number;
  alerts: number;
}

export interface TimelineBucket {
  bucket: number;
  count: number;
}

export interface RulePolicy {
  rate: number;
  scan: number;
  window: number;
  cooldown: number;
  watched_ports: number[];
}

export interface AnalyzerTotals {
  packets: number;
  bytes: number;
  active_ips: number;
  active_networks: number;
  alerts: number;
  high: number;
}

export interface AnalyzerState {
  totals: AnalyzerTotals;
  packets: PacketItem[];
  alerts: AlertItem[];
  protocols: ProtocolStat[];
  top_ips: TopIpStat[];
  networks: NetworkStat[];
  timeline: TimelineBucket[];
  retention: number;
  rules: RulePolicy;
}

export interface FilterState {
  source: string;
  protocol: string;
  network: string;
  ip: string;
  port: string;
  search: string;
}

export interface IngestResponse {
  accepted: number;
  alerts_created: number;
  networks: string[];
}
