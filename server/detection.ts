import type { AnalyzerConfig } from './config.ts';
import type { PacketRecord } from './models.ts';

export type RuleId = 'RATE' | 'SCAN' | 'WATCH';
export type Severity = 'High' | 'Medium';

export interface RuleDefinition {
  severity: Severity;
  title: string;
  guidance: string;
}

export const RULES: Record<RuleId, RuleDefinition> = {
  RATE: {
    severity: 'High',
    title: 'Traffic spike',
    guidance: 'Review approved traffic baselines and service health; investigate before blocking.',
  },
  SCAN: {
    severity: 'High',
    title: 'Multiple destination ports',
    guidance: 'Check whether the source is an approved scanner or monitoring service.',
  },
  WATCH: {
    severity: 'Medium',
    title: 'Watched destination port',
    guidance: 'Confirm the service and firewall policy; a port alone does not prove compromise.',
  },
};

export interface DetectionObservation {
  rule: RuleId;
  evidence: string;
  alertKey: string;
}

export function evaluatePacket(
  config: AnalyzerConfig,
  packet: PacketRecord,
  rate: number,
  distinctPorts: number,
): DetectionObservation[] {
  const observations: DetectionObservation[] = [];

  if (rate >= config.rateThreshold) {
    observations.push({
      rule: 'RATE',
      evidence: `${rate} packets from source in ${config.window}s (threshold ${config.rateThreshold})`,
      alertKey: packet.src_ip,
    });
  }

  if (distinctPorts >= config.scanThreshold && packet.dst_port !== null) {
    observations.push({
      rule: 'SCAN',
      evidence: `${distinctPorts} distinct destination ports in ${config.window}s (threshold ${config.scanThreshold})`,
      alertKey: `${packet.src_ip}|${packet.dst_ip}`,
    });
  }

  if (packet.dst_port !== null && config.watchedPorts.includes(packet.dst_port)) {
    observations.push({
      rule: 'WATCH',
      evidence: `Destination port ${packet.dst_port} matches the configured watch list`,
      alertKey: `${packet.src_ip}|${packet.dst_port}`,
    });
  }

  return observations;
}
