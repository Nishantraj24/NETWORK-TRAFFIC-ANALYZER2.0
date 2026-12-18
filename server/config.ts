import path from 'node:path';

export interface AnalyzerConfig {
  host: string;
  port: number;
  database: string;
  eventLimit: number;
  rateThreshold: number;
  scanThreshold: number;
  window: number;
  cooldown: number;
  watchedPorts: number[];
  apiKey: string;
}

export interface RuleUpdatePayload {
  event_limit?: number;
  rate_threshold?: number;
  scan_threshold?: number;
  window?: number;
  cooldown?: number;
  watched_ports?: number[];
}

export function parseBoundedInt(
  rawValue: string | number | undefined,
  fallback: number,
  low: number,
  high: number,
  label: string,
): number {
  if (rawValue === undefined || rawValue === '') {
    return fallback;
  }
  const num = typeof rawValue === 'number' ? rawValue : Number(rawValue);
  if (!Number.isInteger(num) || num < low || num > high) {
    throw new Error(`${label} must be an integer between ${low} and ${high}`);
  }
  return num;
}

export function validateWatchedPorts(portsInput: unknown): number[] {
  if (!Array.isArray(portsInput)) {
    throw new Error('watched_ports must be an array of port numbers');
  }
  const unique = new Set<number>();
  for (const item of portsInput) {
    const port = typeof item === 'number' ? item : Number(item);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid port in watched_ports: ${String(item)}`);
    }
    unique.add(port);
  }
  if (unique.size > 100) {
    throw new Error('watched_ports can contain at most 100 valid ports');
  }
  return Array.from(unique).sort((a, b) => a - b);
}

export function loadConfigFromEnv(): AnalyzerConfig {
  const host = process.env.NTA_HOST?.trim() || '0.0.0.0';
  const port = parseBoundedInt(
    process.env.PORT ?? process.env.NTA_PORT,
    3000,
    1,
    65535,
    'PORT',
  );
  const dbPath = process.env.NTA_DB?.trim() || path.resolve(process.cwd(), 'state', 'traffic.sqlite3');
  const rawPorts = (process.env.NTA_WATCHED_PORTS ?? '23,31337')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => Number(p));

  return {
    host,
    port,
    database: dbPath,
    eventLimit: parseBoundedInt(process.env.NTA_EVENT_LIMIT, 20000, 100, 100000, 'NTA_EVENT_LIMIT'),
    rateThreshold: parseBoundedInt(process.env.NTA_RATE_THRESHOLD, 30, 2, 1000, 'NTA_RATE_THRESHOLD'),
    scanThreshold: parseBoundedInt(process.env.NTA_SCAN_THRESHOLD, 12, 2, 1000, 'NTA_SCAN_THRESHOLD'),
    window: parseBoundedInt(process.env.NTA_WINDOW, 10, 1, 120, 'NTA_WINDOW'),
    cooldown: parseBoundedInt(process.env.NTA_COOLDOWN, 20, 1, 300, 'NTA_COOLDOWN'),
    watchedPorts: validateWatchedPorts(rawPorts),
    apiKey: process.env.NTA_API_KEY?.trim() || '',
  };
}
