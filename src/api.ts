import type { AnalyzerState, FilterState, IngestResponse, RulePolicy } from './types';

export function buildFilterQueryString(filters: FilterState, extra?: Record<string, string>): string {
  const params = new URLSearchParams();
  if (filters.source) params.set('source', filters.source);
  if (filters.protocol) params.set('protocol', filters.protocol);
  if (filters.network) params.set('network', filters.network);
  if (filters.ip.trim()) params.set('ip', filters.ip.trim());
  if (filters.port.trim()) params.set('port', filters.port.trim());
  if (filters.search.trim()) params.set('search', filters.search.trim());
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v) params.set(k, v);
    }
  }
  return params.toString();
}

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    cache: 'no-store',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      'X-NTA-Client': 'local',
      ...(init?.headers ?? {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export function fetchState(filters: FilterState, limit = 150): Promise<AnalyzerState> {
  const qs = buildFilterQueryString(filters, { limit: String(limit) });
  return apiJson<AnalyzerState>(`/api/state?${qs}`);
}

export function runDemoScenario(scenario: string): Promise<IngestResponse> {
  return apiJson<IngestResponse>('/api/demo/run', {
    method: 'POST',
    body: JSON.stringify({ scenario }),
  });
}

export function resetTraffic(scope: 'demo' | 'live' | 'all'): Promise<{ removed: number }> {
  return apiJson<{ removed: number }>('/api/reset', {
    method: 'POST',
    body: JSON.stringify({ scope }),
  });
}

export function ingestPacketsJson(payload: unknown): Promise<IngestResponse> {
  return apiJson<IngestResponse>('/api/ingest', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function ingestTsharkLines(lines: string[], network: string, sensor: string): Promise<IngestResponse> {
  return apiJson<IngestResponse>('/api/ingest/tshark', {
    method: 'POST',
    body: JSON.stringify({ lines, network, sensor }),
  });
}

export function updateRulePolicy(payload: {
  rate_threshold: number;
  scan_threshold: number;
  window: number;
  cooldown: number;
  event_limit: number;
  watched_ports: number[];
}): Promise<RulePolicy & { event_limit: number }> {
  return apiJson('/api/config', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export function formatBytes(value: number): string {
  if (value < 1024) return `${value.toLocaleString()} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}
