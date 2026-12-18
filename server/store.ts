import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  type AnalyzerConfig,
  type RuleUpdatePayload,
  parseBoundedInt,
  validateWatchedPorts,
} from './config.ts';
import { RULES, evaluatePacket } from './detection.ts';
import {
  PROTOCOLS,
  SOURCES,
  type PacketRecord,
  type TrafficSource,
  ipMatchesCidr,
  normalizeIpAddress,
} from './models.ts';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS packets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  observed REAL NOT NULL,
  source TEXT NOT NULL,
  network TEXT NOT NULL DEFAULT 'default',
  sensor TEXT NOT NULL DEFAULT 'api-ingest',
  src_ip TEXT NOT NULL,
  dst_ip TEXT NOT NULL,
  protocol TEXT NOT NULL,
  src_port INTEGER,
  dst_port INTEGER,
  size INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS packet_window ON packets(source, src_ip, observed);
CREATE INDEX IF NOT EXISTS packet_network ON packets(network, observed);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  packet_id INTEGER NOT NULL REFERENCES packets(id) ON DELETE CASCADE,
  observed REAL NOT NULL,
  source TEXT NOT NULL,
  network TEXT NOT NULL DEFAULT 'default',
  rule TEXT NOT NULL,
  alert_key TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  evidence TEXT NOT NULL,
  guidance TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_window ON alerts(source, rule, alert_key, observed);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;

export interface StateQuery {
  source?: string;
  protocol?: string;
  ip?: string;
  port?: string;
  network?: string;
  severity?: string;
  search?: string;
  limit?: string;
}

export interface IngestResult {
  accepted: number;
  alerts_created: number;
  networks: string[];
}

function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export class Store {
  private db: DatabaseSync;
  private cfg: AnalyzerConfig;

  constructor(config: AnalyzerConfig) {
    this.cfg = { ...config, watchedPorts: [...config.watchedPorts] };
    const dbDir = path.dirname(config.database);
    fs.mkdirSync(dbDir, { recursive: true });
    this.db = new DatabaseSync(config.database);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec(SCHEMA);
    this.db.function('ip_in_cidr', { deterministic: true }, (ip: unknown, cidr: unknown) => {
      if (typeof ip !== 'string' || typeof cidr !== 'string') return 0;
      return ipMatchesCidr(ip, cidr) ? 1 : 0;
    });
    this.loadPersistedSettings();
  }

  private loadPersistedSettings(): void {
    const rows = this.db.prepare('SELECT key, value FROM settings').all() as Array<{
      key: string;
      value: string;
    }>;
    for (const row of rows) {
      try {
        if (row.key === 'rate_threshold') {
          this.cfg.rateThreshold = parseBoundedInt(row.value, this.cfg.rateThreshold, 2, 1000, 'rate_threshold');
        } else if (row.key === 'scan_threshold') {
          this.cfg.scanThreshold = parseBoundedInt(row.value, this.cfg.scanThreshold, 2, 1000, 'scan_threshold');
        } else if (row.key === 'window') {
          this.cfg.window = parseBoundedInt(row.value, this.cfg.window, 1, 120, 'window');
        } else if (row.key === 'cooldown') {
          this.cfg.cooldown = parseBoundedInt(row.value, this.cfg.cooldown, 1, 300, 'cooldown');
        } else if (row.key === 'event_limit') {
          this.cfg.eventLimit = parseBoundedInt(row.value, this.cfg.eventLimit, 100, 100000, 'event_limit');
        } else if (row.key === 'watched_ports') {
          this.cfg.watchedPorts = validateWatchedPorts(JSON.parse(row.value));
        }
      } catch {
        // Ignore invalid persisted override
      }
    }
  }

  getConfig(): AnalyzerConfig {
    return {
      ...this.cfg,
      watchedPorts: [...this.cfg.watchedPorts],
    };
  }

  updateRules(payload: RuleUpdatePayload): AnalyzerConfig {
    const next = this.getConfig();
    if (payload.rate_threshold !== undefined) {
      next.rateThreshold = parseBoundedInt(payload.rate_threshold, next.rateThreshold, 2, 1000, 'rate_threshold');
    }
    if (payload.scan_threshold !== undefined) {
      next.scanThreshold = parseBoundedInt(payload.scan_threshold, next.scanThreshold, 2, 1000, 'scan_threshold');
    }
    if (payload.window !== undefined) {
      next.window = parseBoundedInt(payload.window, next.window, 1, 120, 'window');
    }
    if (payload.cooldown !== undefined) {
      next.cooldown = parseBoundedInt(payload.cooldown, next.cooldown, 1, 300, 'cooldown');
    }
    if (payload.event_limit !== undefined) {
      next.eventLimit = parseBoundedInt(payload.event_limit, next.eventLimit, 100, 100000, 'event_limit');
    }
    if (payload.watched_ports !== undefined) {
      next.watchedPorts = validateWatchedPorts(payload.watched_ports);
    }

    const upsert = this.db.prepare(
      'INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
    );
    this.db.exec('BEGIN');
    try {
      upsert.run('rate_threshold', String(next.rateThreshold));
      upsert.run('scan_threshold', String(next.scanThreshold));
      upsert.run('window', String(next.window));
      upsert.run('cooldown', String(next.cooldown));
      upsert.run('event_limit', String(next.eventLimit));
      upsert.run('watched_ports', JSON.stringify(next.watchedPorts));
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    this.cfg = next;
    return this.getConfig();
  }

  ingest(packets: PacketRecord[]): IngestResult {
    if (!Array.isArray(packets) || packets.length < 1 || packets.length > 500) {
      throw new Error('Batch must contain 1 to 500 metadata records');
    }

    const insertPacket = this.db.prepare(
      `INSERT INTO packets(timestamp, observed, source, network, sensor, src_ip, dst_ip, protocol, src_port, dst_port, size)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const countRate = this.db.prepare(
      'SELECT COUNT(*) AS cnt FROM packets WHERE source = ? AND src_ip = ? AND observed >= ? AND observed <= ?',
    );
    const countPorts = this.db.prepare(
      `SELECT COUNT(DISTINCT dst_port) AS cnt
       FROM packets
       WHERE source = ? AND src_ip = ? AND dst_ip = ? AND dst_port IS NOT NULL AND observed >= ? AND observed <= ?`,
    );
    const checkCooldown = this.db.prepare(
      'SELECT 1 FROM alerts WHERE source = ? AND rule = ? AND alert_key = ? AND observed >= ? AND observed <= ? LIMIT 1',
    );
    const insertAlert = this.db.prepare(
      `INSERT INTO alerts(packet_id, observed, source, network, rule, alert_key, severity, title, evidence, guidance)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const pruneOld = this.db.prepare(
      'DELETE FROM packets WHERE id <= COALESCE((SELECT id FROM packets ORDER BY id DESC LIMIT 1 OFFSET ?), -1)',
    );

    let generated = 0;
    const networkSet = new Set<string>();

    this.db.exec('BEGIN');
    try {
      for (const p of packets) {
        const now = Date.now() / 1000;
        networkSet.add(p.network);
        const info = insertPacket.run(
          p.timestamp,
          now,
          p.source,
          p.network,
          p.sensor,
          p.src_ip,
          p.dst_ip,
          p.protocol,
          p.src_port,
          p.dst_port,
          p.size,
        );
        const packetId = Number(info.lastInsertRowid);
        const after = now - this.cfg.window;
        const rateRow = countRate.get(p.source, p.src_ip, after, now) as { cnt: number };
        const portsRow = countPorts.get(p.source, p.src_ip, p.dst_ip, after, now) as { cnt: number };

        const observations = evaluatePacket(this.cfg, p, rateRow.cnt, portsRow.cnt);
        for (const obs of observations) {
          const existing = checkCooldown.get(p.source, obs.rule, obs.alertKey, now - this.cfg.cooldown, now);
          if (existing) {
            continue;
          }
          const ruleMeta = RULES[obs.rule];
          insertAlert.run(
            packetId,
            now,
            p.source,
            p.network,
            obs.rule,
            obs.alertKey,
            ruleMeta.severity,
            ruleMeta.title,
            obs.evidence,
            ruleMeta.guidance,
          );
          generated += 1;
        }
      }
      pruneOld.run(this.cfg.eventLimit);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      accepted: packets.length,
      alerts_created: generated,
      networks: Array.from(networkSet),
    };
  }

  reset(scope: 'demo' | 'live' | 'all' = 'demo'): { removed: number } {
    if (scope === 'all') {
      const res = this.db.prepare('DELETE FROM packets').run();
      return { removed: Number(res.changes) };
    }
    if (scope !== 'demo' && scope !== 'live') {
      throw new Error('Invalid reset scope');
    }
    const res = this.db.prepare('DELETE FROM packets WHERE source = ?').run(scope);
    return { removed: Number(res.changes) };
  }

  private buildFilters(query: StateQuery): { where: string; args: Array<string | number> } {
    const conditions: string[] = [];
    const args: Array<string | number> = [];

    if (query.source) {
      if (!SOURCES.includes(query.source as TrafficSource)) {
        throw new Error('Invalid source filter');
      }
      conditions.push('p.source = ?');
      args.push(query.source);
    }

    if (query.protocol) {
      const proto = query.protocol.toUpperCase();
      if (!PROTOCOLS.includes(proto as (typeof PROTOCOLS)[number])) {
        throw new Error('Invalid protocol filter');
      }
      conditions.push('p.protocol = ?');
      args.push(proto);
    }

    if (query.network) {
      const net = query.network.trim();
      if (net.length > 64) {
        throw new Error('Invalid network filter');
      }
      conditions.push('p.network = ?');
      args.push(net);
    }

    if (query.ip) {
      const ipFilter = query.ip.trim();
      if (ipFilter.includes('/')) {
        const [base, prefix] = ipFilter.split('/');
        const cleanBase = normalizeIpAddress(base, 'ip');
        const prefixNum = Number(prefix);
        if (!Number.isInteger(prefixNum) || prefixNum < 0 || prefixNum > 128) {
          throw new Error('Invalid CIDR prefix');
        }
        const normalizedCidr = `${cleanBase}/${prefixNum}`;
        conditions.push('(ip_in_cidr(p.src_ip, ?) = 1 OR ip_in_cidr(p.dst_ip, ?) = 1)');
        args.push(normalizedCidr, normalizedCidr);
      } else {
        const normalizedIp = normalizeIpAddress(ipFilter, 'ip');
        conditions.push('(p.src_ip = ? OR p.dst_ip = ?)');
        args.push(normalizedIp, normalizedIp);
      }
    }

    if (query.port !== undefined && query.port !== '') {
      const port = Number(query.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw new Error('Invalid port filter');
      }
      conditions.push('(p.src_port = ? OR p.dst_port = ?)');
      args.push(port, port);
    }

    if (query.search) {
      const term = query.search.trim();
      if (term.length > 80) {
        throw new Error('Search query too long');
      }
      if (term) {
        const like = `%${term}%`;
        conditions.push('(p.src_ip LIKE ? OR p.dst_ip LIKE ? OR p.network LIKE ? OR p.sensor LIKE ?)');
        args.push(like, like, like, like);
      }
    }

    return {
      where: conditions.length ? ` WHERE ${conditions.join(' AND ')}` : '',
      args,
    };
  }

  state(query: StateQuery = {}) {
    const { where, args } = this.buildFilters(query);
    const limitRaw = query.limit ? Number(query.limit) : 100;
    if (!Number.isInteger(limitRaw) || limitRaw < 1 || limitRaw > 500) {
      throw new Error('Limit must be 1 to 500');
    }

    const totals = this.db
      .prepare(
        `SELECT COUNT(*) AS packets,
                COALESCE(SUM(size), 0) AS bytes,
                COUNT(DISTINCT src_ip) AS active_ips,
                COUNT(DISTINCT network) AS active_networks
         FROM packets p${where}`,
      )
      .get(...args) as { packets: number; bytes: number; active_ips: number; active_networks: number };

    const alertCountRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM alerts a JOIN packets p ON p.id = a.packet_id${where}`)
      .get(...args) as { cnt: number };

    const highCountRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM alerts a JOIN packets p ON p.id = a.packet_id${where}${
          where ? ' AND ' : ' WHERE '
        }a.severity = 'High'`,
      )
      .get(...args) as { cnt: number };

    const packets = this.db
      .prepare(
        `SELECT p.id, p.timestamp, p.source, p.network, p.sensor, p.src_ip, p.dst_ip, p.protocol, p.src_port, p.dst_port, p.size
         FROM packets p${where}
         ORDER BY p.id DESC
         LIMIT ?`,
      )
      .all(...args, limitRaw);

    let alertWhere = where;
    const alertArgs = [...args];
    if (query.severity) {
      if (query.severity !== 'High' && query.severity !== 'Medium') {
        throw new Error('Invalid severity filter');
      }
      alertWhere += `${alertWhere ? ' AND ' : ' WHERE '}a.severity = ?`;
      alertArgs.push(query.severity);
    }

    const alerts = this.db
      .prepare(
        `SELECT a.id, a.packet_id, a.source, a.network, a.rule, a.severity, a.title, a.evidence, a.guidance,
                p.timestamp, p.src_ip, p.dst_ip, p.dst_port
         FROM alerts a
         JOIN packets p ON p.id = a.packet_id${alertWhere}
         ORDER BY a.id DESC
         LIMIT 100`,
      )
      .all(...alertArgs);

    const protocols = this.db
      .prepare(
        `SELECT p.protocol, COUNT(*) AS count
         FROM packets p${where}
         GROUP BY p.protocol
         ORDER BY count DESC`,
      )
      .all(...args);

    const topIps = this.db
      .prepare(
        `SELECT p.src_ip AS ip, COUNT(*) AS count, SUM(p.size) AS bytes
         FROM packets p${where}
         GROUP BY p.src_ip
         ORDER BY count DESC
         LIMIT 6`,
      )
      .all(...args);

    const networks = this.db
      .prepare(
        `SELECT p.network,
                COUNT(*) AS packets,
                COALESCE(SUM(p.size), 0) AS bytes,
                COUNT(DISTINCT p.src_ip) AS sources,
                (SELECT COUNT(*) FROM alerts al JOIN packets pk ON pk.id = al.packet_id WHERE pk.network = p.network) AS alerts
         FROM packets p${where}
         GROUP BY p.network
         ORDER BY packets DESC`,
      )
      .all(...args);

    const timelineRaw = this.db
      .prepare(
        `SELECT CAST(p.observed / 5 AS INTEGER) * 5 AS bucket, COUNT(*) AS count
         FROM packets p${where}
         GROUP BY bucket
         ORDER BY bucket DESC
         LIMIT 24`,
      )
      .all(...args) as Array<{ bucket: number; count: number }>;

    return {
      totals: {
        packets: totals.packets,
        bytes: totals.bytes,
        active_ips: totals.active_ips,
        active_networks: totals.active_networks,
        alerts: alertCountRow.cnt,
        high: highCountRow.cnt,
      },
      packets,
      alerts,
      protocols,
      top_ips: topIps,
      networks,
      timeline: timelineRaw.reverse(),
      retention: this.cfg.eventLimit,
      rules: {
        rate: this.cfg.rateThreshold,
        scan: this.cfg.scanThreshold,
        window: this.cfg.window,
        cooldown: this.cfg.cooldown,
        watched_ports: [...this.cfg.watchedPorts],
      },
    };
  }

  networksSummary() {
    return this.db
      .prepare(
        `SELECT p.network,
                COUNT(*) AS packets,
                COALESCE(SUM(p.size), 0) AS bytes,
                COUNT(DISTINCT p.src_ip) AS unique_sources,
                MAX(p.timestamp) AS last_seen,
                (SELECT COUNT(*) FROM alerts a WHERE a.network = p.network) AS alerts
         FROM packets p
         GROUP BY p.network
         ORDER BY packets DESC`,
      )
      .all();
  }

  csv(query: StateQuery = {}): string {
    const { where, args } = this.buildFilters(query);
    const rows = this.db
      .prepare(
        `SELECT p.id, p.timestamp, p.source, p.network, p.sensor, p.src_ip, p.dst_ip, p.protocol, p.src_port, p.dst_port, p.size
         FROM packets p${where}
         ORDER BY p.id ASC`,
      )
      .all(...args) as Array<Record<string, unknown>>;

    const headers = ['id', 'timestamp', 'source', 'network', 'sensor', 'src_ip', 'dst_ip', 'protocol', 'src_port', 'dst_port', 'size'];
    const lines = [headers.join(',')];
    for (const row of rows) {
      lines.push(headers.map((h) => escapeCsvCell(row[h])).join(','));
    }
    return lines.join('\r\n') + '\r\n';
  }
}
