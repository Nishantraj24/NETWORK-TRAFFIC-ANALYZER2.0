import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { loadConfigFromEnv } from './server/config.ts';
import { getDemoScenarioPackets } from './server/demo.ts';
import { parsePacket } from './server/models.ts';
import { renderClientScript, renderDemoSimulatorScript, renderLiveCaptureScript } from './server/scripts.ts';
import { type StateQuery, Store } from './server/store.ts';
import { decodeTsharkLine } from './server/tshark.ts';

const config = loadConfigFromEnv();
const store = new Store(config);
const startedAt = Date.now();

const sseClients = new Set<Response>();

function broadcastStateUpdate(reason: string): void {
  const payload = `event: update\ndata: ${JSON.stringify({ reason, ts: Date.now() })}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

function getBaseUrl(req: Request): string {
  const envUrl = process.env.APP_URL?.trim();
  if (envUrl && envUrl !== 'MY_APP_URL') {
    return envUrl.replace(/\/$/, '');
  }
  const proto = req.protocol || 'http';
  const host = req.get('host') || `localhost:${config.port}`;
  return `${proto}://${host}`;
}

function extractQueryFilters(req: Request): StateQuery {
  const q = req.query;
  const pick = (key: string): string | undefined => {
    const v = q[key];
    if (v === undefined) return undefined;
    if (typeof v !== 'string') {
      throw new Error(`Invalid query parameter "${key}"`);
    }
    return v;
  };
  return {
    source: pick('source'),
    protocol: pick('protocol'),
    ip: pick('ip'),
    port: pick('port'),
    network: pick('network'),
    severity: pick('severity'),
    search: pick('search'),
    limit: pick('limit'),
  };
}

function checkOptionalApiKey(req: Request, res: Response, next: NextFunction): void {
  const expectedKey = store.getConfig().apiKey;
  if (!expectedKey) {
    next();
    return;
  }
  // Same-origin browser requests from the dashboard UI are allowed when X-NTA-Client=ui
  // unless an explicit remote token is presented; external collectors pass Bearer or X-API-Key.
  const authHeader = req.get('authorization') || '';
  const apiKeyHeader = req.get('x-api-key') || '';
  const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const provided = bearerToken || apiKeyHeader.trim();

  if (provided && crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expectedKey).subarray(0, provided.length)) && provided.length === expectedKey.length) {
    next();
    return;
  }
  res.status(401).json({ error: 'Valid API key required (Authorization: Bearer <key> or X-API-Key)' });
}

async function createApp() {
  const app = express();
  app.set('trust proxy', true);

  // Security headers across all responses
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Cross-network API CORS middleware
  app.use(['/api', '/health'], (req, res, next) => {
    const origin = req.get('origin');
    const isKeyProtected = Boolean(store.getConfig().apiKey);
    if (origin) {
      if (!isKeyProtected) {
        res.setHeader('Access-Control-Allow-Origin', '*');
      } else {
        const selfOrigin = `${req.protocol}://${req.get('host')}`;
        if (origin === selfOrigin) {
          res.setHeader('Access-Control-Allow-Origin', origin);
          res.setHeader('Vary', 'Origin');
        }
      }
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-NTA-Client');
    }
    res.setHeader('Cache-Control', 'no-store');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.use('/api', express.json({ limit: '1mb' }));
  app.use('/api/ingest/tshark', express.text({ type: 'text/plain', limit: '1mb' }));

  app.get('/health', (_req, res) => {
    const cfg = store.getConfig();
    res.json({
      status: 'ok',
      service: 'network-traffic-analyzer',
      uptime_seconds: Math.floor((Date.now() - startedAt) / 1000),
      retention_limit: cfg.eventLimit,
      auth_required: Boolean(cfg.apiKey),
      networks_supported: ['IPv4', 'IPv6', 'LAN', 'WAN', 'Cloud-VPC', 'Loopback', 'TShark'],
    });
  });

  app.get('/api/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
    sseClients.add(res);

    const heartbeat = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(heartbeat);
        sseClients.delete(res);
      }
    }, 20000);

    req.on('close', () => {
      clearInterval(heartbeat);
      sseClients.delete(res);
    });
  });

  app.get('/api/state', (req, res) => {
    try {
      const filters = extractQueryFilters(req);
      res.json(store.state(filters));
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid query' });
    }
  });

  app.get('/api/packets', (req, res) => {
    try {
      const filters = extractQueryFilters(req);
      const data = store.state(filters);
      res.json({ totals: data.totals, packets: data.packets });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid query' });
    }
  });

  app.get('/api/alerts', (req, res) => {
    try {
      const filters = extractQueryFilters(req);
      const data = store.state(filters);
      res.json({ totals: data.totals, alerts: data.alerts, rules: data.rules });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid query' });
    }
  });

  app.get('/api/networks', (_req, res) => {
    res.json({ networks: store.networksSummary() });
  });

  app.get('/api/config', (_req, res) => {
    const cfg = store.getConfig();
    res.json({
      event_limit: cfg.eventLimit,
      rate_threshold: cfg.rateThreshold,
      scan_threshold: cfg.scanThreshold,
      window: cfg.window,
      cooldown: cfg.cooldown,
      watched_ports: cfg.watchedPorts,
      auth_required: Boolean(cfg.apiKey),
    });
  });

  app.put('/api/config', checkOptionalApiKey, (req, res) => {
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        res.status(400).json({ error: 'Expected JSON object' });
        return;
      }
      const updated = store.updateRules(req.body);
      broadcastStateUpdate('config');
      res.json({
        event_limit: updated.eventLimit,
        rate_threshold: updated.rateThreshold,
        scan_threshold: updated.scanThreshold,
        window: updated.window,
        cooldown: updated.cooldown,
        watched_ports: updated.watchedPorts,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid configuration' });
    }
  });

  app.post('/api/ingest', checkOptionalApiKey, (req, res) => {
    try {
      const body = req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.status(400).json({ error: 'Expected JSON object' });
        return;
      }

      const batchNetwork = typeof body.network === 'string' ? body.network : undefined;
      const batchSensor = typeof body.sensor === 'string' ? body.sensor : undefined;
      const source = body.source === 'demo' ? 'demo' : 'live';

      let rawList: unknown[];
      if (Array.isArray(body.packets)) {
        rawList = body.packets;
      } else if ('src_ip' in body && 'dst_ip' in body) {
        rawList = [body];
      } else {
        res.status(400).json({ error: 'Request must include a "packets" array or a single packet object' });
        return;
      }

      const parsed = rawList.map((item) => parsePacket(item, source, batchNetwork, batchSensor));
      const result = store.ingest(parsed);
      broadcastStateUpdate('ingest');
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid packet payload' });
    }
  });

  app.post('/api/ingest/tshark', checkOptionalApiKey, (req, res) => {
    try {
      let lines: string[] = [];
      let network = 'tshark-live';
      let sensor = 'tshark';

      if (typeof req.body === 'string') {
        lines = req.body.split(/\r?\n/).filter((l) => l.trim().length > 0);
      } else if (req.body && typeof req.body === 'object' && Array.isArray(req.body.lines)) {
        lines = req.body.lines.map(String).filter((l: string) => l.trim().length > 0);
        if (typeof req.body.network === 'string' && req.body.network.trim()) {
          network = req.body.network.trim();
        }
        if (typeof req.body.sensor === 'string' && req.body.sensor.trim()) {
          sensor = req.body.sensor.trim();
        }
      } else {
        res.status(400).json({ error: 'Provide text/plain TShark lines or JSON { lines: [...] }' });
        return;
      }

      const decoded = lines
        .map((line) => decodeTsharkLine(line, network, sensor))
        .filter((item): item is NonNullable<typeof item> => item !== null);

      if (decoded.length === 0) {
        res.status(400).json({ error: 'No valid TShark metadata rows found in payload' });
        return;
      }

      const parsed = decoded.slice(0, 500).map((item) => parsePacket(item, 'live'));
      const result = store.ingest(parsed);
      broadcastStateUpdate('tshark');
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to parse TShark input' });
    }
  });

  app.post('/api/demo/run', checkOptionalApiKey, (req, res) => {
    try {
      if (!req.body || typeof req.body !== 'object' || typeof req.body.scenario !== 'string') {
        res.status(400).json({ error: 'Expected { "scenario": "baseline|spike|scan|watched|all" }' });
        return;
      }
      const rawPackets = getDemoScenarioPackets(req.body.scenario);
      const parsed = rawPackets.map((p) => parsePacket(p, 'demo'));
      const result = store.ingest(parsed);
      broadcastStateUpdate('demo');
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Demo run failed' });
    }
  });

  app.post('/api/demo/reset', checkOptionalApiKey, (_req, res) => {
    const result = store.reset('demo');
    broadcastStateUpdate('reset');
    res.json(result);
  });

  app.post('/api/reset', checkOptionalApiKey, (req, res) => {
    try {
      const scope = req.body?.scope ?? 'demo';
      if (scope !== 'demo' && scope !== 'live' && scope !== 'all') {
        res.status(400).json({ error: 'Scope must be demo, live, or all' });
        return;
      }
      const result = store.reset(scope);
      broadcastStateUpdate('reset');
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Reset failed' });
    }
  });

  app.get('/api/report', (req, res) => {
    try {
      const filters = extractQueryFilters(req);
      const state = store.state(filters);
      const report = {
        generated_at: new Date().toISOString(),
        totals: state.totals,
        protocols: state.protocols,
        top_ips: state.top_ips,
        networks: state.networks,
        timeline: state.timeline,
        retention: state.retention,
        rules: state.rules,
      };
      res.setHeader('Content-Disposition', 'attachment; filename="traffic-summary.json"');
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid report query' });
    }
  });

  app.get('/api/export', (req, res) => {
    try {
      const filters = extractQueryFilters(req);
      const csvText = store.csv(filters);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="traffic-session.csv"');
      res.send(csvText);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid export query' });
    }
  });

  app.get('/api/scripts/:filename', (req, res) => {
    const baseUrl = getBaseUrl(req);
    const name = req.params.filename;
    res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
    if (name === 'client.py') {
      res.setHeader('Content-Disposition', 'attachment; filename="client.py"');
      res.send(renderClientScript(baseUrl));
    } else if (name === 'demo_simulator.py') {
      res.setHeader('Content-Disposition', 'attachment; filename="demo_simulator.py"');
      res.send(renderDemoSimulatorScript(baseUrl));
    } else if (name === 'live_capture.py') {
      res.setHeader('Content-Disposition', 'attachment; filename="live_capture.py"');
      res.send(renderLiveCaptureScript(baseUrl));
    } else {
      res.status(404).json({ error: 'Script not found' });
    }
  });

  // Catch unknown /api routes with clean JSON 404
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  const isProduction = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProduction || !fs.existsSync(distDir)) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(config.port, config.host, () => {
    console.log(`NetTraffic Analyzer listening on http://${config.host}:${config.port}`);
  });
}

createApp().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
