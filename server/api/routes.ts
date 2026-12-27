import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import type { EnvConfig } from '../config.ts';
import type { StateStore } from '../store.ts';
import type { ProxyManager } from '../proxy/proxyManager.ts';
import type { TelemetryMonitor } from '../monitoring/telemetry.ts';
import type { AdBlockEngine } from '../adblock/filterEngine.ts';
import type { SecurityRateLimiter } from '../security/rateLimiter.ts';
import {
  extractBearerToken,
  hashPassword,
  redactSecret,
  safeCompareStrings,
  SessionStore,
  verifyPasswordHash,
} from '../security/auth.ts';
import { evaluateRedirectRisk } from '../adblock/redirectGuard.ts';
import {
  runServerOutboundProbe,
  SPEED_TEST_DEFAULT_BYTES,
  SPEED_TEST_MAX_BYTES,
} from '../monitoring/speedTest.ts';
import { runDiagnosticsSuite } from '../diagnostics/runner.ts';
import type { AdBlockCategory, DiagnosticCheckResult, NetworkSample } from '../types.ts';

interface ApiContext {
  env: EnvConfig;
  store: StateStore;
  proxyManager: ProxyManager;
  telemetry: TelemetryMonitor;
  adblock: AdBlockEngine;
  rateLimiter: SecurityRateLimiter;
  sessions: SessionStore;
}

const LoginSchema = z.object({
  password: z.string().min(1).max(200),
});

const SetupSchema = z.object({
  password: z.string().min(8, 'Admin password must be at least 8 characters').max(200),
});

const ProxyCredsSchema = z.object({
  username: z.string().trim().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/, 'Username may contain letters, numbers, ., _, -'),
  password: z.string().min(6).max(128),
});

const SettingsSchema = z.object({
  publicHost: z.string().trim().max(255).optional(),
  httpProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks4ProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks5ProxyPort: z.number().int().min(1024).max(65535).optional(),
  maxConnections: z.number().int().min(5).max(5000).optional(),
  connectionTimeoutMs: z.number().int().min(1000).max(120000).optional(),
  idleTimeoutMs: z.number().int().min(5000).max(600000).optional(),
  allowedDestinationPorts: z.array(z.number().int().min(1).max(65535)).min(1).max(100).optional(),
  rateLimitMaxPerMinute: z.number().int().min(10).max(5000).optional(),
  bruteForceMaxAttempts: z.number().int().min(3).max(50).optional(),
  bruteForceLockoutMs: z.number().int().min(10000).max(3600000).optional(),
  allowIpv6: z.boolean().optional(),
});

const AdBlockFiltersSchema = z.object({
  enabled: z.boolean().optional(),
  categories: z
    .object({
      general_ads: z.boolean().optional(),
      banner_ads: z.boolean().optional(),
      popup_ads: z.boolean().optional(),
      video_ads: z.boolean().optional(),
      tracking: z.boolean().optional(),
      analytics: z.boolean().optional(),
      malicious: z.boolean().optional(),
    })
    .optional(),
  customBlocklist: z.array(z.string().max(255)).max(1000).optional(),
  allowlist: z.array(z.string().max(255)).max(1000).optional(),
});

const RecordClientSpeedTestSchema = z.object({
  downloadMbps: z.number().min(0).max(100000),
  uploadMbps: z.number().min(0).max(100000),
  pingMs: z.number().min(0).max(60000),
  jitterMs: z.number().min(0).max(60000),
  durationMs: z.number().min(0).max(120000),
  bytesDownloaded: z.number().int().min(0).max(50_000_000),
  bytesUploaded: z.number().int().min(0).max(50_000_000),
});

const RedirectCheckSchema = z.object({
  url: z.string().trim().min(1).max(512),
  sourceDomain: z.string().trim().max(255).optional(),
  redirectCount: z.number().int().min(0).max(50).optional(),
  recordEvent: z.boolean().optional(),
});

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

export function createApiRouter(ctx: ApiContext): express.Router {
  const router = express.Router();
  let lastDiagnostics: DiagnosticCheckResult[] = [];
  const sseClients = new Set<Response>();
  const streamTickets = new Map<string, number>();

  // Pre-allocate deterministic buffer for bounded speed test downloads
  const speedPayloadBuffer = crypto.randomBytes(SPEED_TEST_DEFAULT_BYTES);

  // Push live telemetry snapshots to authenticated SSE subscribers
  ctx.telemetry.setSampleListener((sample: NetworkSample) => {
    if (sseClients.size === 0) return;
    const payload = JSON.stringify({
      sample,
      snapshot: ctx.telemetry.getLatestSnapshot(),
      activeConnections: ctx.proxyManager.connectionManager.getActiveCount(),
      adblockStats: ctx.adblock.getStatistics(),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
    for (const res of sseClients) {
      res.write(`event: telemetry\ndata: ${payload}\n\n`);
    }
  });

  function resolveDisplayHost(req?: Request): string {
    const state = ctx.store.getState();
    if (ctx.env.publicHost) return ctx.env.publicHost;
    if (state.settings.publicHost) return state.settings.publicHost;
    const hostHeader = req?.headers.host?.split(':')[0];
    return hostHeader || 'localhost';
  }

  function isAdminPasswordValid(password: string): boolean {
    if (ctx.env.adminSecret) {
      return safeCompareStrings(password, ctx.env.adminSecret);
    }
    const storedHash = ctx.store.getState().adminPasswordHash;
    if (!storedHash) return false;
    return verifyPasswordHash(password, storedHash);
  }

  function requireAuth(req: Request, res: Response, next: NextFunction): void {
    const token = extractBearerToken(req.headers.authorization);
    if (!ctx.sessions.validateToken(token)) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    next();
  }

  // CORS only when FRONTEND_ORIGIN is explicitly configured (e.g. Netlify -> Railway)
  router.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && ctx.env.frontendOrigin && origin === ctx.env.frontendOrigin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  // Public health check (required by Railway / load balancers)
  router.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'AX Proxy Gateway Ultimate',
      uptimeSeconds: Math.floor(process.uptime()),
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      timestamp: Date.now(),
    });
  });

  // Auth status endpoint (never exposes secrets)
  router.get('/auth/status', (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    const authenticated = ctx.sessions.validateToken(token);
    res.json({
      setupRequired: ctx.store.isAdminSetupRequired(),
      authenticated,
      envSecretActive: Boolean(ctx.env.adminSecret),
      proxyCredentialsConfigured: Boolean(ctx.store.getState().proxyPasswordHash),
    });
  });

  // One-time first-run admin claim (only available when ADMIN_SECRET is unset & no hash saved)
  router.post('/auth/setup', (req, res) => {
    if (!ctx.store.isAdminSetupRequired()) {
      res.status(403).json({ error: 'Admin access is already configured.' });
      return;
    }
    const parsed = SetupSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid password' });
      return;
    }
    ctx.store.setAdminPasswordHash(hashPassword(parsed.data.password));
    const session = ctx.sessions.createSession();
    res.status(201).json({
      token: session.token,
      expiresAt: session.expiresAt,
      message: 'Admin password claimed successfully.',
    });
  });

  router.post('/auth/login', (req, res) => {
    const ip = getClientIp(req);
    const lock = ctx.rateLimiter.isLockedOut(`admin:${ip}`);
    if (lock.locked) {
      res.status(429).json({
        error: `Too many failed attempts. Try again in ${Math.ceil(lock.retryAfterMs / 1000)}s.`,
      });
      return;
    }
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Password is required' });
      return;
    }
    if (!isAdminPasswordValid(parsed.data.password)) {
      ctx.rateLimiter.recordAuthFailure(`admin:${ip}`);
      res.status(401).json({ error: 'Invalid admin password' });
      return;
    }
    ctx.rateLimiter.recordAuthSuccess(`admin:${ip}`);
    const session = ctx.sessions.createSession();
    res.json({ token: session.token, expiresAt: session.expiresAt });
  });

  router.post('/auth/logout', requireAuth, (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    ctx.sessions.revokeToken(token);
    res.json({ ok: true });
  });

  // Short-lived SSE ticket (avoids putting long-lived bearer tokens in URLs)
  router.post('/events/ticket', requireAuth, (_req, res) => {
    const ticket = crypto.randomBytes(24).toString('hex');
    streamTickets.set(ticket, Date.now() + 30_000);
    // Clean stale tickets
    const now = Date.now();
    for (const [k, exp] of streamTickets.entries()) {
      if (now > exp) streamTickets.delete(k);
    }
    res.json({ ticket });
  });

  router.get('/events', (req, res) => {
    const ticket = typeof req.query.ticket === 'string' ? req.query.ticket : '';
    const expires = streamTickets.get(ticket);
    if (!ticket || !expires || Date.now() > expires) {
      res.status(401).json({ error: 'Invalid or expired stream ticket' });
      return;
    }
    streamTickets.delete(ticket);

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ timestamp: Date.now() })}\n\n`);
    sseClients.add(res);

    const keepAlive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });

  // --- Protected Dashboard & Control Endpoints ---

  router.get('/status', requireAuth, (req, res) => {
    const state = ctx.store.getState();
    const snapshot = ctx.telemetry.getLatestSnapshot();
    const agg = ctx.proxyManager.connectionManager.getAggregateCounters();
    const displayHost = resolveDisplayHost(req);
    const protocols = ctx.proxyManager.getProtocolStatuses(displayHost);

    res.json({
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      publicHost: displayHost,
      usingPublicEnvHost: Boolean(ctx.env.publicHost),
      proxyUsername: state.proxyUsername,
      proxyCredentialsConfigured: Boolean(state.proxyPasswordHash),
      proxyPasswordRedacted: state.proxyPasswordHash ? redactSecret(state.proxyPasswordHash) : 'Not configured',
      protocols,
      telemetry: snapshot,
      traffic: agg,
      security: {
        rateLimiter: ctx.rateLimiter.getStats(),
        dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
        allowedDestinationPorts: state.settings.allowedDestinationPorts,
        envSecretActive: Boolean(ctx.env.adminSecret),
      },
      adblockEnabled: ctx.adblock.isEnabled(),
      adblockStats: ctx.adblock.getStatistics(),
    });
  });

  router.get('/protocols', requireAuth, (req, res) => {
    res.json({
      publicHost: resolveDisplayHost(req),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost(req)),
    });
  });

  router.get('/connections', requireAuth, (_req, res) => {
    res.json({
      connections: ctx.proxyManager.connectionManager.getActiveConnections(),
      maxConnections: ctx.store.getState().settings.maxConnections,
    });
  });

  router.delete('/connections/:id', requireAuth, (req, res) => {
    const ok = ctx.proxyManager.connectionManager.terminate(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Connection not found' });
      return;
    }
    res.json({ ok: true });
  });

  router.get('/traffic', requireAuth, (_req, res) => {
    res.json({
      aggregate: ctx.proxyManager.connectionManager.getAggregateCounters(),
      byProtocol: {
        http: ctx.proxyManager.connectionManager.getBucketCounters('http'),
        socks4: ctx.proxyManager.connectionManager.getBucketCounters('socks4'),
        socks5: ctx.proxyManager.connectionManager.getBucketCounters('socks5'),
      },
    });
  });

  router.get('/network/speed', requireAuth, (_req, res) => {
    res.json({
      snapshot: ctx.telemetry.getLatestSnapshot(),
      historyResults: ctx.store.getState().speedTests,
    });
  });

  router.get('/network/history', requireAuth, (req, res) => {
    const raw = typeof req.query.range === 'string' ? req.query.range : '5m';
    const range: '1m' | '5m' | '1h' | '24h' =
      raw === '1m' || raw === '5m' || raw === '1h' || raw === '24h' ? raw : '5m';
    res.json({
      range,
      samples: ctx.telemetry.getHistory(range),
    });
  });

  // Real bounded ping endpoint for client-to-server latency measurement
  router.get('/network/speed-test/ping', requireAuth, (_req, res) => {
    res.json({ ts: Date.now() });
  });

  // Real bounded download endpoint for client-to-server throughput
  router.get('/network/speed-test/download', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest:${ip}`, 15);
    if (!rl.allowed) {
      res.status(429).json({ error: 'Speed test rate limit reached. Wait a moment before retrying.' });
      return;
    }
    const requested = Number.parseInt(String(req.query.bytes || SPEED_TEST_DEFAULT_BYTES), 10);
    const byteLen = Math.max(65_536, Math.min(SPEED_TEST_MAX_BYTES, Number.isFinite(requested) ? requested : SPEED_TEST_DEFAULT_BYTES));
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Length', String(byteLen));
    res.setHeader('Cache-Control', 'no-store');
    if (byteLen <= speedPayloadBuffer.length) {
      res.end(speedPayloadBuffer.subarray(0, byteLen));
    } else {
      res.write(speedPayloadBuffer);
      res.end(speedPayloadBuffer.subarray(0, byteLen - speedPayloadBuffer.length));
    }
  });

  // Real bounded upload sink for client-to-server throughput
  router.post(
    '/network/speed-test/upload',
    requireAuth,
    express.raw({ type: '*/*', limit: `${Math.ceil(SPEED_TEST_MAX_BYTES / 1024 / 1024)}mb` }),
    (req, res) => {
      const ip = getClientIp(req);
      const rl = ctx.rateLimiter.checkRateLimit(`speedtest-up:${ip}`, 15);
      if (!rl.allowed) {
        res.status(429).json({ error: 'Speed test upload rate limit reached.' });
        return;
      }
      const receivedBytes = Buffer.isBuffer(req.body) ? req.body.length : 0;
      res.json({ receivedBytes, timestamp: Date.now() });
    },
  );

  // Save a completed client↔server speed test OR run a server-outbound probe
  router.post('/network/speed-test', requireAuth, async (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest-run:${ip}`, 10);
    if (!rl.allowed) {
      res.status(429).json({ error: 'Speed test cooldown active. Please wait before running again.' });
      return;
    }

    if (req.body?.mode === 'record_client') {
      const parsed = RecordClientSpeedTestSchema.safeParse(req.body.result);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid speed test metrics payload' });
        return;
      }
      const entry = {
        id: crypto.randomBytes(6).toString('hex'),
        timestamp: Date.now(),
        ...parsed.data,
        packetLossPercent: 0,
        dnsTimeMs: ctx.proxyManager.dnsResolver.getAverageDnsTimeMs(),
        tcpConnectMs: ctx.proxyManager.connectionManager.getAverageTcpConnectMs(),
        testServer: `${resolveDisplayHost(req)} (client ↔ server)`,
        scope: 'client_to_server' as const,
        note: 'Measured directly between your browser and this gateway backend.',
      };
      ctx.store.addSpeedTest(entry);
      res.json({ result: entry, history: ctx.store.getState().speedTests });
      return;
    }

    const result = await runServerOutboundProbe();
    ctx.store.addSpeedTest(result);
    res.json({ result, history: ctx.store.getState().speedTests });
  });

  // Proxy control
  router.post('/proxy/start', requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.startAll();
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
  });

  router.post('/proxy/stop', requireAuth, async (_req, res) => {
    await ctx.proxyManager.stopAll();
    res.json({
      ok: true,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
  });

  router.post('/proxy/restart', requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.restartAll();
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
  });

  router.put('/proxy/credentials', requireAuth, (req, res) => {
    const parsed = ProxyCredsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials' });
      return;
    }
    ctx.store.setProxyCredentials(parsed.data.username, hashPassword(parsed.data.password));
    res.json({
      ok: true,
      proxyUsername: parsed.data.username,
      proxyCredentialsConfigured: true,
    });
  });

  // AX AdBlock
  router.get('/adblock/status', requireAuth, (_req, res) => {
    res.json({
      enabled: ctx.adblock.isEnabled(),
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/toggle', requireAuth, (req, res) => {
    const nextEnabled = typeof req.body?.enabled === 'boolean' ? req.body.enabled : !ctx.adblock.isEnabled();
    ctx.adblock.setEnabled(nextEnabled);
    ctx.store.updateAdBlock({ enabled: nextEnabled });
    res.json({
      enabled: ctx.adblock.isEnabled(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.get('/adblock/statistics', requireAuth, (_req, res) => {
    res.json(ctx.adblock.getStatistics());
  });

  router.get('/adblock/filters', requireAuth, (_req, res) => {
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
    });
  });

  router.put('/adblock/filters', requireAuth, (req, res) => {
    const parsed = AdBlockFiltersSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid AdBlock configuration' });
      return;
    }
    const current = ctx.adblock.getConfig();
    const mergedCategories: Record<AdBlockCategory, boolean> = {
      ...current.categories,
      ...(parsed.data.categories ?? {}),
    };
    const nextConfig = {
      enabled: parsed.data.enabled ?? current.enabled,
      categories: mergedCategories,
      customBlocklist: parsed.data.customBlocklist ?? current.customBlocklist,
      allowlist: parsed.data.allowlist ?? current.allowlist,
    };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/refresh', requireAuth, (_req, res) => {
    const result = ctx.adblock.refreshFilters();
    res.json({
      ...result,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/check', requireAuth, (req, res) => {
    const domain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    if (!domain) {
      res.status(400).json({ error: 'Domain is required' });
      return;
    }
    const decision = ctx.adblock.evaluateDomain(domain, false);
    res.json({ decision, adblockEnabled: ctx.adblock.isEnabled() });
  });

  // Smart Redirect Guard
  router.get('/redirect-guard/events', requireAuth, (_req, res) => {
    res.json({
      events: ctx.store.getState().redirectEvents,
    });
  });

  router.post('/redirect-guard/check', requireAuth, (req, res) => {
    const parsed = RedirectCheckSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid URL or domain' });
      return;
    }
    const result = evaluateRedirectRisk({
      rawUrlOrDomain: parsed.data.url,
      sourceDomain: parsed.data.sourceDomain,
      redirectCount: parsed.data.redirectCount,
    });
    if (parsed.data.recordEvent !== false) {
      ctx.store.addRedirectEvent(result.event);
    }
    res.json(result);
  });

  router.delete('/redirect-guard/events', requireAuth, (_req, res) => {
    ctx.store.clearRedirectEvents();
    res.json({ ok: true });
  });

  // Diagnostics
  router.get('/diagnostics', requireAuth, async (req, res) => {
    const runNow = req.query.run === 'true' || lastDiagnostics.length === 0;
    if (runNow) {
      lastDiagnostics = await runDiagnosticsSuite({
        proxyManager: ctx.proxyManager,
        adblock: ctx.adblock,
        store: ctx.store,
        apiPort: ctx.env.apiPort,
      });
    }
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now(),
    });
  });

  router.post('/diagnostics/run', requireAuth, async (_req, res) => {
    lastDiagnostics = await runDiagnosticsSuite({
      proxyManager: ctx.proxyManager,
      adblock: ctx.adblock,
      store: ctx.store,
      apiPort: ctx.env.apiPort,
    });
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now(),
    });
  });

  // Settings
  router.get('/settings', requireAuth, (req, res) => {
    const state = ctx.store.getState();
    res.json({
      settings: {
        ...state.settings,
        publicHost: resolveDisplayHost(req),
      },
      envOverrides: {
        publicHost: Boolean(ctx.env.publicHost),
        adminSecret: Boolean(ctx.env.adminSecret),
        proxyCredentials: Boolean(ctx.env.proxyPasswordHashEnv),
        adblockEnabled: ctx.env.adblockEnabledEnv !== null,
      },
      proxyUsername: state.proxyUsername,
      proxyCredentialsConfigured: Boolean(state.proxyPasswordHash),
    });
  });

  router.put('/settings', requireAuth, (req, res) => {
    const parsed = SettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid settings' });
      return;
    }
    const updated = ctx.store.updateSettings(parsed.data);
    ctx.proxyManager.applySettings();
    res.json({ settings: updated });
  });

  router.put('/settings/admin-password', requireAuth, (req, res) => {
    if (ctx.env.adminSecret) {
      res.status(400).json({ error: 'Admin password is controlled by ADMIN_SECRET environment variable.' });
      return;
    }
    const parsed = SetupSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid password' });
      return;
    }
    ctx.store.setAdminPasswordHash(hashPassword(parsed.data.password));
    res.json({ ok: true });
  });

  return router;
}
