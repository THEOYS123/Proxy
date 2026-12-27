import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import { loadEnvConfig } from './server/config.ts';
import { StateStore } from './server/store.ts';
import { SecurityRateLimiter } from './server/security/rateLimiter.ts';
import { SessionStore } from './server/security/auth.ts';
import { AdBlockEngine } from './server/adblock/filterEngine.ts';
import { ProxyManager } from './server/proxy/proxyManager.ts';
import { TelemetryMonitor } from './server/monitoring/telemetry.ts';
import { createApiRouter } from './server/api/routes.ts';

async function bootstrap() {
  const env = loadEnvConfig();
  const store = new StateStore(env);
  const state = store.getState();

  const rateLimiter = new SecurityRateLimiter(
    60_000,
    state.settings.rateLimitMaxPerMinute,
    state.settings.bruteForceMaxAttempts,
    state.settings.bruteForceLockoutMs,
  );
  const sessions = new SessionStore();
  const adblock = new AdBlockEngine(state.adblock);
  const proxyManager = new ProxyManager(store, rateLimiter, adblock, env.proxyBindHost);
  const telemetry = new TelemetryMonitor(
    proxyManager.connectionManager,
    proxyManager.dnsResolver,
    state.settings.monitoringIntervalMs,
  );

  // Start real native TCP proxy listeners (HTTP/HTTPS CONNECT, SOCKS4/4a, SOCKS5)
  const proxyBoot = await proxyManager.startAll();
  if (!proxyBoot.ok) {
    console.warn('[AX Gateway] One or more proxy listeners reported errors:', proxyBoot.errors);
  }
  telemetry.start();

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(express.json({ limit: '512kb' }));

  app.use(
    '/api',
    createApiRouter({
      env,
      store,
      proxyManager,
      telemetry,
      adblock,
      rateLimiter,
      sessions,
    }),
  );

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd && fs.existsSync(path.resolve(process.cwd(), 'index.html'))) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'Not found' });
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const httpServer = http.createServer(app);
  httpServer.listen(env.apiPort, '0.0.0.0', () => {
    const s = store.getState().settings;
    console.log(
      `[AX Proxy Gateway] API+UI listening on :${env.apiPort} | HTTP/CONNECT :${s.httpProxyPort} | SOCKS4/4a :${s.socks4ProxyPort} | SOCKS5 :${s.socks5ProxyPort}`,
    );
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[AX Proxy Gateway] Received ${signal}, shutting down gracefully...`);
    telemetry.stop();
    await proxyManager.stopAll();
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 4000);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

bootstrap().catch((err) => {
  console.error('[AX Proxy Gateway] Fatal boot error:', err);
  process.exit(1);
});
