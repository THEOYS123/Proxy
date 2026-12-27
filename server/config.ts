import type { GatewaySettings } from './types.ts';

function parseIntEnv(value: string | undefined, fallback: number, min: number, max: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

function parsePortList(value: string | undefined, fallback: number[]): number[] {
  if (!value || !value.trim()) return fallback;
  const ports = value
    .split(',')
    .map((p) => Number.parseInt(p.trim(), 10))
    .filter((p) => Number.isFinite(p) && p >= 1 && p <= 65535);
  return ports.length > 0 ? Array.from(new Set(ports)).sort((a, b) => a - b) : fallback;
}

export const DEFAULT_ALLOWED_PORTS = [
  80, 443, 8080, 8443, 8000, 8888, 21, 53, 123, 587, 993, 995, 5222, 5228,
];

export interface EnvConfig {
  apiPort: number;
  isProduction: boolean;
  isRailway: boolean;
  publicHost: string;
  proxyBindHost: string;
  frontendOrigin: string;
  adminSecret: string;
  proxyUsernameEnv: string;
  proxyPasswordHashEnv: string;
  adblockEnabledEnv: boolean | null;
  explicitHttpProxyPort: boolean;
  explicitSocks4ProxyPort: boolean;
  explicitSocks5ProxyPort: boolean;
  dataDir: string;
  defaultSettings: GatewaySettings;
}

export function loadEnvConfig(): EnvConfig {
  const apiPort = parseIntEnv(process.env.PORT, 3000, 1, 65535);
  const isProduction = process.env.NODE_ENV?.trim().toLowerCase() === 'production';
  const isRailway = Boolean(
    process.env.RAILWAY_ENVIRONMENT ||
      process.env.RAILWAY_PROJECT_ID ||
      process.env.RAILWAY_SERVICE_ID ||
      process.env.RAILWAY_PUBLIC_DOMAIN,
  );
  const publicHost =
    process.env.PUBLIC_PROXY_HOST?.trim() ||
    process.env.RAILWAY_TCP_PROXY_DOMAIN?.trim() ||
    process.env.RAILWAY_PUBLIC_DOMAIN?.trim() ||
    '';

  const adblockEnvRaw = process.env.ADBLOCK_ENABLED?.trim().toLowerCase();
  const adblockEnabledEnv =
    adblockEnvRaw === 'true' ? true : adblockEnvRaw === 'false' ? false : null;

  return {
    apiPort,
    isProduction,
    isRailway,
    publicHost,
    proxyBindHost: process.env.PROXY_BIND_HOST?.trim() || '0.0.0.0',
    frontendOrigin: process.env.FRONTEND_ORIGIN?.trim() || '',
    adminSecret: process.env.ADMIN_SECRET?.trim() || '',
    proxyUsernameEnv: process.env.PROXY_USERNAME?.trim() || '',
    proxyPasswordHashEnv: process.env.PROXY_PASSWORD_HASH?.trim() || '',
    adblockEnabledEnv,
    explicitHttpProxyPort: Boolean(process.env.HTTP_PROXY_PORT?.trim()),
    explicitSocks4ProxyPort: Boolean(process.env.SOCKS4_PROXY_PORT?.trim()),
    explicitSocks5ProxyPort: Boolean(process.env.SOCKS5_PROXY_PORT?.trim()),
    dataDir: process.env.DATA_DIR?.trim() || '',
    defaultSettings: {
      publicHost,
      httpProxyPort: parseIntEnv(process.env.HTTP_PROXY_PORT, 10808, 1024, 65535),
      socks4ProxyPort: parseIntEnv(process.env.SOCKS4_PROXY_PORT, 10804, 1024, 65535),
      socks5ProxyPort: parseIntEnv(process.env.SOCKS5_PROXY_PORT, 10805, 1024, 65535),
      maxConnections: parseIntEnv(process.env.MAX_CONNECTIONS, 200, 5, 5000),
      connectionTimeoutMs: parseIntEnv(process.env.CONNECTION_TIMEOUT, 15000, 1000, 120000),
      idleTimeoutMs: parseIntEnv(process.env.IDLE_TIMEOUT, 60000, 5000, 600000),
      allowedDestinationPorts: parsePortList(
        process.env.ALLOWED_DESTINATION_PORTS,
        DEFAULT_ALLOWED_PORTS,
      ),
      rateLimitMaxPerMinute: parseIntEnv(process.env.RATE_LIMIT_PER_MIN, 180, 10, 5000),
      bruteForceMaxAttempts: parseIntEnv(process.env.BRUTE_FORCE_MAX_ATTEMPTS, 8, 3, 50),
      bruteForceLockoutMs: parseIntEnv(process.env.BRUTE_FORCE_LOCKOUT_MS, 5 * 60 * 1000, 10000, 3600000),
      dnsCacheMaxEntries: 500,
      dnsCacheTtlMs: 60_000,
      monitoringIntervalMs: 2000,
      allowIpv6: true,
    },
  };
}
