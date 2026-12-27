export type NavPage =
  | 'overview'
  | 'proxy'
  | 'monitor'
  | 'speedtest'
  | 'connections'
  | 'adblock'
  | 'redirect-guard'
  | 'diagnostics'
  | 'settings';

export type ProxyProtocol = 'http' | 'https-connect' | 'socks4' | 'socks4a' | 'socks5';
export type ServerState = 'running' | 'stopped' | 'starting' | 'stopping' | 'error';

export type AdBlockCategory =
  | 'general_ads'
  | 'banner_ads'
  | 'popup_ads'
  | 'video_ads'
  | 'tracking'
  | 'analytics'
  | 'malicious';

export interface ProtocolRuntimeStatus {
  id: 'http' | 'socks4' | 'socks5';
  name: string;
  protocolsSupported: ProxyProtocol[];
  port: number;
  host: string;
  status: ServerState;
  activeConnections: number;
  totalConnections: number;
  failedConnections: number;
  blockedConnections: number;
  bytesIn: number;
  bytesOut: number;
  authMethod: string;
  lastError: string | null;
}

export interface NetworkSample {
  timestamp: number;
  downloadBps: number;
  uploadBps: number;
  cpuPercent: number;
  ramUsedBytes: number;
  ramTotalBytes: number;
  activeConnections: number;
  latencyMs: number | null;
  dnsAvgMs: number | null;
}

export interface TelemetrySnapshot extends NetworkSample {
  avgDownloadBps: number;
  avgUploadBps: number;
  peakDownloadBps: number;
  peakUploadBps: number;
  uptimeSeconds: number;
  nodeVersion: string;
  platform: string;
  arch: string;
  cpuCores: number;
  ramPercent: number;
  resourceWarning: boolean;
  tcpConnectAvgMs: number | null;
}

export interface AggregateTraffic {
  totalConnections: number;
  failedConnections: number;
  blockedConnections: number;
  timeoutCount: number;
  bytesIn: number;
  bytesOut: number;
}

export interface AdBlockStatistics {
  enabled: boolean;
  totalBlockedDomains: number;
  totalBlockedRequests: number;
  totalTrackerBlocked: number;
  totalAdvertisingBlocked: number;
  totalMaliciousBlocked: number;
  totalAllowedRequests: number;
  lastFilterUpdate: number;
  filterUpdateStatus: string;
  byCategory: Record<AdBlockCategory, number>;
  recentBlocked: Array<{
    timestamp: number;
    domain: string;
    category: AdBlockCategory | 'custom';
    source: string;
  }>;
}

export interface AdBlockConfig {
  enabled: boolean;
  categories: Record<AdBlockCategory, boolean>;
  customBlocklist: string[];
  allowlist: string[];
}

export interface FilterListSource {
  id: string;
  name: string;
  category: AdBlockCategory;
  source: string;
  license: string;
  enabled: boolean;
  domainCount: number;
  lastUpdated: number;
  status: 'active' | 'disabled';
}

export interface GatewayStatusPayload {
  proxyRunning: boolean;
  publicHost: string;
  usingPublicEnvHost: boolean;
  proxyUsername: string;
  proxyCredentialsConfigured: boolean;
  proxyPasswordRedacted: string;
  protocols: ProtocolRuntimeStatus[];
  telemetry: TelemetrySnapshot;
  traffic: AggregateTraffic;
  security: {
    rateLimiter: { trackedIps: number; lockedIps: number };
    dnsCache: { entries: number; maxEntries: number };
    allowedDestinationPorts: number[];
    envSecretActive: boolean;
  };
  adblockEnabled: boolean;
  adblockStats: AdBlockStatistics;
}

export interface ActiveConnection {
  id: string;
  protocol: ProxyProtocol;
  clientIp: string;
  clientPort: number;
  targetHost: string;
  targetPort: number;
  resolvedIp: string | null;
  startedAt: number;
  bytesIn: number;
  bytesOut: number;
  dnsTimeMs: number | null;
  tcpConnectMs: number | null;
  state: 'connecting' | 'active' | 'closing';
  username: string;
}

export interface SpeedTestResult {
  id: string;
  timestamp: number;
  downloadMbps: number;
  uploadMbps: number;
  pingMs: number;
  jitterMs: number;
  packetLossPercent: number | null;
  dnsTimeMs: number | null;
  tcpConnectMs: number | null;
  durationMs: number;
  testServer: string;
  bytesDownloaded: number;
  bytesUploaded: number;
  scope: 'client_to_server' | 'server_outbound';
  note?: string;
}

export interface RedirectEvent {
  id: string;
  timestamp: number;
  domain: string;
  sourceDomain?: string;
  reason: string;
  category: 'suspicious' | 'phishing' | 'malware' | 'excessive_redirect' | 'safe';
  action: 'blocked' | 'warned' | 'allowed';
  severity: 'critical' | 'medium' | 'low';
  redirectCount?: number;
}

export interface RedirectCheckResponse {
  domain: string;
  category: RedirectEvent['category'];
  severity: RedirectEvent['severity'];
  action: RedirectEvent['action'];
  allowBypass: boolean;
  reason: string;
  event: RedirectEvent;
}

export interface DiagnosticCheckResult {
  id: string;
  group: 'proxy' | 'network' | 'security' | 'adblock';
  name: string;
  status: 'PASS' | 'FAILED' | 'ERROR';
  responseTimeMs: number;
  detail: string;
  checkedAt: number;
}

export interface GatewaySettings {
  publicHost: string;
  httpProxyPort: number;
  socks4ProxyPort: number;
  socks5ProxyPort: number;
  maxConnections: number;
  connectionTimeoutMs: number;
  idleTimeoutMs: number;
  allowedDestinationPorts: number[];
  rateLimitMaxPerMinute: number;
  bruteForceMaxAttempts: number;
  bruteForceLockoutMs: number;
  dnsCacheMaxEntries: number;
  dnsCacheTtlMs: number;
  monitoringIntervalMs: number;
  allowIpv6: boolean;
}
