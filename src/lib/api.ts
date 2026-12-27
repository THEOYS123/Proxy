import type {
  ActiveConnection,
  AdBlockConfig,
  AdBlockStatistics,
  DiagnosticCheckResult,
  FilterListSource,
  GatewaySettings,
  GatewayStatusPayload,
  NetworkSample,
  ProtocolRuntimeStatus,
  RedirectCheckResponse,
  RedirectEvent,
  SpeedTestResult,
} from '../types';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

// Session token lives strictly in JS memory — never localStorage or sessionStorage.
let memoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  if (init.body && !(init.body instanceof Uint8Array) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const errBody = (await response.json()) as { error?: string };
      if (errBody.error) message = errBody.error;
    } catch {
      // ignore parse failure
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export const api = {
  getAuthStatus: () =>
    apiFetch<{
      setupRequired: boolean;
      authenticated: boolean;
      envSecretActive: boolean;
      proxyCredentialsConfigured: boolean;
    }>('/api/auth/status'),

  setupAdmin: (password: string) =>
    apiFetch<{ token: string; expiresAt: number }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),

  login: (password: string) =>
    apiFetch<{ token: string; expiresAt: number }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),

  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),

  createEventTicket: () => apiFetch<{ ticket: string }>('/api/events/ticket', { method: 'POST' }),

  getEventStreamUrl: (ticket: string) => `${API_BASE}/api/events?ticket=${encodeURIComponent(ticket)}`,

  getStatus: () => apiFetch<GatewayStatusPayload>('/api/status'),

  getConnections: () =>
    apiFetch<{ connections: ActiveConnection[]; maxConnections: number }>('/api/connections'),

  terminateConnection: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/connections/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  proxyAction: (action: 'start' | 'stop' | 'restart') =>
    apiFetch<{ ok: boolean; errors?: string[]; protocols: ProtocolRuntimeStatus[] }>(
      `/api/proxy/${action}`,
      { method: 'POST' },
    ),

  updateProxyCredentials: (username: string, password: string) =>
    apiFetch<{ ok: boolean; proxyUsername: string; proxyCredentialsConfigured: boolean }>(
      '/api/proxy/credentials',
      { method: 'PUT', body: JSON.stringify({ username, password }) },
    ),

  getNetworkHistory: (range: '1m' | '5m' | '1h' | '24h') =>
    apiFetch<{ range: string; samples: NetworkSample[] }>(`/api/network/history?range=${range}`),

  getSpeedTests: () =>
    apiFetch<{ snapshot: GatewayStatusPayload['telemetry']; historyResults: SpeedTestResult[] }>(
      '/api/network/speed',
    ),

  runServerSpeedProbe: () =>
    apiFetch<{ result: SpeedTestResult; history: SpeedTestResult[] }>('/api/network/speed-test', {
      method: 'POST',
      body: JSON.stringify({ mode: 'server_outbound' }),
    }),

  recordClientSpeedTest: (result: {
    downloadMbps: number;
    uploadMbps: number;
    pingMs: number;
    jitterMs: number;
    durationMs: number;
    bytesDownloaded: number;
    bytesUploaded: number;
  }) =>
    apiFetch<{ result: SpeedTestResult; history: SpeedTestResult[] }>('/api/network/speed-test', {
      method: 'POST',
      body: JSON.stringify({ mode: 'record_client', result }),
    }),

  async runClientToServerSpeedTest(onProgress?: (stage: string) => void): Promise<SpeedTestResult> {
    const startAll = performance.now();

    // 1. Ping / Jitter (5 round trips)
    onProgress?.('Measuring latency and jitter...');
    const pings: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      const t0 = performance.now();
      await apiFetch<{ ts: number }>('/api/network/speed-test/ping');
      pings.push(performance.now() - t0);
    }
    const pingMs = Math.round((pings.reduce((a, b) => a + b, 0) / pings.length) * 100) / 100;
    let jitterSum = 0;
    for (let i = 1; i < pings.length; i += 1) {
      jitterSum += Math.abs(pings[i] - pings[i - 1]);
    }
    const jitterMs = pings.length > 1 ? Math.round((jitterSum / (pings.length - 1)) * 100) / 100 : 0;

    // 2. Bounded Download (1 MB)
    onProgress?.('Measuring download throughput (1 MB)...');
    const bytesToDownload = 1024 * 1024;
    const dlStart = performance.now();
    const dlHeaders = new Headers();
    if (memoryToken) dlHeaders.set('Authorization', `Bearer ${memoryToken}`);
    const dlRes = await fetch(`${API_BASE}/api/network/speed-test/download?bytes=${bytesToDownload}`, {
      headers: dlHeaders,
      cache: 'no-store',
    });
    if (!dlRes.ok) throw new Error(`Download test failed (${dlRes.status})`);
    const dlBlob = await dlRes.arrayBuffer();
    const dlElapsedSec = Math.max(0.005, (performance.now() - dlStart) / 1000);
    const bytesDownloaded = dlBlob.byteLength;
    const downloadMbps = Math.round(((bytesDownloaded * 8) / dlElapsedSec / 1_000_000) * 100) / 100;

    // 3. Bounded Upload (512 KB)
    onProgress?.('Measuring upload throughput (512 KB)...');
    const uploadBytes = 512 * 1024;
    const payload = new Uint8Array(uploadBytes);
    for (let i = 0; i < payload.length; i += 64) {
      payload[i] = i & 0xff;
    }
    const upStart = performance.now();
    const upHeaders = new Headers({ 'Content-Type': 'application/octet-stream' });
    if (memoryToken) upHeaders.set('Authorization', `Bearer ${memoryToken}`);
    const upRes = await fetch(`${API_BASE}/api/network/speed-test/upload`, {
      method: 'POST',
      headers: upHeaders,
      body: payload,
    });
    if (!upRes.ok) throw new Error(`Upload test failed (${upRes.status})`);
    await upRes.json();
    const upElapsedSec = Math.max(0.005, (performance.now() - upStart) / 1000);
    const uploadMbps = Math.round(((uploadBytes * 8) / upElapsedSec / 1_000_000) * 100) / 100;

    const durationMs = Math.round(performance.now() - startAll);
    const saved = await api.recordClientSpeedTest({
      downloadMbps,
      uploadMbps,
      pingMs,
      jitterMs,
      durationMs,
      bytesDownloaded,
      bytesUploaded: uploadBytes,
    });
    return saved.result;
  },

  getAdBlockStatus: () =>
    apiFetch<{
      enabled: boolean;
      config: AdBlockConfig;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>('/api/adblock/status'),

  toggleAdBlock: (enabled: boolean) =>
    apiFetch<{ enabled: boolean; statistics: AdBlockStatistics }>('/api/adblock/toggle', {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),

  updateAdBlockFilters: (payload: Partial<AdBlockConfig>) =>
    apiFetch<{
      config: AdBlockConfig;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>('/api/adblock/filters', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  refreshAdBlockFilters: () =>
    apiFetch<{
      updatedAt: number;
      totalDomains: number;
      status: string;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>('/api/adblock/refresh', { method: 'POST' }),

  checkAdBlockDomain: (domain: string) =>
    apiFetch<{
      adblockEnabled: boolean;
      decision: { blocked: boolean; domain: string; category?: string; reason?: string };
    }>('/api/adblock/check', { method: 'POST', body: JSON.stringify({ domain }) }),

  getRedirectEvents: () => apiFetch<{ events: RedirectEvent[] }>('/api/redirect-guard/events'),

  checkRedirectUrl: (url: string, sourceDomain?: string, redirectCount?: number) =>
    apiFetch<RedirectCheckResponse>('/api/redirect-guard/check', {
      method: 'POST',
      body: JSON.stringify({ url, sourceDomain, redirectCount, recordEvent: true }),
    }),

  clearRedirectEvents: () => apiFetch<{ ok: boolean }>('/api/redirect-guard/events', { method: 'DELETE' }),

  getDiagnostics: (run = false) =>
    apiFetch<{ results: DiagnosticCheckResult[]; ranAt: number }>(
      `/api/diagnostics${run ? '?run=true' : ''}`,
    ),

  runDiagnostics: () =>
    apiFetch<{ results: DiagnosticCheckResult[]; ranAt: number }>('/api/diagnostics/run', {
      method: 'POST',
    }),

  getSettings: () =>
    apiFetch<{
      settings: GatewaySettings;
      envOverrides: {
        publicHost: boolean;
        adminSecret: boolean;
        proxyCredentials: boolean;
        adblockEnabled: boolean;
      };
      proxyUsername: string;
      proxyCredentialsConfigured: boolean;
    }>('/api/settings'),

  updateSettings: (settings: Partial<GatewaySettings>) =>
    apiFetch<{ settings: GatewaySettings }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    }),

  updateAdminPassword: (password: string) =>
    apiFetch<{ ok: boolean }>('/api/settings/admin-password', {
      method: 'PUT',
      body: JSON.stringify({ password }),
    }),
};
