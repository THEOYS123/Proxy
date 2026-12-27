import fs from 'node:fs';
import path from 'node:path';
import type { AdBlockConfig, GatewaySettings, RedirectEvent, SpeedTestResult } from './types.ts';
import type { EnvConfig } from './config.ts';
import { isValidScryptHash } from './security/auth.ts';

export type ProxyAuthState = 'configured' | 'missing' | 'partial' | 'invalid_hash';
export type ProxyAuthSource = 'env' | 'dashboard' | 'none';

export interface ProxyAuthStatus {
  state: ProxyAuthState;
  source: ProxyAuthSource;
  username: string;
  passwordHash: string | null;
}

export interface PersistedState {
  adminPasswordHash: string | null;
  proxyUsername: string;
  proxyPasswordHash: string | null;
  settings: GatewaySettings;
  adblock: AdBlockConfig;
  speedTests: SpeedTestResult[];
  redirectEvents: RedirectEvent[];
}

const DEFAULT_DATA_DIR = path.resolve(process.cwd(), 'data');

export function createDefaultAdBlockConfig(enabledOverride: boolean | null): AdBlockConfig {
  return {
    enabled: enabledOverride ?? false,
    categories: {
      general_ads: true,
      banner_ads: true,
      popup_ads: true,
      video_ads: true,
      tracking: true,
      analytics: true,
      malicious: true,
    },
    customBlocklist: [],
    allowlist: ['github.com', 'mozilla.org', 'wikipedia.org'],
  };
}

export class StateStore {
  private state: PersistedState;
  private dataDir: string;
  private stateFile: string;

  constructor(private env: EnvConfig) {
    this.dataDir = env.dataDir ? path.resolve(env.dataDir) : DEFAULT_DATA_DIR;
    this.stateFile = path.resolve(this.dataDir, 'ax-state.json');
    this.state = {
      adminPasswordHash: null,
      proxyUsername: env.proxyUsernameEnv || '',
      proxyPasswordHash: env.proxyPasswordHashEnv || null,
      settings: { ...env.defaultSettings },
      adblock: createDefaultAdBlockConfig(env.adblockEnabledEnv),
      speedTests: [],
      redirectEvents: [],
    };
    this.load();
  }

  private ensureSafeDataDir(): void {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    }
  }

  private load(): void {
    try {
      if (!fs.existsSync(this.stateFile)) return;
      const raw = fs.readFileSync(this.stateFile, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedState>;

      if (typeof parsed.adminPasswordHash === 'string' && parsed.adminPasswordHash.startsWith('scrypt:')) {
        this.state.adminPasswordHash = parsed.adminPasswordHash;
      }
      const envManagesProxyAuth = this.isProxyAuthEnvManaged();
      if (!envManagesProxyAuth && typeof parsed.proxyUsername === 'string' && parsed.proxyUsername.trim()) {
        this.state.proxyUsername = parsed.proxyUsername.trim();
      }
      if (
        !envManagesProxyAuth &&
        typeof parsed.proxyPasswordHash === 'string' &&
        isValidScryptHash(parsed.proxyPasswordHash)
      ) {
        this.state.proxyPasswordHash = parsed.proxyPasswordHash;
      }
      if (parsed.settings && typeof parsed.settings === 'object') {
        this.state.settings = {
          ...this.state.settings,
          ...parsed.settings,
          publicHost: this.env.publicHost || parsed.settings.publicHost || '',
          httpProxyPort: this.env.explicitHttpProxyPort
            ? this.env.defaultSettings.httpProxyPort
            : (parsed.settings.httpProxyPort ?? this.env.defaultSettings.httpProxyPort),
          socks4ProxyPort: this.env.explicitSocks4ProxyPort
            ? this.env.defaultSettings.socks4ProxyPort
            : (parsed.settings.socks4ProxyPort ?? this.env.defaultSettings.socks4ProxyPort),
          socks5ProxyPort: this.env.explicitSocks5ProxyPort
            ? this.env.defaultSettings.socks5ProxyPort
            : (parsed.settings.socks5ProxyPort ?? this.env.defaultSettings.socks5ProxyPort),
        };
      }
      if (parsed.adblock && typeof parsed.adblock === 'object') {
        this.state.adblock = {
          enabled:
            this.env.adblockEnabledEnv !== null
              ? this.env.adblockEnabledEnv
              : Boolean(parsed.adblock.enabled),
          categories: {
            ...this.state.adblock.categories,
            ...(parsed.adblock.categories ?? {}),
          },
          customBlocklist: Array.isArray(parsed.adblock.customBlocklist)
            ? parsed.adblock.customBlocklist.slice(0, 1000)
            : [],
          allowlist: Array.isArray(parsed.adblock.allowlist)
            ? parsed.adblock.allowlist.slice(0, 1000)
            : this.state.adblock.allowlist,
        };
      }
      if (Array.isArray(parsed.speedTests)) {
        this.state.speedTests = parsed.speedTests.slice(0, 50);
      }
      if (Array.isArray(parsed.redirectEvents)) {
        this.state.redirectEvents = parsed.redirectEvents.slice(0, 200);
      }
    } catch {
      // Keep clean defaults if state file is unreadable
    }
  }

  save(): void {
    try {
      this.ensureSafeDataDir();
      const targetPath = path.resolve(this.stateFile);
      if (!targetPath.startsWith(this.dataDir + path.sep)) {
        throw new Error('Unsafe state file path');
      }
      const tmpPath = `${targetPath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpPath, targetPath);
    } catch {
      // Avoid crashing proxy loop on read-only container fs
    }
  }

  getState(): PersistedState {
    return this.state;
  }

  isAdminSetupRequired(): boolean {
    return false;
  }

  setAdminPasswordHash(hash: string): void {
    this.state.adminPasswordHash = hash;
    this.save();
  }

  isProxyAuthEnvManaged(): boolean {
    return Boolean(this.env.proxyUsernameEnv || this.env.proxyPasswordHashEnv);
  }

  getProxyAuthStatus(): ProxyAuthStatus {
    if (this.isProxyAuthEnvManaged()) {
      const username = this.env.proxyUsernameEnv;
      const passwordHash = this.env.proxyPasswordHashEnv || null;
      if (!username || !passwordHash) {
        return { state: 'partial', source: 'env', username: '', passwordHash: null };
      }
      if (!isValidScryptHash(passwordHash)) {
        return { state: 'invalid_hash', source: 'env', username: '', passwordHash: null };
      }
      return { state: 'configured', source: 'env', username, passwordHash };
    }

    const username = this.state.proxyUsername.trim();
    const passwordHash = this.state.proxyPasswordHash;
    if (!username && !passwordHash) {
      return { state: 'missing', source: 'none', username: '', passwordHash: null };
    }
    if (!username || !passwordHash) {
      return { state: 'partial', source: 'dashboard', username: '', passwordHash: null };
    }
    if (!isValidScryptHash(passwordHash)) {
      return { state: 'invalid_hash', source: 'dashboard', username: '', passwordHash: null };
    }
    return { state: 'configured', source: 'dashboard', username, passwordHash };
  }

  setProxyCredentials(username: string, passwordHash: string): void {
    if (this.isProxyAuthEnvManaged()) {
      throw new Error(
        'Proxy credentials are managed by PROXY_USERNAME/PROXY_PASSWORD_HASH environment variables.',
      );
    }
    if (!isValidScryptHash(passwordHash)) {
      throw new Error('Invalid proxy password hash format.');
    }
    this.state.proxyUsername = username.trim();
    this.state.proxyPasswordHash = passwordHash;
    this.save();
  }

  updateSettings(partial: Partial<GatewaySettings>): GatewaySettings {
    this.state.settings = { ...this.state.settings, ...partial };
    this.save();
    return this.state.settings;
  }

  updateAdBlock(partial: Partial<AdBlockConfig>): AdBlockConfig {
    this.state.adblock = {
      ...this.state.adblock,
      ...partial,
      categories: {
        ...this.state.adblock.categories,
        ...(partial.categories ?? {}),
      },
    };
    this.save();
    return this.state.adblock;
  }

  addSpeedTest(result: SpeedTestResult): void {
    this.state.speedTests.unshift(result);
    if (this.state.speedTests.length > 50) {
      this.state.speedTests.length = 50;
    }
    this.save();
  }

  addRedirectEvent(event: RedirectEvent): void {
    this.state.redirectEvents.unshift(event);
    if (this.state.redirectEvents.length > 200) {
      this.state.redirectEvents.length = 200;
    }
    this.save();
  }

  clearRedirectEvents(): void {
    this.state.redirectEvents = [];
    this.save();
  }
}
