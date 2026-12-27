import fs from 'node:fs';
import path from 'node:path';
import type { AdBlockConfig, GatewaySettings, RedirectEvent, SpeedTestResult } from './types.ts';
import type { EnvConfig } from './config.ts';

export interface PersistedState {
  adminPasswordHash: string | null;
  proxyUsername: string;
  proxyPasswordHash: string | null;
  settings: GatewaySettings;
  adblock: AdBlockConfig;
  speedTests: SpeedTestResult[];
  redirectEvents: RedirectEvent[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.resolve(DATA_DIR, 'ax-state.json');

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

  constructor(private env: EnvConfig) {
    this.state = {
      adminPasswordHash: null,
      proxyUsername: env.proxyUsernameEnv || 'axuser',
      proxyPasswordHash: env.proxyPasswordHashEnv || null,
      settings: { ...env.defaultSettings },
      adblock: createDefaultAdBlockConfig(env.adblockEnabledEnv),
      speedTests: [],
      redirectEvents: [],
    };
    this.load();
  }

  private ensureSafeDataDir(): void {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    }
  }

  private load(): void {
    try {
      if (!fs.existsSync(STATE_FILE)) return;
      const raw = fs.readFileSync(STATE_FILE, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedState>;

      if (typeof parsed.adminPasswordHash === 'string' && parsed.adminPasswordHash.startsWith('scrypt:')) {
        this.state.adminPasswordHash = parsed.adminPasswordHash;
      }
      if (!this.env.proxyUsernameEnv && typeof parsed.proxyUsername === 'string' && parsed.proxyUsername.trim()) {
        this.state.proxyUsername = parsed.proxyUsername.trim();
      }
      if (
        !this.env.proxyPasswordHashEnv &&
        typeof parsed.proxyPasswordHash === 'string' &&
        parsed.proxyPasswordHash.startsWith('scrypt:')
      ) {
        this.state.proxyPasswordHash = parsed.proxyPasswordHash;
      }
      if (parsed.settings && typeof parsed.settings === 'object') {
        this.state.settings = {
          ...this.state.settings,
          ...parsed.settings,
          publicHost: this.env.publicHost || parsed.settings.publicHost || '',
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
      const targetPath = path.resolve(STATE_FILE);
      if (!targetPath.startsWith(DATA_DIR + path.sep)) {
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
    if (this.env.adminSecret) return false;
    return !this.state.adminPasswordHash;
  }

  setAdminPasswordHash(hash: string): void {
    this.state.adminPasswordHash = hash;
    this.save();
  }

  setProxyCredentials(username: string, passwordHash: string): void {
    this.state.proxyUsername = username;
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
