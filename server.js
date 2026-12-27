// server.ts
import "dotenv/config";
import express2 from "express";
import http3 from "node:http";
import { fileURLToPath } from "node:url";
import path2 from "node:path";
import fs2 from "node:fs";

// server/config.ts
function parseIntEnv(value, fallback, min, max) {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}
function parsePortList(value, fallback) {
  if (!value || !value.trim()) return fallback;
  const ports = value.split(",").map((p) => Number.parseInt(p.trim(), 10)).filter((p) => Number.isFinite(p) && p >= 1 && p <= 65535);
  return ports.length > 0 ? Array.from(new Set(ports)).sort((a, b) => a - b) : fallback;
}
var DEFAULT_ALLOWED_PORTS = [
  80,
  443,
  8080,
  8443,
  8e3,
  8888,
  21,
  53,
  123,
  587,
  993,
  995,
  5222,
  5228
];
function loadEnvConfig() {
  const apiPort = parseIntEnv(process.env.PORT, 3e3, 1, 65535);
  const isProduction = process.env.NODE_ENV?.trim().toLowerCase() === "production";
  const isRailway = Boolean(
    process.env.RAILWAY_ENVIRONMENT || process.env.RAILWAY_PROJECT_ID || process.env.RAILWAY_SERVICE_ID || process.env.RAILWAY_PUBLIC_DOMAIN
  );
  const publicHost = process.env.PUBLIC_PROXY_HOST?.trim() || process.env.RAILWAY_TCP_PROXY_DOMAIN?.trim() || process.env.RAILWAY_PUBLIC_DOMAIN?.trim() || "";
  const adblockEnvRaw = process.env.ADBLOCK_ENABLED?.trim().toLowerCase();
  const adblockEnabledEnv = adblockEnvRaw === "true" ? true : adblockEnvRaw === "false" ? false : null;
  return {
    apiPort,
    isProduction,
    isRailway,
    publicHost,
    proxyBindHost: process.env.PROXY_BIND_HOST?.trim() || "0.0.0.0",
    frontendOrigin: process.env.FRONTEND_ORIGIN?.trim() || "",
    adminSecret: process.env.ADMIN_SECRET?.trim() || "",
    proxyUsernameEnv: process.env.PROXY_USERNAME?.trim() || "",
    proxyPasswordHashEnv: process.env.PROXY_PASSWORD_HASH?.trim() || "",
    adblockEnabledEnv,
    explicitHttpProxyPort: Boolean(process.env.HTTP_PROXY_PORT?.trim()),
    explicitSocks4ProxyPort: Boolean(process.env.SOCKS4_PROXY_PORT?.trim()),
    explicitSocks5ProxyPort: Boolean(process.env.SOCKS5_PROXY_PORT?.trim()),
    dataDir: process.env.DATA_DIR?.trim() || "",
    defaultSettings: {
      publicHost,
      httpProxyPort: parseIntEnv(process.env.HTTP_PROXY_PORT, 10808, 1024, 65535),
      socks4ProxyPort: parseIntEnv(process.env.SOCKS4_PROXY_PORT, 10804, 1024, 65535),
      socks5ProxyPort: parseIntEnv(process.env.SOCKS5_PROXY_PORT, 10805, 1024, 65535),
      maxConnections: parseIntEnv(process.env.MAX_CONNECTIONS, 200, 5, 5e3),
      connectionTimeoutMs: parseIntEnv(process.env.CONNECTION_TIMEOUT, 15e3, 1e3, 12e4),
      idleTimeoutMs: parseIntEnv(process.env.IDLE_TIMEOUT, 6e4, 5e3, 6e5),
      allowedDestinationPorts: parsePortList(
        process.env.ALLOWED_DESTINATION_PORTS,
        DEFAULT_ALLOWED_PORTS
      ),
      rateLimitMaxPerMinute: parseIntEnv(process.env.RATE_LIMIT_PER_MIN, 180, 10, 5e3),
      bruteForceMaxAttempts: parseIntEnv(process.env.BRUTE_FORCE_MAX_ATTEMPTS, 8, 3, 50),
      bruteForceLockoutMs: parseIntEnv(process.env.BRUTE_FORCE_LOCKOUT_MS, 5 * 60 * 1e3, 1e4, 36e5),
      dnsCacheMaxEntries: 500,
      dnsCacheTtlMs: 6e4,
      monitoringIntervalMs: 2e3,
      allowIpv6: true
    }
  };
}

// server/store.ts
import fs from "node:fs";
import path from "node:path";

// server/security/auth.ts
import crypto from "node:crypto";
var SCRYPT_KEYLEN = 64;
var SESSION_TTL_MS = 12 * 60 * 60 * 1e3;
var MAX_SESSIONS = 100;
function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(plain, salt, SCRYPT_KEYLEN).toString("hex");
  return `scrypt:${salt}:${derived}`;
}
function isValidScryptHash(storedHash) {
  if (!storedHash || typeof storedHash !== "string") return false;
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexKey] = parts;
  if (!salt || salt.length < 8 || /\s/.test(salt)) return false;
  if (!hexKey || hexKey.length !== SCRYPT_KEYLEN * 2 || !/^[0-9a-f]+$/i.test(hexKey)) return false;
  return true;
}
function verifyPasswordHash(plain, storedHash) {
  if (!plain || !isValidScryptHash(storedHash)) return false;
  const [, salt, hexKey] = storedHash.split(":");
  try {
    const derived = crypto.scryptSync(plain, salt, SCRYPT_KEYLEN);
    const expected = Buffer.from(hexKey, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}
function safeCompareStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const digestA = crypto.createHash("sha256").update(a).digest();
  const digestB = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}
var SessionStore = class {
  constructor() {
    this.sessions = /* @__PURE__ */ new Map();
  }
  createSession() {
    this.pruneExpired();
    if (this.sessions.size >= MAX_SESSIONS) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey) this.sessions.delete(oldestKey);
    }
    const token = crypto.randomBytes(32).toString("hex");
    const now = Date.now();
    const expiresAt = now + SESSION_TTL_MS;
    this.sessions.set(token, {
      token,
      role: "admin",
      createdAt: now,
      expiresAt,
      lastSeenAt: now
    });
    return { token, expiresAt };
  }
  validateToken(token) {
    if (!token) return false;
    const record = this.sessions.get(token);
    if (!record) return false;
    const now = Date.now();
    if (now > record.expiresAt) {
      this.sessions.delete(token);
      return false;
    }
    record.lastSeenAt = now;
    return true;
  }
  revokeToken(token) {
    if (token) this.sessions.delete(token);
  }
  revokeAll() {
    this.sessions.clear();
  }
  pruneExpired() {
    const now = Date.now();
    for (const [key, rec] of this.sessions.entries()) {
      if (now > rec.expiresAt) this.sessions.delete(key);
    }
  }
};
function extractBearerToken(authHeader) {
  if (!authHeader) return void 0;
  const match = /^Bearer\s+([a-f0-9]{32,128})$/i.exec(authHeader.trim());
  return match?.[1];
}
function redactSecret(value) {
  if (!value) return "Not configured";
  if (value.length <= 4) return "\u2022\u2022\u2022\u2022";
  return `${value.slice(0, 2)}${"\u2022".repeat(Math.min(8, value.length - 4))}${value.slice(-2)}`;
}

// server/store.ts
var DEFAULT_DATA_DIR = path.resolve(process.cwd(), "data");
function createDefaultAdBlockConfig(enabledOverride) {
  return {
    enabled: enabledOverride ?? false,
    categories: {
      general_ads: true,
      banner_ads: true,
      popup_ads: true,
      video_ads: true,
      tracking: true,
      analytics: true,
      malicious: true
    },
    customBlocklist: [],
    allowlist: ["github.com", "mozilla.org", "wikipedia.org"]
  };
}
var StateStore = class {
  constructor(env) {
    this.env = env;
    this.dataDir = env.dataDir ? path.resolve(env.dataDir) : DEFAULT_DATA_DIR;
    this.stateFile = path.resolve(this.dataDir, "ax-state.json");
    this.state = {
      adminPasswordHash: null,
      proxyUsername: env.proxyUsernameEnv || "",
      proxyPasswordHash: env.proxyPasswordHashEnv || null,
      settings: { ...env.defaultSettings },
      adblock: createDefaultAdBlockConfig(env.adblockEnabledEnv),
      speedTests: [],
      redirectEvents: []
    };
    this.load();
  }
  ensureSafeDataDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true, mode: 448 });
    }
  }
  load() {
    try {
      if (!fs.existsSync(this.stateFile)) return;
      const raw = fs.readFileSync(this.stateFile, "utf8");
      const parsed = JSON.parse(raw);
      if (typeof parsed.adminPasswordHash === "string" && parsed.adminPasswordHash.startsWith("scrypt:")) {
        this.state.adminPasswordHash = parsed.adminPasswordHash;
      }
      const envManagesProxyAuth = this.isProxyAuthEnvManaged();
      if (!envManagesProxyAuth && typeof parsed.proxyUsername === "string" && parsed.proxyUsername.trim()) {
        this.state.proxyUsername = parsed.proxyUsername.trim();
      }
      if (!envManagesProxyAuth && typeof parsed.proxyPasswordHash === "string" && isValidScryptHash(parsed.proxyPasswordHash)) {
        this.state.proxyPasswordHash = parsed.proxyPasswordHash;
      }
      if (parsed.settings && typeof parsed.settings === "object") {
        this.state.settings = {
          ...this.state.settings,
          ...parsed.settings,
          publicHost: this.env.publicHost || parsed.settings.publicHost || "",
          httpProxyPort: this.env.explicitHttpProxyPort ? this.env.defaultSettings.httpProxyPort : parsed.settings.httpProxyPort ?? this.env.defaultSettings.httpProxyPort,
          socks4ProxyPort: this.env.explicitSocks4ProxyPort ? this.env.defaultSettings.socks4ProxyPort : parsed.settings.socks4ProxyPort ?? this.env.defaultSettings.socks4ProxyPort,
          socks5ProxyPort: this.env.explicitSocks5ProxyPort ? this.env.defaultSettings.socks5ProxyPort : parsed.settings.socks5ProxyPort ?? this.env.defaultSettings.socks5ProxyPort
        };
      }
      if (parsed.adblock && typeof parsed.adblock === "object") {
        this.state.adblock = {
          enabled: this.env.adblockEnabledEnv !== null ? this.env.adblockEnabledEnv : Boolean(parsed.adblock.enabled),
          categories: {
            ...this.state.adblock.categories,
            ...parsed.adblock.categories ?? {}
          },
          customBlocklist: Array.isArray(parsed.adblock.customBlocklist) ? parsed.adblock.customBlocklist.slice(0, 1e3) : [],
          allowlist: Array.isArray(parsed.adblock.allowlist) ? parsed.adblock.allowlist.slice(0, 1e3) : this.state.adblock.allowlist
        };
      }
      if (Array.isArray(parsed.speedTests)) {
        this.state.speedTests = parsed.speedTests.slice(0, 50);
      }
      if (Array.isArray(parsed.redirectEvents)) {
        this.state.redirectEvents = parsed.redirectEvents.slice(0, 200);
      }
    } catch {
    }
  }
  save() {
    try {
      this.ensureSafeDataDir();
      const targetPath = path.resolve(this.stateFile);
      if (!targetPath.startsWith(this.dataDir + path.sep)) {
        throw new Error("Unsafe state file path");
      }
      const tmpPath = `${targetPath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), { encoding: "utf8", mode: 384 });
      fs.renameSync(tmpPath, targetPath);
    } catch {
    }
  }
  getState() {
    return this.state;
  }
  isAdminSetupRequired() {
    return false;
  }
  setAdminPasswordHash(hash) {
    this.state.adminPasswordHash = hash;
    this.save();
  }
  isProxyAuthEnvManaged() {
    return Boolean(this.env.proxyUsernameEnv || this.env.proxyPasswordHashEnv);
  }
  getProxyAuthStatus() {
    if (this.isProxyAuthEnvManaged()) {
      const username2 = this.env.proxyUsernameEnv;
      const passwordHash2 = this.env.proxyPasswordHashEnv || null;
      if (!username2 || !passwordHash2) {
        return { state: "partial", source: "env", username: "", passwordHash: null };
      }
      if (!isValidScryptHash(passwordHash2)) {
        return { state: "invalid_hash", source: "env", username: "", passwordHash: null };
      }
      return { state: "configured", source: "env", username: username2, passwordHash: passwordHash2 };
    }
    const username = this.state.proxyUsername.trim();
    const passwordHash = this.state.proxyPasswordHash;
    if (!username && !passwordHash) {
      return { state: "missing", source: "none", username: "", passwordHash: null };
    }
    if (!username || !passwordHash) {
      return { state: "partial", source: "dashboard", username: "", passwordHash: null };
    }
    if (!isValidScryptHash(passwordHash)) {
      return { state: "invalid_hash", source: "dashboard", username: "", passwordHash: null };
    }
    return { state: "configured", source: "dashboard", username, passwordHash };
  }
  setProxyCredentials(username, passwordHash) {
    if (this.isProxyAuthEnvManaged()) {
      throw new Error(
        "Proxy credentials are managed by PROXY_USERNAME/PROXY_PASSWORD_HASH environment variables."
      );
    }
    if (!isValidScryptHash(passwordHash)) {
      throw new Error("Invalid proxy password hash format.");
    }
    this.state.proxyUsername = username.trim();
    this.state.proxyPasswordHash = passwordHash;
    this.save();
  }
  updateSettings(partial) {
    this.state.settings = { ...this.state.settings, ...partial };
    this.save();
    return this.state.settings;
  }
  updateAdBlock(partial) {
    this.state.adblock = {
      ...this.state.adblock,
      ...partial,
      categories: {
        ...this.state.adblock.categories,
        ...partial.categories ?? {}
      }
    };
    this.save();
    return this.state.adblock;
  }
  addSpeedTest(result) {
    this.state.speedTests.unshift(result);
    if (this.state.speedTests.length > 50) {
      this.state.speedTests.length = 50;
    }
    this.save();
  }
  addRedirectEvent(event) {
    this.state.redirectEvents.unshift(event);
    if (this.state.redirectEvents.length > 200) {
      this.state.redirectEvents.length = 200;
    }
    this.save();
  }
  clearRedirectEvents() {
    this.state.redirectEvents = [];
    this.save();
  }
};

// server/security/rateLimiter.ts
var SecurityRateLimiter = class {
  constructor(windowMs = 6e4, maxRequestsPerWindow = 180, maxFailedAttempts = 8, lockoutMs = 5 * 60 * 1e3) {
    this.windowMs = windowMs;
    this.maxRequestsPerWindow = maxRequestsPerWindow;
    this.maxFailedAttempts = maxFailedAttempts;
    this.lockoutMs = lockoutMs;
    this.buckets = /* @__PURE__ */ new Map();
    this.maxBuckets = 5e3;
  }
  updateLimits(opts) {
    if (opts.maxRequestsPerWindow) this.maxRequestsPerWindow = opts.maxRequestsPerWindow;
    if (opts.maxFailedAttempts) this.maxFailedAttempts = opts.maxFailedAttempts;
    if (opts.lockoutMs) this.lockoutMs = opts.lockoutMs;
  }
  getBucket(key) {
    const now = Date.now();
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size >= this.maxBuckets) {
        this.prune(now);
      }
      bucket = { timestamps: [], failedAttempts: 0, lockedUntil: 0, lastActivity: now };
      this.buckets.set(key, bucket);
    }
    bucket.lastActivity = now;
    return bucket;
  }
  isLockedOut(key) {
    const bucket = this.buckets.get(key);
    if (!bucket) return { locked: false, retryAfterMs: 0 };
    const now = Date.now();
    if (bucket.lockedUntil > now) {
      return { locked: true, retryAfterMs: bucket.lockedUntil - now };
    }
    return { locked: false, retryAfterMs: 0 };
  }
  checkRateLimit(key, customLimit) {
    const now = Date.now();
    const bucket = this.getBucket(key);
    if (bucket.lockedUntil > now) {
      return { allowed: false, remaining: 0, retryAfterMs: bucket.lockedUntil - now };
    }
    const cutoff = now - this.windowMs;
    while (bucket.timestamps.length > 0 && bucket.timestamps[0] < cutoff) {
      bucket.timestamps.shift();
    }
    const limit = customLimit ?? this.maxRequestsPerWindow;
    if (bucket.timestamps.length >= limit) {
      const retryAfterMs = Math.max(500, bucket.timestamps[0] + this.windowMs - now);
      return { allowed: false, remaining: 0, retryAfterMs };
    }
    bucket.timestamps.push(now);
    return { allowed: true, remaining: Math.max(0, limit - bucket.timestamps.length), retryAfterMs: 0 };
  }
  recordAuthFailure(key) {
    const bucket = this.getBucket(key);
    const now = Date.now();
    if (bucket.lockedUntil > now) {
      return { locked: true, attempts: bucket.failedAttempts };
    }
    bucket.failedAttempts += 1;
    if (bucket.failedAttempts >= this.maxFailedAttempts) {
      bucket.lockedUntil = now + this.lockoutMs;
      return { locked: true, attempts: bucket.failedAttempts };
    }
    return { locked: false, attempts: bucket.failedAttempts };
  }
  recordAuthSuccess(key) {
    const bucket = this.buckets.get(key);
    if (bucket) {
      bucket.failedAttempts = 0;
      bucket.lockedUntil = 0;
    }
  }
  getStats() {
    const now = Date.now();
    let lockedIps = 0;
    for (const bucket of this.buckets.values()) {
      if (bucket.lockedUntil > now) lockedIps += 1;
    }
    return { trackedIps: this.buckets.size, lockedIps };
  }
  prune(now = Date.now()) {
    const staleThreshold = now - Math.max(this.windowMs, this.lockoutMs);
    for (const [key, bucket] of this.buckets.entries()) {
      if (bucket.lastActivity < staleThreshold && bucket.lockedUntil <= now) {
        this.buckets.delete(key);
      }
    }
    if (this.buckets.size >= this.maxBuckets) {
      const dropCount = Math.floor(this.maxBuckets * 0.2);
      let dropped = 0;
      for (const key of this.buckets.keys()) {
        this.buckets.delete(key);
        dropped += 1;
        if (dropped >= dropCount) break;
      }
    }
  }
  clear(key) {
    if (key) {
      this.buckets.delete(key);
    } else {
      this.buckets.clear();
    }
  }
};

// server/adblock/defaultLists.ts
var CURATED_FILTER_LISTS = [
  {
    id: "ax-general-ads",
    name: "AX General Advertising Core",
    category: "general_ads",
    source: "https://easylist.to/ (curated subset)",
    license: "GPL-3.0 / CC BY-SA 3.0",
    domains: [
      "doubleclick.net",
      "googlesyndication.com",
      "googleadservices.com",
      "adservice.google.com",
      "adnxs.com",
      "adsrvr.org",
      "rubiconproject.com",
      "pubmatic.com",
      "openx.net",
      "casalemedia.com",
      "advertising.com",
      "taboola.com",
      "outbrain.com",
      "mgid.com",
      "criteo.com",
      "criteo.net"
    ]
  },
  {
    id: "ax-banner-ads",
    name: "AX Banner & Display Networks",
    category: "banner_ads",
    source: "https://github.com/StevenBlack/hosts (curated subset)",
    license: "MIT",
    domains: [
      "pagead2.googlesyndication.com",
      "tpc.googlesyndication.com",
      "media.net",
      "yieldmo.com",
      "smartadserver.com",
      "indexww.com",
      "33across.com",
      "sovrn.com",
      "bidswitch.net",
      "revcontent.com"
    ]
  },
  {
    id: "ax-popup-ads",
    name: "AX Pop-up & Pop-under Guard",
    category: "popup_ads",
    source: "https://github.com/hagezi/dns-blocklists (curated subset)",
    license: "GPL-3.0",
    domains: [
      "popads.net",
      "popcash.net",
      "propellerads.com",
      "adcash.com",
      "exoclick.com",
      "juicyads.com",
      "trafficjunky.net",
      "clickadu.com",
      "hilltopads.com"
    ]
  },
  {
    id: "ax-video-ads",
    name: "AX Video Ad Domains",
    category: "video_ads",
    source: "https://oisd.nl/ (curated subset)",
    license: "Custom Non-Commercial / Attribution",
    domains: [
      "imasdk.googleapis.com",
      "spotxchange.com",
      "teads.tv",
      "springserve.com",
      "vidible.tv",
      "freewheel.tv",
      "innovid.com",
      "stickyadstv.com"
    ]
  },
  {
    id: "ax-tracking",
    name: "AX Cross-Site Tracking Protection",
    category: "tracking",
    source: "https://github.com/AdguardTeam/AdguardDNS (curated subset)",
    license: "GPL-3.0",
    domains: [
      "scorecardresearch.com",
      "quantserve.com",
      "bluekai.com",
      "krxd.net",
      "exelator.com",
      "demdex.net",
      "agkn.com",
      "rlcdn.com",
      "tapad.com",
      "crwdcntrl.net"
    ]
  },
  {
    id: "ax-analytics",
    name: "AX Telemetry & Analytics Trackers",
    category: "analytics",
    source: "https://github.com/crazy-max/WindowsSpyBlocker (curated subset)",
    license: "MIT",
    domains: [
      "google-analytics.com",
      "ssl.google-analytics.com",
      "hotjar.com",
      "mixpanel.com",
      "fullstory.com",
      "segment.io",
      "clarity.ms",
      "browser-intake-datadoghq.com",
      "newrelic.com"
    ]
  },
  {
    id: "ax-malicious",
    name: "AX Known Malicious & Phishing Domains",
    category: "malicious",
    source: "https://urlhaus.abuse.ch/ (synthetic test & known patterns)",
    license: "CC0",
    domains: [
      "malware-test.ax-guard.invalid",
      "phishing-check.ax-guard.invalid",
      "coinhive.com",
      "coin-hive.com",
      "cryptoloot.pro",
      "jsecoin.com",
      "mineralt.io"
    ]
  }
];

// server/adblock/filterEngine.ts
function normalizeDomain(raw) {
  let d = raw.trim().toLowerCase();
  if (d.startsWith("http://") || d.startsWith("https://")) {
    try {
      d = new URL(d).hostname;
    } catch {
    }
  }
  if (d.startsWith("*.")) d = d.slice(2);
  if (d.endsWith(".")) d = d.slice(0, -1);
  return d;
}
function isValidDomainPattern(domain) {
  if (!domain || domain.length > 253) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain);
}
function lookupDomainInSet(domain, set) {
  if (set.has(domain)) return domain;
  let dotIdx = domain.indexOf(".");
  while (dotIdx !== -1) {
    const parent = domain.slice(dotIdx + 1);
    if (set.has(parent)) return parent;
    dotIdx = domain.indexOf(".", dotIdx + 1);
  }
  return null;
}
var AdBlockEngine = class {
  constructor(initialConfig) {
    this.allowSet = /* @__PURE__ */ new Set();
    this.customBlockSet = /* @__PURE__ */ new Set();
    this.categorySets = /* @__PURE__ */ new Map();
    this.lastFilterUpdate = Date.now();
    this.filterUpdateStatus = "Loaded curated local definitions";
    this.totalBlockedRequests = 0;
    this.totalAllowedRequests = 0;
    this.byCategory = {
      general_ads: 0,
      banner_ads: 0,
      popup_ads: 0,
      video_ads: 0,
      tracking: 0,
      analytics: 0,
      malicious: 0
    };
    this.recentBlocked = [];
    this.config = {
      ...initialConfig,
      categories: { ...initialConfig.categories },
      customBlocklist: [...initialConfig.customBlocklist],
      allowlist: [...initialConfig.allowlist]
    };
    this.rebuildIndexes();
  }
  rebuildIndexes() {
    this.allowSet = new Set(
      this.config.allowlist.map(normalizeDomain).filter(isValidDomainPattern)
    );
    this.customBlockSet = new Set(
      this.config.customBlocklist.map(normalizeDomain).filter(isValidDomainPattern)
    );
    this.categorySets.clear();
    for (const list of CURATED_FILTER_LISTS) {
      if (!this.config.categories[list.category]) continue;
      let set = this.categorySets.get(list.category);
      if (!set) {
        set = /* @__PURE__ */ new Set();
        this.categorySets.set(list.category, set);
      }
      for (const domain of list.domains) {
        set.add(normalizeDomain(domain));
      }
    }
    this.lastFilterUpdate = Date.now();
  }
  updateConfig(nextConfig) {
    this.config = {
      enabled: nextConfig.enabled,
      categories: { ...nextConfig.categories },
      customBlocklist: Array.from(new Set(nextConfig.customBlocklist.map(normalizeDomain).filter(isValidDomainPattern))),
      allowlist: Array.from(new Set(nextConfig.allowlist.map(normalizeDomain).filter(isValidDomainPattern)))
    };
    this.rebuildIndexes();
    this.filterUpdateStatus = `Rules rebuilt (${this.getTotalActiveDomainCount()} active domains)`;
  }
  setEnabled(enabled) {
    this.config.enabled = enabled;
  }
  isEnabled() {
    return this.config.enabled;
  }
  getConfig() {
    return {
      enabled: this.config.enabled,
      categories: { ...this.config.categories },
      customBlocklist: [...this.config.customBlocklist],
      allowlist: [...this.config.allowlist]
    };
  }
  getTotalActiveDomainCount() {
    let count = this.customBlockSet.size;
    for (const set of this.categorySets.values()) {
      count += set.size;
    }
    return count;
  }
  getFilterLists() {
    return CURATED_FILTER_LISTS.map((list) => ({
      id: list.id,
      name: list.name,
      category: list.category,
      source: list.source,
      license: list.license,
      enabled: Boolean(this.config.categories[list.category]),
      domainCount: list.domains.length,
      lastUpdated: this.lastFilterUpdate,
      status: this.config.categories[list.category] ? "active" : "disabled"
    }));
  }
  /**
   * Evaluates a target host against AX AdBlock rules.
   * Zero-overhead bypass when master switch is OFF.
   */
  evaluateDomain(rawHost, recordStats = true) {
    if (!this.config.enabled) {
      return { blocked: false, domain: rawHost };
    }
    const domain = normalizeDomain(rawHost);
    if (!domain) return { blocked: false, domain: rawHost };
    if (lookupDomainInSet(domain, this.allowSet)) {
      if (recordStats) this.totalAllowedRequests += 1;
      return { blocked: false, domain, reason: "Allowlisted domain" };
    }
    const customMatch = lookupDomainInSet(domain, this.customBlockSet);
    if (customMatch) {
      if (recordStats) {
        this.totalBlockedRequests += 1;
        this.byCategory.general_ads += 1;
        this.pushRecent({ timestamp: Date.now(), domain, category: "custom", source: "Custom Blocklist" });
      }
      return {
        blocked: true,
        domain,
        category: "custom",
        source: "Custom Blocklist",
        reason: `Matched custom block rule '${customMatch}'`
      };
    }
    for (const [category, set] of this.categorySets.entries()) {
      const matched = lookupDomainInSet(domain, set);
      if (matched) {
        if (recordStats) {
          this.totalBlockedRequests += 1;
          this.byCategory[category] += 1;
          this.pushRecent({ timestamp: Date.now(), domain, category, source: `AX ${category.replace("_", " ")}` });
        }
        return {
          blocked: true,
          domain,
          category,
          source: `AX ${category.replace("_", " ")}`,
          reason: `Matched ${category} rule '${matched}'`
        };
      }
    }
    if (recordStats) this.totalAllowedRequests += 1;
    return { blocked: false, domain };
  }
  pushRecent(entry) {
    this.recentBlocked.unshift(entry);
    if (this.recentBlocked.length > 50) {
      this.recentBlocked.length = 50;
    }
  }
  getStatistics() {
    const totalAdvertisingBlocked = this.byCategory.general_ads + this.byCategory.banner_ads + this.byCategory.popup_ads + this.byCategory.video_ads;
    const totalTrackerBlocked = this.byCategory.tracking + this.byCategory.analytics;
    const totalMaliciousBlocked = this.byCategory.malicious;
    return {
      enabled: this.config.enabled,
      totalBlockedDomains: this.getTotalActiveDomainCount(),
      totalBlockedRequests: this.totalBlockedRequests,
      totalTrackerBlocked,
      totalAdvertisingBlocked,
      totalMaliciousBlocked,
      totalAllowedRequests: this.totalAllowedRequests,
      lastFilterUpdate: this.lastFilterUpdate,
      filterUpdateStatus: this.filterUpdateStatus,
      byCategory: { ...this.byCategory },
      recentBlocked: [...this.recentBlocked]
    };
  }
  refreshFilters() {
    this.rebuildIndexes();
    this.filterUpdateStatus = `Verified ${this.getTotalActiveDomainCount()} active domains`;
    return {
      updatedAt: this.lastFilterUpdate,
      totalDomains: this.getTotalActiveDomainCount(),
      status: this.filterUpdateStatus
    };
  }
};

// server/proxy/connectionManager.ts
import crypto2 from "node:crypto";
var ConnectionManager = class {
  constructor() {
    this.active = /* @__PURE__ */ new Map();
    this.counters = {
      http: { totalConnections: 0, failedConnections: 0, blockedConnections: 0, timeoutCount: 0, bytesIn: 0, bytesOut: 0 },
      socks4: { totalConnections: 0, failedConnections: 0, blockedConnections: 0, timeoutCount: 0, bytesIn: 0, bytesOut: 0 },
      socks5: { totalConnections: 0, failedConnections: 0, blockedConnections: 0, timeoutCount: 0, bytesIn: 0, bytesOut: 0 }
    };
    this.recentTcpTimesMs = [];
    this.maxConnections = 200;
  }
  setMaxConnections(limit) {
    this.maxConnections = limit;
  }
  bucketFor(protocol) {
    if (protocol === "http" || protocol === "https-connect") return "http";
    if (protocol === "socks4" || protocol === "socks4a") return "socks4";
    return "socks5";
  }
  canAccept() {
    return this.active.size < this.maxConnections;
  }
  getActiveCount() {
    return this.active.size;
  }
  getActiveCountByBucket(bucket) {
    let count = 0;
    for (const item of this.active.values()) {
      if (this.bucketFor(item.meta.protocol) === bucket) count += 1;
    }
    return count;
  }
  register(params) {
    const id = crypto2.randomBytes(6).toString("hex");
    const meta = {
      id,
      protocol: params.protocol,
      clientIp: params.clientSocket.remoteAddress || "unknown",
      clientPort: params.clientSocket.remotePort || 0,
      targetHost: params.targetHost,
      targetPort: params.targetPort,
      resolvedIp: params.resolvedIp ?? null,
      startedAt: Date.now(),
      bytesIn: 0,
      bytesOut: 0,
      dnsTimeMs: params.dnsTimeMs ?? null,
      tcpConnectMs: null,
      state: "connecting",
      username: params.username
    };
    const bucket = this.bucketFor(params.protocol);
    this.counters[bucket].totalConnections += 1;
    this.active.set(id, { meta, clientSocket: params.clientSocket, targetSocket: null });
    return meta;
  }
  attachTarget(id, targetSocket, tcpConnectMs) {
    const entry = this.active.get(id);
    if (!entry) return;
    entry.targetSocket = targetSocket;
    entry.meta.tcpConnectMs = tcpConnectMs;
    entry.meta.state = "active";
    this.recentTcpTimesMs.push(tcpConnectMs);
    if (this.recentTcpTimesMs.length > 50) this.recentTcpTimesMs.shift();
  }
  addBytes(id, bytesInDelta, bytesOutDelta) {
    const entry = this.active.get(id);
    if (!entry) return;
    const bucket = this.bucketFor(entry.meta.protocol);
    if (bytesInDelta > 0) {
      entry.meta.bytesIn += bytesInDelta;
      this.counters[bucket].bytesIn += bytesInDelta;
    }
    if (bytesOutDelta > 0) {
      entry.meta.bytesOut += bytesOutDelta;
      this.counters[bucket].bytesOut += bytesOutDelta;
    }
  }
  recordFailure(protocol) {
    this.counters[this.bucketFor(protocol)].failedConnections += 1;
  }
  recordBlocked(protocol) {
    this.counters[this.bucketFor(protocol)].blockedConnections += 1;
  }
  recordTimeout(protocol) {
    this.counters[this.bucketFor(protocol)].timeoutCount += 1;
  }
  remove(id) {
    this.active.delete(id);
  }
  terminate(id) {
    const entry = this.active.get(id);
    if (!entry) return false;
    entry.meta.state = "closing";
    try {
      entry.targetSocket?.destroy();
    } catch {
    }
    try {
      entry.clientSocket.destroy();
    } catch {
    }
    this.active.delete(id);
    return true;
  }
  terminateAll() {
    const count = this.active.size;
    for (const id of Array.from(this.active.keys())) {
      this.terminate(id);
    }
    return count;
  }
  getActiveConnections() {
    return Array.from(this.active.values()).map((item) => ({ ...item.meta })).sort((a, b) => b.startedAt - a.startedAt);
  }
  getBucketCounters(bucket) {
    return { ...this.counters[bucket] };
  }
  getAggregateCounters() {
    const values = Object.values(this.counters);
    return values.reduce(
      (acc, cur) => ({
        totalConnections: acc.totalConnections + cur.totalConnections,
        failedConnections: acc.failedConnections + cur.failedConnections,
        blockedConnections: acc.blockedConnections + cur.blockedConnections,
        timeoutCount: acc.timeoutCount + cur.timeoutCount,
        bytesIn: acc.bytesIn + cur.bytesIn,
        bytesOut: acc.bytesOut + cur.bytesOut
      }),
      { totalConnections: 0, failedConnections: 0, blockedConnections: 0, timeoutCount: 0, bytesIn: 0, bytesOut: 0 }
    );
  }
  getAverageTcpConnectMs() {
    if (this.recentTcpTimesMs.length === 0) return null;
    const sum = this.recentTcpTimesMs.reduce((a, b) => a + b, 0);
    return Math.round(sum / this.recentTcpTimesMs.length * 100) / 100;
  }
};

// server/proxy/dnsCache.ts
import dns from "node:dns/promises";
import net2 from "node:net";

// server/security/ipGuard.ts
import net from "node:net";
var BLOCKED_HOSTNAMES = /* @__PURE__ */ new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data"
]);
function ipv4ToInt(ip) {
  const parts = ip.split(".").map((octet) => Number.parseInt(octet, 10));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return -1;
  }
  return (parts[0] << 24 >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3] >>> 0;
}
function inCidr4(ipInt, baseIp, prefixLen) {
  const baseInt = ipv4ToInt(baseIp);
  if (baseInt < 0 || ipInt < 0) return false;
  const mask = prefixLen === 0 ? 0 : 4294967295 << 32 - prefixLen >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}
var BLOCKED_IPV4_CIDRS = [
  { base: "0.0.0.0", prefix: 8, reason: "Unspecified/current network (0.0.0.0/8) blocked" },
  { base: "10.0.0.0", prefix: 8, reason: "Private network RFC1918 (10.0.0.0/8) blocked" },
  { base: "100.64.0.0", prefix: 10, reason: "Carrier-grade NAT (100.64.0.0/10) blocked" },
  { base: "127.0.0.0", prefix: 8, reason: "Loopback address (127.0.0.0/8) blocked" },
  { base: "169.254.0.0", prefix: 16, reason: "Link-local / cloud metadata (169.254.0.0/16) blocked" },
  { base: "172.16.0.0", prefix: 12, reason: "Private network RFC1918 (172.16.0.0/12) blocked" },
  { base: "192.0.0.0", prefix: 24, reason: "IETF protocol assignment (192.0.0.0/24) blocked" },
  { base: "192.0.2.0", prefix: 24, reason: "Documentation range TEST-NET-1 blocked" },
  { base: "192.168.0.0", prefix: 16, reason: "Private network RFC1918 (192.168.0.0/16) blocked" },
  { base: "198.18.0.0", prefix: 15, reason: "Benchmark network (198.18.0.0/15) blocked" },
  { base: "198.51.100.0", prefix: 24, reason: "Documentation range TEST-NET-2 blocked" },
  { base: "203.0.113.0", prefix: 24, reason: "Documentation range TEST-NET-3 blocked" },
  { base: "224.0.0.0", prefix: 4, reason: "Multicast range (224.0.0.0/4) blocked" },
  { base: "240.0.0.0", prefix: 4, reason: "Reserved range (240.0.0.0/4) blocked" }
];
function extractMappedIpv4(ip) {
  const lower = ip.toLowerCase();
  const mappedPrefix = "::ffff:";
  if (!lower.startsWith(mappedPrefix)) return null;
  const tail = lower.slice(mappedPrefix.length);
  if (net.isIPv4(tail)) {
    return tail;
  }
  const hexParts = tail.split(":");
  if (hexParts.length === 2) {
    const hi = Number.parseInt(hexParts[0], 16);
    const lo = Number.parseInt(hexParts[1], 16);
    if (Number.isInteger(hi) && Number.isInteger(lo) && hi >= 0 && hi <= 65535 && lo >= 0 && lo <= 65535) {
      return `${hi >> 8 & 255}.${hi & 255}.${lo >> 8 & 255}.${lo & 255}`;
    }
  }
  return null;
}
function normalizeHostInput(rawHost) {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  return host;
}
function isBlockedIp(rawIp) {
  const ip = normalizeHostInput(rawIp);
  const family = net.isIP(ip);
  if (family === 4) {
    const ipInt = ipv4ToInt(ip);
    if (ipInt < 0) return { allowed: false, reason: "Invalid IPv4 address" };
    for (const range of BLOCKED_IPV4_CIDRS) {
      if (inCidr4(ipInt, range.base, range.prefix)) {
        return { allowed: false, reason: range.reason };
      }
    }
    return { allowed: true };
  }
  if (family === 6) {
    const mapped = extractMappedIpv4(ip);
    if (mapped) {
      return isBlockedIp(mapped);
    }
    if (ip === "::" || ip === "0:0:0:0:0:0:0:0") {
      return { allowed: false, reason: "IPv6 unspecified address blocked" };
    }
    if (ip === "::1" || ip === "0:0:0:0:0:0:0:1") {
      return { allowed: false, reason: "IPv6 loopback address (::1) blocked" };
    }
    const firstHextet = Number.parseInt(ip.split(":")[0] || "0", 16);
    if (Number.isInteger(firstHextet)) {
      if ((firstHextet & 65024) === 64512) {
        return { allowed: false, reason: "IPv6 unique local address (fc00::/7) blocked" };
      }
      if ((firstHextet & 65472) === 65152) {
        return { allowed: false, reason: "IPv6 link-local address (fe80::/10) blocked" };
      }
      if ((firstHextet & 65280) === 65280) {
        return { allowed: false, reason: "IPv6 multicast address (ff00::/8) blocked" };
      }
    }
    if (ip.startsWith("64:ff9b:") || ip.startsWith("2002:")) {
      return { allowed: false, reason: "IPv6 transition/NAT64 embedded address blocked" };
    }
    return { allowed: true };
  }
  return { allowed: false, reason: "Malformed IP address" };
}
function validateDestinationHost(rawHost) {
  const host = normalizeHostInput(rawHost);
  if (!host || host.length > 255) {
    return { allowed: false, reason: "Empty or oversized destination host" };
  }
  if (host.includes("\0") || /\s/.test(host)) {
    return { allowed: false, reason: "Invalid characters in destination host" };
  }
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return { allowed: false, reason: `Internal hostname '${host}' blocked by SSRF policy` };
  }
  if (net.isIP(host)) {
    return isBlockedIp(host);
  }
  if (!/^[a-z0-9.-]+$/.test(host) || host.startsWith(".") || host.startsWith("-") || host.includes("..")) {
    return { allowed: false, reason: "Invalid hostname syntax" };
  }
  return { allowed: true };
}
function validateDestinationPort(port, allowedPorts) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, reason: "Destination port out of range (1-65535)" };
  }
  if (allowedPorts.length > 0 && !allowedPorts.includes(port)) {
    return { allowed: false, reason: `Destination port ${port} is not allowed by outbound policy` };
  }
  return { allowed: true };
}

// server/proxy/dnsCache.ts
var SafeDnsResolver = class {
  constructor(maxEntries = 500, ttlMs = 6e4, allowIpv6 = true) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.allowIpv6 = allowIpv6;
    this.cache = /* @__PURE__ */ new Map();
    this.recentTimingsMs = [];
  }
  configure(opts) {
    if (opts.maxEntries) this.maxEntries = opts.maxEntries;
    if (opts.ttlMs) this.ttlMs = opts.ttlMs;
    if (typeof opts.allowIpv6 === "boolean") this.allowIpv6 = opts.allowIpv6;
  }
  recordTiming(ms) {
    this.recentTimingsMs.push(ms);
    if (this.recentTimingsMs.length > 50) {
      this.recentTimingsMs.shift();
    }
  }
  getAverageDnsTimeMs() {
    if (this.recentTimingsMs.length === 0) return null;
    const sum = this.recentTimingsMs.reduce((a, b) => a + b, 0);
    return Math.round(sum / this.recentTimingsMs.length * 100) / 100;
  }
  getCacheStats() {
    return { entries: this.cache.size, maxEntries: this.maxEntries };
  }
  clearCache() {
    this.cache.clear();
  }
  async resolveAndValidate(rawHost) {
    const start = performance.now();
    const host = normalizeHostInput(rawHost);
    const hostCheck = validateDestinationHost(host);
    if (!hostCheck.allowed) {
      return {
        allowed: false,
        dnsTimeMs: Math.round((performance.now() - start) * 100) / 100,
        cached: false,
        reason: hostCheck.reason
      };
    }
    if (net2.isIP(host)) {
      const ipCheck = isBlockedIp(host);
      return {
        allowed: ipCheck.allowed,
        address: ipCheck.allowed ? host : void 0,
        addresses: ipCheck.allowed ? [host] : void 0,
        dnsTimeMs: 0,
        cached: false,
        reason: ipCheck.reason
      };
    }
    const now = Date.now();
    const existing = this.cache.get(host);
    if (existing && existing.expiresAt > now && existing.addresses.length > 0) {
      this.cache.delete(host);
      this.cache.set(host, existing);
      for (const addr of existing.addresses) {
        const recheck = isBlockedIp(addr);
        if (!recheck.allowed) {
          this.cache.delete(host);
          return {
            allowed: false,
            dnsTimeMs: 0,
            cached: true,
            reason: `DNS rebinding protection: ${recheck.reason}`
          };
        }
      }
      return {
        allowed: true,
        address: existing.addresses[0],
        addresses: existing.addresses,
        dnsTimeMs: 0.1,
        cached: true
      };
    }
    try {
      const records = await dns.lookup(host, { all: true, verbatim: false });
      const dnsTimeMs = Math.round((performance.now() - start) * 100) / 100;
      this.recordTiming(dnsTimeMs);
      if (!records || records.length === 0) {
        return {
          allowed: false,
          dnsTimeMs,
          cached: false,
          reason: `DNS lookup returned no addresses for '${host}'`
        };
      }
      for (const rec of records) {
        const check = isBlockedIp(rec.address);
        if (!check.allowed) {
          return {
            allowed: false,
            dnsTimeMs,
            cached: false,
            reason: `DNS resolution for '${host}' (${rec.address}) blocked: ${check.reason}`
          };
        }
      }
      const preferred = records.filter((r) => this.allowIpv6 ? true : r.family === 4);
      const sorted = [
        ...preferred.filter((r) => r.family === 4),
        ...preferred.filter((r) => r.family === 6)
      ];
      if (sorted.length === 0) {
        return {
          allowed: false,
          dnsTimeMs,
          cached: false,
          reason: `No permitted IP family address found for '${host}'`
        };
      }
      const addresses = sorted.map((r) => r.address);
      if (this.cache.size >= this.maxEntries) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey) this.cache.delete(oldestKey);
      }
      this.cache.set(host, {
        addresses,
        expiresAt: now + this.ttlMs,
        resolvedAt: now
      });
      return {
        allowed: true,
        address: addresses[0],
        addresses,
        dnsTimeMs,
        cached: false
      };
    } catch (err) {
      const dnsTimeMs = Math.round((performance.now() - start) * 100) / 100;
      this.recordTiming(dnsTimeMs);
      const message = err instanceof Error ? err.message : "DNS resolution failed";
      return {
        allowed: false,
        dnsTimeMs,
        cached: false,
        reason: message
      };
    }
  }
};

// server/proxy/httpProxy.ts
import http from "node:http";
import net3 from "node:net";
import { URL as URL2 } from "node:url";
function parseBasicProxyAuth(headerValue) {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return null;
  const match = /^basic\s+(.+)$/i.exec(raw.trim());
  if (!match) return null;
  const encoded = match[1].trim();
  if (!encoded) return null;
  try {
    const decoded = Buffer.from(encoded, "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    if (sep === -1) return null;
    return { username: decoded.slice(0, sep), password: decoded.slice(sep + 1) };
  } catch {
    return null;
  }
}
var HttpProxyServer = class {
  constructor(deps) {
    this.deps = deps;
    this.server = null;
    this.status = "stopped";
    this.lastError = null;
    this.currentPort = 0;
    this.currentHost = "0.0.0.0";
  }
  getStatus() {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError
    };
  }
  authenticate(clientIp, headerValue) {
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    if (lock.locked) {
      return { ok: false, statusCode: 429, message: "Too many failed auth attempts. Temporarily locked." };
    }
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (!rl.allowed) {
      return { ok: false, statusCode: 429, message: "Proxy rate limit exceeded." };
    }
    if (!this.deps.hasProxyCredentials()) {
      const authState = this.deps.getProxyAuthState?.().state ?? "missing";
      const message = authState === "invalid_hash" ? "Proxy credentials invalid: PROXY_PASSWORD_HASH must be in scrypt:<salt>:<128-hex> format." : authState === "partial" ? "Proxy credentials incomplete. Set both PROXY_USERNAME and PROXY_PASSWORD_HASH." : "Proxy credentials not configured. Set PROXY_USERNAME and PROXY_PASSWORD_HASH or configure in dashboard.";
      return {
        ok: false,
        statusCode: 503,
        message
      };
    }
    const creds = parseBasicProxyAuth(headerValue);
    if (!creds) {
      return { ok: false, statusCode: 407, message: "Proxy authentication required." };
    }
    if (!this.deps.verifyProxyCredentials(creds.username, creds.password)) {
      this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
      return { ok: false, statusCode: 407, message: "Invalid proxy credentials." };
    }
    this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
    return { ok: true, statusCode: 200, message: "OK", username: creds.username };
  }
  async start(port, bindHost = "0.0.0.0") {
    if (this.server && this.status === "running") return;
    this.status = "starting";
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;
    const server = http.createServer((req, res) => {
      void this.handleHttpForward(req, res);
    });
    server.on("connect", (req, clientSocket, head) => {
      void this.handleConnect(req, clientSocket, head);
    });
    server.on("clientError", (_err, socket) => {
      if (socket.writable) {
        socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      } else {
        socket.destroy();
      }
    });
    server.on("error", (err) => {
      this.lastError = err.message;
      this.status = "error";
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.lastError = err.message;
        this.status = "error";
        reject(err);
      };
      server.once("error", onError);
      server.listen(port, bindHost, () => {
        server.removeListener("error", onError);
        this.server = server;
        this.status = "running";
        resolve();
      });
    });
  }
  async stop() {
    if (!this.server) {
      this.status = "stopped";
      return;
    }
    this.status = "stopping";
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.status = "stopped";
  }
  async handleHttpForward(req, res) {
    const clientIp = req.socket.remoteAddress || "unknown";
    const auth = this.authenticate(clientIp, req.headers["proxy-authorization"]);
    if (!auth.ok) {
      this.deps.connectionManager.recordBlocked("http");
      const headers = {
        "Content-Type": "text/plain; charset=utf-8",
        "Connection": "close"
      };
      if (auth.statusCode === 407) {
        headers["Proxy-Authenticate"] = 'Basic realm="AX Proxy Gateway"';
      }
      res.writeHead(auth.statusCode, headers);
      res.end(auth.message);
      return;
    }
    if (!this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("http");
      res.writeHead(503, { "Content-Type": "text/plain" });
      res.end("Connection limit reached");
      return;
    }
    let targetUrl;
    try {
      const rawUrl = req.url || "";
      if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
        targetUrl = new URL2(rawUrl);
      } else if (req.headers.host) {
        targetUrl = new URL2(`http://${req.headers.host}${rawUrl}`);
      } else {
        throw new Error("Missing target host");
      }
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Invalid proxy request URL");
      return;
    }
    if (targetUrl.protocol !== "http:") {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Use CONNECT for HTTPS tunneling");
      return;
    }
    const targetHost = targetUrl.hostname;
    const targetPort = targetUrl.port ? Number.parseInt(targetUrl.port, 10) : 80;
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked("http");
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end(portCheck.reason || "Port blocked");
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomain(targetHost);
    if (adDecision.blocked) {
      this.deps.connectionManager.recordBlocked("http");
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end(`Blocked by AX AdBlock (${adDecision.category})`);
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      this.deps.connectionManager.recordBlocked("http");
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end(resolved.reason || "Destination blocked");
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: "http",
      clientSocket: req.socket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      username: auth.username || "unknown"
    });
    const sanitizedHeaders = { ...req.headers };
    delete sanitizedHeaders["proxy-authorization"];
    delete sanitizedHeaders["proxy-connection"];
    const connectStart = performance.now();
    const proxyReq = http.request(
      {
        host: resolved.address,
        port: targetPort,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: req.method,
        headers: {
          ...sanitizedHeaders,
          host: targetUrl.host
        },
        timeout: timeouts.connectionTimeoutMs
      },
      (proxyRes) => {
        const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
        if (proxyRes.socket) {
          this.deps.connectionManager.attachTarget(conn.id, proxyRes.socket, tcpConnectMs);
        }
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.on("data", (chunk) => {
          this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
        });
        proxyRes.pipe(res);
        proxyRes.on("end", () => {
          this.deps.connectionManager.remove(conn.id);
        });
        proxyRes.on("error", () => {
          this.deps.connectionManager.recordFailure("http");
          this.deps.connectionManager.remove(conn.id);
        });
      }
    );
    proxyReq.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("http");
      this.deps.connectionManager.remove(conn.id);
      proxyReq.destroy();
      if (!res.headersSent) {
        res.writeHead(504, { "Content-Type": "text/plain" });
        res.end("Upstream connection timed out");
      }
    });
    proxyReq.on("error", (err) => {
      this.deps.connectionManager.recordFailure("http");
      this.deps.connectionManager.remove(conn.id);
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain" });
        res.end(`Upstream error: ${err.message}`);
      }
    });
    req.on("data", (chunk) => {
      this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
    });
    req.on("close", () => {
      if (!res.writableEnded) {
        proxyReq.destroy();
        this.deps.connectionManager.remove(conn.id);
      }
    });
    req.pipe(proxyReq);
  }
  async handleConnect(req, clientSocket, head) {
    const clientIp = clientSocket.remoteAddress || "unknown";
    const auth = this.authenticate(clientIp, req.headers["proxy-authorization"]);
    if (!auth.ok) {
      this.deps.connectionManager.recordBlocked("https-connect");
      const reason = auth.statusCode === 407 ? "Proxy Authentication Required" : auth.statusCode === 429 ? "Too Many Requests" : "Service Unavailable";
      const body = `${auth.message}
`;
      const challenge = auth.statusCode === 407 ? 'Proxy-Authenticate: Basic realm="AX Proxy Gateway"\r\n' : "";
      clientSocket.end(
        `HTTP/1.1 ${auth.statusCode} ${reason}\r
${challenge}Content-Type: text/plain; charset=utf-8\r
Content-Length: ${Buffer.byteLength(body)}\r
Connection: close\r
\r
${body}`
      );
      return;
    }
    if (!this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("https-connect");
      clientSocket.end("HTTP/1.1 503 Connection Limit Reached\r\nConnection: close\r\n\r\n");
      return;
    }
    const authority = req.url || "";
    let targetHost = "";
    let targetPort = 443;
    if (authority.startsWith("[")) {
      const closeBracket = authority.indexOf("]");
      if (closeBracket === -1) {
        clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
      }
      targetHost = authority.slice(1, closeBracket);
      const portPart = authority.slice(closeBracket + 1);
      if (portPart.startsWith(":")) targetPort = Number.parseInt(portPart.slice(1), 10);
    } else {
      const colonIdx = authority.lastIndexOf(":");
      if (colonIdx !== -1) {
        targetHost = authority.slice(0, colonIdx);
        targetPort = Number.parseInt(authority.slice(colonIdx + 1), 10);
      } else {
        targetHost = authority;
      }
    }
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked("https-connect");
      clientSocket.end(`HTTP/1.1 403 Forbidden\r
X-AX-Reason: ${portCheck.reason}\r
\r
`);
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomain(targetHost);
    if (adDecision.blocked) {
      this.deps.connectionManager.recordBlocked("https-connect");
      clientSocket.end(`HTTP/1.1 403 Forbidden\r
X-AX-AdBlock: ${adDecision.category}\r
\r
`);
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      this.deps.connectionManager.recordBlocked("https-connect");
      clientSocket.end(`HTTP/1.1 403 Forbidden\r
X-AX-Reason: ${resolved.reason || "Blocked"}\r
\r
`);
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: "https-connect",
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      username: auth.username || "unknown"
    });
    const connectStart = performance.now();
    const targetSocket = net3.connect({ host: resolved.address, port: targetPort });
    let established = false;
    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);
    targetSocket.once("connect", () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, head.length);
        targetSocket.write(head);
      }
      targetSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("https-connect");
      if (!established && clientSocket.writable) {
        clientSocket.end("HTTP/1.1 504 Gateway Timeout\r\n\r\n");
      }
      cleanup();
    });
    clientSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("https-connect");
      cleanup();
    });
    targetSocket.on("error", () => {
      this.deps.connectionManager.recordFailure("https-connect");
      if (!established && clientSocket.writable) {
        clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      }
      cleanup();
    });
    clientSocket.on("error", cleanup);
    targetSocket.on("close", cleanup);
    clientSocket.on("close", cleanup);
  }
};

// server/proxy/socks4Proxy.ts
import net4 from "node:net";

// server/proxy/socksProtocol.ts
function parseSocks4Request(buffer) {
  if (buffer.length < 8) return { complete: false, valid: true };
  const version = buffer[0];
  if (version !== 4) {
    return { complete: true, valid: false, error: `Invalid SOCKS4 version byte: ${version}` };
  }
  const command = buffer[1];
  const port = buffer.readUInt16BE(2);
  const ipBytes = [buffer[4], buffer[5], buffer[6], buffer[7]];
  const isSocks4a = ipBytes[0] === 0 && ipBytes[1] === 0 && ipBytes[2] === 0 && ipBytes[3] !== 0;
  const userEnd = buffer.indexOf(0, 8);
  if (userEnd === -1) {
    if (buffer.length > 512) {
      return { complete: true, valid: false, error: "SOCKS4 user ID exceeded limit" };
    }
    return { complete: false, valid: true };
  }
  const userId = buffer.subarray(8, userEnd).toString("utf8");
  if (isSocks4a) {
    const domainEnd = buffer.indexOf(0, userEnd + 1);
    if (domainEnd === -1) {
      if (buffer.length > 1024) {
        return { complete: true, valid: false, error: "SOCKS4a domain exceeded limit" };
      }
      return { complete: false, valid: true };
    }
    const domain = buffer.subarray(userEnd + 1, domainEnd).toString("ascii").trim();
    return {
      complete: true,
      valid: true,
      isSocks4a: true,
      command,
      port,
      host: domain,
      userId,
      bytesConsumed: domainEnd + 1
    };
  }
  return {
    complete: true,
    valid: true,
    isSocks4a: false,
    command,
    port,
    host: ipBytes.join("."),
    userId,
    bytesConsumed: userEnd + 1
  };
}
function buildSocks4Reply(granted) {
  return Buffer.from([0, granted ? 90 : 91, 0, 0, 0, 0, 0, 0]);
}
function formatIpv6FromBuffer(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(i).toString(16));
  }
  return groups.join(":");
}
function parseSocks5ConnectRequest(buffer) {
  if (buffer.length < 4) return { complete: false, valid: true };
  if (buffer[0] !== 5) {
    return { complete: true, valid: false, error: `Invalid SOCKS5 version byte: ${buffer[0]}` };
  }
  const command = buffer[1];
  const atyp = buffer[3];
  if (atyp === 1) {
    if (buffer.length < 10) return { complete: false, valid: true };
    const host = `${buffer[4]}.${buffer[5]}.${buffer[6]}.${buffer[7]}`;
    const port = buffer.readUInt16BE(8);
    return { complete: true, valid: true, command, atyp, host, port, bytesConsumed: 10 };
  }
  if (atyp === 3) {
    if (buffer.length < 5) return { complete: false, valid: true };
    const domainLen = buffer[4];
    if (domainLen === 0) return { complete: true, valid: false, error: "Empty SOCKS5 domain length" };
    const totalLen = 5 + domainLen + 2;
    if (buffer.length < totalLen) return { complete: false, valid: true };
    const host = buffer.subarray(5, 5 + domainLen).toString("ascii").trim();
    const port = buffer.readUInt16BE(5 + domainLen);
    return { complete: true, valid: true, command, atyp, host, port, bytesConsumed: totalLen };
  }
  if (atyp === 4) {
    if (buffer.length < 22) return { complete: false, valid: true };
    const host = formatIpv6FromBuffer(buffer.subarray(4, 20));
    const port = buffer.readUInt16BE(20);
    return { complete: true, valid: true, command, atyp, host, port, bytesConsumed: 22 };
  }
  return { complete: true, valid: false, error: `Unsupported SOCKS5 address type: ${atyp}` };
}
function buildSocks5Reply(replyCode) {
  return Buffer.from([5, replyCode, 0, 1, 0, 0, 0, 0, 0, 0]);
}
function parseSocks5Auth(buffer) {
  if (buffer.length < 2) return { complete: false, valid: true };
  if (buffer[0] !== 1) {
    return { complete: true, valid: false, error: `Invalid SOCKS5 auth version: ${buffer[0]}` };
  }
  const uLen = buffer[1];
  if (buffer.length < 2 + uLen + 1) return { complete: false, valid: true };
  const username = buffer.subarray(2, 2 + uLen).toString("utf8");
  const pLenOffset = 2 + uLen;
  const pLen = buffer[pLenOffset];
  const totalLen = pLenOffset + 1 + pLen;
  if (buffer.length < totalLen) return { complete: false, valid: true };
  const password = buffer.subarray(pLenOffset + 1, totalLen).toString("utf8");
  return { complete: true, valid: true, username, password, bytesConsumed: totalLen };
}

// server/proxy/socks4Proxy.ts
var Socks4ProxyServer = class {
  constructor(deps) {
    this.deps = deps;
    this.server = null;
    this.status = "stopped";
    this.lastError = null;
    this.currentPort = 0;
    this.currentHost = "0.0.0.0";
  }
  getStatus() {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError
    };
  }
  async start(port, bindHost = "0.0.0.0") {
    if (this.server && this.status === "running") return;
    this.status = "starting";
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;
    const server = net4.createServer((clientSocket) => {
      this.handleClient(clientSocket);
    });
    server.on("error", (err) => {
      this.lastError = err.message;
      this.status = "error";
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.lastError = err.message;
        this.status = "error";
        reject(err);
      };
      server.once("error", onError);
      server.listen(port, bindHost, () => {
        server.removeListener("error", onError);
        this.server = server;
        this.status = "running";
        resolve();
      });
    });
  }
  async stop() {
    if (!this.server) {
      this.status = "stopped";
      return;
    }
    this.status = "stopping";
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.status = "stopped";
  }
  handleClient(clientSocket) {
    const clientIp = clientSocket.remoteAddress || "unknown";
    const timeouts = this.deps.getTimeouts();
    clientSocket.setTimeout(timeouts.connectionTimeoutMs);
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (lock.locked || !rl.allowed || !this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("socks4");
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    let buffer = Buffer.alloc(0);
    let handshakeDone = false;
    const onError = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    const onTimeout = () => {
      if (!handshakeDone) {
        this.deps.connectionManager.recordTimeout("socks4");
        clientSocket.destroy();
      }
    };
    clientSocket.once("error", onError);
    clientSocket.once("timeout", onTimeout);
    const onData = (chunk) => {
      if (handshakeDone) return;
      buffer = Buffer.concat([buffer, chunk]);
      const parsed = parseSocks4Request(buffer);
      if (!parsed.complete) return;
      handshakeDone = true;
      clientSocket.removeListener("data", onData);
      clientSocket.removeListener("timeout", onTimeout);
      if (!parsed.valid || parsed.command !== 1 || !parsed.host || !parsed.port) {
        this.deps.connectionManager.recordFailure("socks4");
        clientSocket.end(buildSocks4Reply(false));
        return;
      }
      const protocol = parsed.isSocks4a ? "socks4a" : "socks4";
      const leftover = parsed.bytesConsumed ? buffer.subarray(parsed.bytesConsumed) : Buffer.alloc(0);
      void this.connectUpstream(clientSocket, clientIp, protocol, parsed.host, parsed.port, parsed.userId || "", leftover);
    };
    clientSocket.on("data", onData);
  }
  async connectUpstream(clientSocket, clientIp, protocol, targetHost, targetPort, userId, leftover) {
    if (!this.deps.hasProxyCredentials() || !this.deps.verifySocks4UserId(userId)) {
      this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
      this.deps.connectionManager.recordBlocked(protocol);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked(protocol);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomain(targetHost);
    if (adDecision.blocked) {
      this.deps.connectionManager.recordBlocked(protocol);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      this.deps.connectionManager.recordBlocked(protocol);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol,
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      username: userId
    });
    const connectStart = performance.now();
    const targetSocket = net4.connect({ host: resolved.address, port: targetPort });
    let established = false;
    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);
    targetSocket.once("connect", () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);
      if (!clientSocket.writable) {
        cleanup();
        return;
      }
      clientSocket.write(buildSocks4Reply(true));
      if (leftover.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, leftover.length);
        targetSocket.write(leftover);
      }
      targetSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout(protocol);
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks4Reply(false));
      }
      cleanup();
    });
    clientSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout(protocol);
      cleanup();
    });
    targetSocket.on("error", () => {
      this.deps.connectionManager.recordFailure(protocol);
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks4Reply(false));
      }
      cleanup();
    });
    clientSocket.on("error", cleanup);
    targetSocket.on("close", cleanup);
    clientSocket.on("close", cleanup);
  }
};

// server/proxy/socks5Proxy.ts
import net5 from "node:net";
var Socks5ProxyServer = class {
  constructor(deps) {
    this.deps = deps;
    this.server = null;
    this.status = "stopped";
    this.lastError = null;
    this.currentPort = 0;
    this.currentHost = "0.0.0.0";
  }
  getStatus() {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError
    };
  }
  async start(port, bindHost = "0.0.0.0") {
    if (this.server && this.status === "running") return;
    this.status = "starting";
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;
    const server = net5.createServer((clientSocket) => {
      this.handleClient(clientSocket);
    });
    server.on("error", (err) => {
      this.lastError = err.message;
      this.status = "error";
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.lastError = err.message;
        this.status = "error";
        reject(err);
      };
      server.once("error", onError);
      server.listen(port, bindHost, () => {
        server.removeListener("error", onError);
        this.server = server;
        this.status = "running";
        resolve();
      });
    });
  }
  async stop() {
    if (!this.server) {
      this.status = "stopped";
      return;
    }
    this.status = "stopping";
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.status = "stopped";
  }
  handleClient(clientSocket) {
    const clientIp = clientSocket.remoteAddress || "unknown";
    const timeouts = this.deps.getTimeouts();
    clientSocket.setTimeout(timeouts.connectionTimeoutMs);
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (lock.locked || !rl.allowed || !this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("socks5");
      clientSocket.end(Buffer.from([5, 255]));
      return;
    }
    let stage = "greeting";
    let buffer = Buffer.alloc(0);
    let authedUser = "";
    const onTimeout = () => {
      if (stage !== "tunnel") {
        this.deps.connectionManager.recordTimeout("socks5");
        clientSocket.destroy();
      }
    };
    clientSocket.once("timeout", onTimeout);
    clientSocket.on("error", () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
    });
    const onData = (chunk) => {
      if (stage === "tunnel") return;
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 2048) {
        this.deps.connectionManager.recordFailure("socks5");
        clientSocket.destroy();
        return;
      }
      if (stage === "greeting") {
        if (buffer.length < 2) return;
        if (buffer[0] !== 5) {
          this.deps.connectionManager.recordFailure("socks5");
          clientSocket.end(Buffer.from([5, 255]));
          return;
        }
        const nMethods = buffer[1];
        if (buffer.length < 2 + nMethods) return;
        const methods = buffer.subarray(2, 2 + nMethods);
        buffer = buffer.subarray(2 + nMethods);
        if (!methods.includes(2) || !this.deps.hasProxyCredentials()) {
          this.deps.connectionManager.recordBlocked("socks5");
          clientSocket.end(Buffer.from([5, 255]));
          return;
        }
        stage = "auth";
        clientSocket.write(Buffer.from([5, 2]));
      }
      if (stage === "auth") {
        const auth = parseSocks5Auth(buffer);
        if (!auth.complete) return;
        if (!auth.valid || !auth.username || auth.password === void 0) {
          this.deps.connectionManager.recordFailure("socks5");
          clientSocket.end(Buffer.from([1, 1]));
          return;
        }
        buffer = buffer.subarray(auth.bytesConsumed || 0);
        if (!this.deps.verifyProxyCredentials(auth.username, auth.password)) {
          this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
          this.deps.connectionManager.recordBlocked("socks5");
          clientSocket.end(Buffer.from([1, 1]));
          return;
        }
        this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
        authedUser = auth.username;
        stage = "request";
        clientSocket.write(Buffer.from([1, 0]));
      }
      if (stage === "request") {
        const req = parseSocks5ConnectRequest(buffer);
        if (!req.complete) return;
        stage = "tunnel";
        clientSocket.removeListener("data", onData);
        clientSocket.removeListener("timeout", onTimeout);
        if (!req.valid || !req.host || !req.port) {
          this.deps.connectionManager.recordFailure("socks5");
          clientSocket.end(buildSocks5Reply(8));
          return;
        }
        if (req.command !== 1) {
          this.deps.connectionManager.recordBlocked("socks5");
          clientSocket.end(buildSocks5Reply(7));
          return;
        }
        const leftover = buffer.subarray(req.bytesConsumed || 0);
        void this.connectUpstream(clientSocket, req.host, req.port, authedUser, leftover);
      }
    };
    clientSocket.on("data", onData);
  }
  async connectUpstream(clientSocket, targetHost, targetPort, username, leftover) {
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked("socks5");
      clientSocket.end(buildSocks5Reply(2));
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomain(targetHost);
    if (adDecision.blocked) {
      this.deps.connectionManager.recordBlocked("socks5");
      clientSocket.end(buildSocks5Reply(2));
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      this.deps.connectionManager.recordBlocked("socks5");
      clientSocket.end(buildSocks5Reply(2));
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: "socks5",
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      username
    });
    const connectStart = performance.now();
    const targetSocket = net5.connect({ host: resolved.address, port: targetPort });
    let established = false;
    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);
    targetSocket.once("connect", () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);
      if (!clientSocket.writable) {
        cleanup();
        return;
      }
      clientSocket.write(buildSocks5Reply(0));
      if (leftover.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, leftover.length);
        targetSocket.write(leftover);
      }
      targetSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("socks5");
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks5Reply(6));
      }
      cleanup();
    });
    clientSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("socks5");
      cleanup();
    });
    targetSocket.on("error", () => {
      this.deps.connectionManager.recordFailure("socks5");
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks5Reply(5));
      }
      cleanup();
    });
    clientSocket.on("error", cleanup);
    targetSocket.on("close", cleanup);
    clientSocket.on("close", cleanup);
  }
};

// server/proxy/proxyManager.ts
var ProxyManager = class {
  constructor(store, rateLimiter, adblock, bindHost = "0.0.0.0") {
    this.store = store;
    this.rateLimiter = rateLimiter;
    this.adblock = adblock;
    this.connectionManager = new ConnectionManager();
    this.bindHost = bindHost;
    const settings = store.getState().settings;
    this.connectionManager.setMaxConnections(settings.maxConnections);
    this.dnsResolver = new SafeDnsResolver(
      settings.dnsCacheMaxEntries,
      settings.dnsCacheTtlMs,
      settings.allowIpv6
    );
    const deps = {
      connectionManager: this.connectionManager,
      dnsResolver: this.dnsResolver,
      rateLimiter: this.rateLimiter,
      adblock: this.adblock,
      verifyProxyCredentials: (username, password) => {
        const auth = this.store.getProxyAuthStatus();
        if (auth.state !== "configured" || !auth.passwordHash) return false;
        const userOk = safeCompareStrings(username, auth.username);
        const passOk = verifyPasswordHash(password, auth.passwordHash);
        return userOk && passOk;
      },
      verifySocks4UserId: (userId) => {
        const auth = this.store.getProxyAuthStatus();
        if (auth.state !== "configured") return false;
        return Boolean(userId) && safeCompareStrings(userId, auth.username);
      },
      hasProxyCredentials: () => this.store.getProxyAuthStatus().state === "configured",
      getProxyAuthState: () => {
        const auth = this.store.getProxyAuthStatus();
        return { state: auth.state, source: auth.source };
      },
      getAllowedPorts: () => this.store.getState().settings.allowedDestinationPorts,
      getTimeouts: () => ({
        connectionTimeoutMs: this.store.getState().settings.connectionTimeoutMs,
        idleTimeoutMs: this.store.getState().settings.idleTimeoutMs
      })
    };
    this.httpProxy = new HttpProxyServer(deps);
    this.socks4Proxy = new Socks4ProxyServer(deps);
    this.socks5Proxy = new Socks5ProxyServer(deps);
  }
  applySettings() {
    const settings = this.store.getState().settings;
    this.connectionManager.setMaxConnections(settings.maxConnections);
    this.dnsResolver.configure({
      maxEntries: settings.dnsCacheMaxEntries,
      ttlMs: settings.dnsCacheTtlMs,
      allowIpv6: settings.allowIpv6
    });
    this.rateLimiter.updateLimits({
      maxRequestsPerWindow: settings.rateLimitMaxPerMinute,
      maxFailedAttempts: settings.bruteForceMaxAttempts,
      lockoutMs: settings.bruteForceLockoutMs
    });
  }
  async startAll() {
    this.applySettings();
    const settings = this.store.getState().settings;
    const errors = [];
    const tasks = [
      { label: "HTTP/HTTPS CONNECT", fn: () => this.httpProxy.start(settings.httpProxyPort, this.bindHost) },
      { label: "SOCKS4/4a", fn: () => this.socks4Proxy.start(settings.socks4ProxyPort, this.bindHost) },
      { label: "SOCKS5", fn: () => this.socks5Proxy.start(settings.socks5ProxyPort, this.bindHost) }
    ];
    for (const task of tasks) {
      try {
        await task.fn();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push(`${task.label}: ${msg}`);
      }
    }
    return { ok: errors.length === 0, errors };
  }
  async stopAll() {
    this.connectionManager.terminateAll();
    await Promise.all([
      this.httpProxy.stop(),
      this.socks4Proxy.stop(),
      this.socks5Proxy.stop()
    ]);
  }
  async restartAll() {
    await this.stopAll();
    return this.startAll();
  }
  isAnyRunning() {
    return this.httpProxy.getStatus().status === "running" || this.socks4Proxy.getStatus().status === "running" || this.socks5Proxy.getStatus().status === "running";
  }
  getProtocolStatuses(displayHost) {
    const http4 = this.httpProxy.getStatus();
    const socks4 = this.socks4Proxy.getStatus();
    const socks5 = this.socks5Proxy.getStatus();
    const httpCounters = this.connectionManager.getBucketCounters("http");
    const s4Counters = this.connectionManager.getBucketCounters("socks4");
    const s5Counters = this.connectionManager.getBucketCounters("socks5");
    const settings = this.store.getState().settings;
    return [
      {
        id: "http",
        name: "HTTP / HTTPS CONNECT",
        protocolsSupported: ["http", "https-connect"],
        port: http4.port || settings.httpProxyPort,
        host: displayHost,
        status: http4.status,
        activeConnections: this.connectionManager.getActiveCountByBucket("http"),
        totalConnections: httpCounters.totalConnections,
        failedConnections: httpCounters.failedConnections,
        blockedConnections: httpCounters.blockedConnections,
        bytesIn: httpCounters.bytesIn,
        bytesOut: httpCounters.bytesOut,
        authMethod: "Basic Proxy-Authorization",
        lastError: http4.lastError
      },
      {
        id: "socks4",
        name: "SOCKS4 / SOCKS4a",
        protocolsSupported: ["socks4", "socks4a"],
        port: socks4.port || settings.socks4ProxyPort,
        host: displayHost,
        status: socks4.status,
        activeConnections: this.connectionManager.getActiveCountByBucket("socks4"),
        totalConnections: s4Counters.totalConnections,
        failedConnections: s4Counters.failedConnections,
        blockedConnections: s4Counters.blockedConnections,
        bytesIn: s4Counters.bytesIn,
        bytesOut: s4Counters.bytesOut,
        authMethod: "User ID match (configured proxy username)",
        lastError: socks4.lastError
      },
      {
        id: "socks5",
        name: "SOCKS5 (RFC 1928 / 1929)",
        protocolsSupported: ["socks5"],
        port: socks5.port || settings.socks5ProxyPort,
        host: displayHost,
        status: socks5.status,
        activeConnections: this.connectionManager.getActiveCountByBucket("socks5"),
        totalConnections: s5Counters.totalConnections,
        failedConnections: s5Counters.failedConnections,
        blockedConnections: s5Counters.blockedConnections,
        bytesIn: s5Counters.bytesIn,
        bytesOut: s5Counters.bytesOut,
        authMethod: "Username / Password (0x02)",
        lastError: socks5.lastError
      }
    ];
  }
};

// server/monitoring/telemetry.ts
import os from "node:os";
var TelemetryMonitor = class {
  constructor(connectionManager, dnsResolver, intervalMs = 2e3) {
    this.connectionManager = connectionManager;
    this.dnsResolver = dnsResolver;
    this.intervalMs = intervalMs;
    this.history1s = [];
    // kept up to 1800 samples (~1 hour at 2s)
    this.history1m = [];
    // aggregated 1-minute buckets up to 1440 (24h)
    this.lastSampleTime = Date.now();
    this.lastBytesIn = 0;
    this.lastBytesOut = 0;
    this.lastCpuTimes = this.readCpuTimes();
    this.lastMinuteAggregateTime = Date.now();
    this.pendingMinuteSamples = [];
    this.peakDownloadBps = 0;
    this.peakUploadBps = 0;
    this.latestDownloadBps = 0;
    this.latestUploadBps = 0;
    this.timer = null;
  }
  setSampleListener(cb) {
    this.onSample = cb;
  }
  readCpuTimes() {
    const cpus = os.cpus();
    let idle = 0;
    let total = 0;
    for (const cpu of cpus) {
      idle += cpu.times.idle;
      total += cpu.times.user + cpu.times.nice + cpu.times.sys + cpu.times.idle + cpu.times.irq;
    }
    return { idle, total };
  }
  computeCpuPercent() {
    const cur = this.readCpuTimes();
    const idleDelta = cur.idle - this.lastCpuTimes.idle;
    const totalDelta = cur.total - this.lastCpuTimes.total;
    this.lastCpuTimes = cur;
    if (totalDelta <= 0) return 0;
    const busy = Math.max(0, 1 - idleDelta / totalDelta);
    return Math.round(busy * 1e3) / 10;
  }
  start() {
    if (this.timer) return;
    this.collectSample();
    this.timer = setInterval(() => {
      this.collectSample();
    }, this.intervalMs);
  }
  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
  collectSample() {
    const now = Date.now();
    const dtSec = Math.max(0.25, (now - this.lastSampleTime) / 1e3);
    const agg = this.connectionManager.getAggregateCounters();
    const deltaIn = Math.max(0, agg.bytesIn - this.lastBytesIn);
    const deltaOut = Math.max(0, agg.bytesOut - this.lastBytesOut);
    const downloadBps = Math.round(deltaIn * 8 / dtSec);
    const uploadBps = Math.round(deltaOut * 8 / dtSec);
    this.lastSampleTime = now;
    this.lastBytesIn = agg.bytesIn;
    this.lastBytesOut = agg.bytesOut;
    this.latestDownloadBps = downloadBps;
    this.latestUploadBps = uploadBps;
    if (downloadBps > this.peakDownloadBps) this.peakDownloadBps = downloadBps;
    if (uploadBps > this.peakUploadBps) this.peakUploadBps = uploadBps;
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = Math.max(0, totalMem - freeMem);
    const sample = {
      timestamp: now,
      downloadBps,
      uploadBps,
      cpuPercent: this.computeCpuPercent(),
      ramUsedBytes: usedMem,
      ramTotalBytes: totalMem,
      activeConnections: this.connectionManager.getActiveCount(),
      latencyMs: this.connectionManager.getAverageTcpConnectMs(),
      dnsAvgMs: this.dnsResolver.getAverageDnsTimeMs()
    };
    this.history1s.push(sample);
    if (this.history1s.length > 1800) {
      this.history1s.shift();
    }
    this.pendingMinuteSamples.push(sample);
    if (now - this.lastMinuteAggregateTime >= 6e4 && this.pendingMinuteSamples.length > 0) {
      const n = this.pendingMinuteSamples.length;
      const avg = (fn) => Math.round(this.pendingMinuteSamples.reduce((acc, s) => acc + fn(s), 0) / n);
      const latVals = this.pendingMinuteSamples.map((s) => s.latencyMs).filter((v) => v !== null);
      const dnsVals = this.pendingMinuteSamples.map((s) => s.dnsAvgMs).filter((v) => v !== null);
      this.history1m.push({
        timestamp: now,
        downloadBps: avg((s) => s.downloadBps),
        uploadBps: avg((s) => s.uploadBps),
        cpuPercent: Math.round(this.pendingMinuteSamples.reduce((a, s) => a + s.cpuPercent, 0) / n * 10) / 10,
        ramUsedBytes: avg((s) => s.ramUsedBytes),
        ramTotalBytes: totalMem,
        activeConnections: avg((s) => s.activeConnections),
        latencyMs: latVals.length ? Math.round(latVals.reduce((a, b) => a + b, 0) / latVals.length * 10) / 10 : null,
        dnsAvgMs: dnsVals.length ? Math.round(dnsVals.reduce((a, b) => a + b, 0) / dnsVals.length * 10) / 10 : null
      });
      if (this.history1m.length > 1440) {
        this.history1m.shift();
      }
      this.pendingMinuteSamples = [];
      this.lastMinuteAggregateTime = now;
    }
    this.onSample?.(sample);
    return sample;
  }
  getLatestSnapshot() {
    const latest = this.history1s[this.history1s.length - 1] ?? {
      timestamp: Date.now(),
      downloadBps: 0,
      uploadBps: 0,
      cpuPercent: 0,
      ramUsedBytes: Math.max(0, os.totalmem() - os.freemem()),
      ramTotalBytes: os.totalmem(),
      activeConnections: 0,
      latencyMs: null,
      dnsAvgMs: null
    };
    const windowSamples = this.history1s.slice(-30);
    const avgDownloadBps = windowSamples.length ? Math.round(windowSamples.reduce((a, s) => a + s.downloadBps, 0) / windowSamples.length) : 0;
    const avgUploadBps = windowSamples.length ? Math.round(windowSamples.reduce((a, s) => a + s.uploadBps, 0) / windowSamples.length) : 0;
    return {
      ...latest,
      avgDownloadBps,
      avgUploadBps,
      peakDownloadBps: this.peakDownloadBps,
      peakUploadBps: this.peakUploadBps,
      uptimeSeconds: Math.floor(process.uptime()),
      nodeVersion: process.version,
      platform: os.platform(),
      arch: os.arch(),
      cpuCores: os.cpus().length,
      ramPercent: latest.ramTotalBytes > 0 ? Math.round(latest.ramUsedBytes / latest.ramTotalBytes * 1e3) / 10 : 0,
      resourceWarning: latest.cpuPercent >= 85 || latest.ramTotalBytes > 0 && latest.ramUsedBytes / latest.ramTotalBytes >= 0.88,
      dnsAvgMs: this.dnsResolver.getAverageDnsTimeMs(),
      tcpConnectAvgMs: this.connectionManager.getAverageTcpConnectMs()
    };
  }
  getHistory(range) {
    const now = Date.now();
    if (range === "1m") {
      return this.history1s.filter((s) => now - s.timestamp <= 6e4);
    }
    if (range === "5m") {
      return this.history1s.filter((s) => now - s.timestamp <= 5 * 6e4);
    }
    if (range === "1h") {
      const sliced = this.history1s.filter((s) => now - s.timestamp <= 60 * 6e4);
      if (sliced.length <= 120) return sliced;
      const step = Math.ceil(sliced.length / 120);
      return sliced.filter((_, idx) => idx % step === 0);
    }
    const buckets = this.history1m.filter((s) => now - s.timestamp <= 24 * 60 * 6e4);
    return buckets.length > 0 ? buckets : this.history1s.slice(-60);
  }
};

// server/api/routes.ts
import express from "express";
import crypto5 from "node:crypto";
import { z } from "zod";

// server/adblock/redirectGuard.ts
import crypto3 from "node:crypto";
var KNOWN_PHISHING_DOMAINS = /* @__PURE__ */ new Set([
  "phishing-check.ax-guard.invalid",
  "secure-login-verify-account.example",
  "bank-update-alert.invalid"
]);
var KNOWN_MALWARE_DOMAINS = /* @__PURE__ */ new Set([
  "malware-test.ax-guard.invalid",
  "coinhive.com",
  "coin-hive.com",
  "cryptoloot.pro"
]);
var SUSPICIOUS_TLDS = /* @__PURE__ */ new Set([".zip", ".mov", ".click", ".country", ".gq", ".tk", ".ml"]);
var SUSPICIOUS_KEYWORDS = ["login-verify", "account-suspended", "free-gift-claim", "wallet-sync", "urgent-verify"];
function evaluateRedirectRisk(params) {
  const domain = normalizeDomain(params.rawUrlOrDomain);
  const redirectCount = Math.max(0, Math.min(50, params.redirectCount ?? 0));
  let category = "safe";
  let severity = "low";
  let action = "allowed";
  let allowBypass = true;
  let reason = "No known phishing, malware, or excessive redirect indicators detected.";
  if (KNOWN_MALWARE_DOMAINS.has(domain)) {
    category = "malware";
    severity = "critical";
    action = "blocked";
    allowBypass = false;
    reason = "Domain matches known malware distribution list. Bypass is disabled for safety.";
  } else if (KNOWN_PHISHING_DOMAINS.has(domain)) {
    category = "phishing";
    severity = "critical";
    action = "blocked";
    allowBypass = false;
    reason = "Domain matches known phishing list. Bypass is disabled for safety.";
  } else if (redirectCount >= 5) {
    category = "excessive_redirect";
    severity = "medium";
    action = "warned";
    allowBypass = true;
    reason = `Excessive redirect chain detected (${redirectCount} hops). Verify destination before continuing.`;
  } else {
    const matchedTld = Array.from(SUSPICIOUS_TLDS).find((tld) => domain.endsWith(tld));
    const matchedKeyword = SUSPICIOUS_KEYWORDS.find((kw) => domain.includes(kw));
    const isPunycode = domain.includes("xn--");
    if (matchedKeyword || isPunycode || matchedTld) {
      category = "suspicious";
      severity = "medium";
      action = "warned";
      allowBypass = true;
      const clues = [];
      if (isPunycode) clues.push("punycode/IDN homograph pattern");
      if (matchedKeyword) clues.push(`suspicious keyword "${matchedKeyword}"`);
      if (matchedTld) clues.push(`high-abuse TLD "${matchedTld}"`);
      reason = `Suspicious domain heuristic triggered: ${clues.join(", ")}.`;
    }
  }
  const event = {
    id: crypto3.randomBytes(6).toString("hex"),
    timestamp: Date.now(),
    domain,
    sourceDomain: params.sourceDomain ? normalizeDomain(params.sourceDomain) : void 0,
    reason,
    category,
    action,
    severity,
    redirectCount: redirectCount > 0 ? redirectCount : void 0
  };
  return { domain, category, severity, action, allowBypass, reason, event };
}

// server/monitoring/speedTest.ts
import crypto4 from "node:crypto";
import dns2 from "node:dns/promises";
import net6 from "node:net";
var SPEED_TEST_MAX_BYTES = 2 * 1024 * 1024;
var SPEED_TEST_DEFAULT_BYTES = 1024 * 1024;
async function runServerOutboundProbe() {
  const startedAt = Date.now();
  const t0 = performance.now();
  let dnsTimeMs = null;
  let tcpConnectMs = null;
  const pings = [];
  let note = "Measured from backend host toward public DNS/HTTPS endpoint.";
  const probeHost = "example.com";
  let resolvedIp = null;
  try {
    const dnsStart = performance.now();
    const lookup = await dns2.lookup(probeHost, { family: 4 });
    dnsTimeMs = Math.round((performance.now() - dnsStart) * 100) / 100;
    resolvedIp = lookup.address;
  } catch (err) {
    note = `DNS lookup unavailable in this environment (${err instanceof Error ? err.message : "error"}).`;
  }
  if (resolvedIp) {
    for (let i = 0; i < 3; i += 1) {
      const ms = await measureTcpHandshake(resolvedIp, 443, 3e3);
      if (ms !== null) pings.push(ms);
    }
    if (pings.length > 0) {
      tcpConnectMs = Math.round(pings.reduce((a, b) => a + b, 0) / pings.length * 100) / 100;
    } else {
      note = "Outbound TCP port 443 unreachable from this host (sandbox or firewall restricted).";
    }
  }
  let downloadMbps = 0;
  let bytesDownloaded = 0;
  const dlStart = performance.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5e3);
    const resp = await fetch("https://example.com/", {
      method: "GET",
      signal: controller.signal
    });
    const buf = Buffer.from(await resp.arrayBuffer());
    clearTimeout(timer);
    bytesDownloaded = buf.length;
    const elapsedSec = Math.max(0.01, (performance.now() - dlStart) / 1e3);
    downloadMbps = Math.round(bytesDownloaded * 8 / elapsedSec / 1e6 * 100) / 100;
  } catch {
  }
  const avgPing = pings.length ? Math.round(pings.reduce((a, b) => a + b, 0) / pings.length * 100) / 100 : 0;
  let jitterMs = 0;
  if (pings.length >= 2) {
    const diffs = [];
    for (let i = 1; i < pings.length; i += 1) {
      diffs.push(Math.abs(pings[i] - pings[i - 1]));
    }
    jitterMs = Math.round(diffs.reduce((a, b) => a + b, 0) / diffs.length * 100) / 100;
  }
  const packetLossPercent = Math.round((3 - pings.length) / 3 * 100);
  return {
    id: crypto4.randomBytes(6).toString("hex"),
    timestamp: Date.now(),
    downloadMbps,
    uploadMbps: 0,
    pingMs: avgPing,
    jitterMs,
    packetLossPercent,
    dnsTimeMs,
    tcpConnectMs,
    durationMs: Math.round(performance.now() - startedAt + (performance.now() - t0) - (performance.now() - startedAt)),
    testServer: `${probeHost}:443 (${resolvedIp || "unresolved"})`,
    bytesDownloaded,
    bytesUploaded: 0,
    scope: "server_outbound",
    note
  };
}
function measureTcpHandshake(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = net6.connect({ host, port });
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(val);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(Math.round((performance.now() - start) * 100) / 100));
    socket.once("timeout", () => finish(null));
    socket.once("error", () => finish(null));
  });
}

// server/diagnostics/runner.ts
import net7 from "node:net";
import http2 from "node:http";
function timed(fn, meta) {
  const start = performance.now();
  return fn().then((res) => ({
    ...meta,
    status: res.status,
    detail: res.detail,
    responseTimeMs: Math.round((performance.now() - start) * 100) / 100,
    checkedAt: Date.now()
  })).catch((err) => ({
    ...meta,
    status: "ERROR",
    detail: err instanceof Error ? err.message : String(err),
    responseTimeMs: Math.round((performance.now() - start) * 100) / 100,
    checkedAt: Date.now()
  }));
}
function testTcpConnect(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const socket = net7.connect({ host, port });
    let settled = false;
    const finish = (ok, error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ok, error });
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false, "Timed out"));
    socket.once("error", (err) => finish(false, err.message));
  });
}
function testHttpProxyNoAuth(port) {
  return new Promise((resolve, reject) => {
    const req = http2.request(
      {
        host: "127.0.0.1",
        port,
        path: "http://example.com/",
        method: "GET",
        timeout: 2500
      },
      (res) => {
        let body = "";
        res.on("data", (chunk) => {
          body += chunk.toString();
        });
        res.on("end", () => resolve({ statusCode: res.statusCode || 0, body }));
      }
    );
    req.on("timeout", () => {
      req.destroy();
      reject(new Error("HTTP proxy check timed out"));
    });
    req.on("error", reject);
    req.end();
  });
}
function testSocks4HandshakeReject(port) {
  return new Promise((resolve, reject) => {
    const socket = net7.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      const packet = Buffer.from([4, 1, 0, 80, 127, 0, 0, 1, 98, 97, 100, 0]);
      socket.write(packet);
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      resolve(chunk[1] ?? -1);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("SOCKS4 handshake timed out"));
    });
    socket.once("error", reject);
  });
}
function testSocks4aHandshakeReject(port) {
  return new Promise((resolve, reject) => {
    const socket = net7.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      const user = Buffer.from("unauth\0", "ascii");
      const domain = Buffer.from("localhost\0", "ascii");
      const header = Buffer.from([4, 1, 0, 80, 0, 0, 0, 1]);
      socket.write(Buffer.concat([header, user, domain]));
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      resolve(chunk[1] ?? -1);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("SOCKS4a handshake timed out"));
    });
    socket.once("error", reject);
  });
}
function testSocks5NoAuthReject(port) {
  return new Promise((resolve, reject) => {
    const socket = net7.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      socket.write(Buffer.from([5, 1, 0]));
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      resolve(chunk[1] ?? -1);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("SOCKS5 handshake timed out"));
    });
    socket.once("error", reject);
  });
}
async function runDiagnosticsSuite(params) {
  const { proxyManager, adblock, store, apiPort } = params;
  const settings = store.getState().settings;
  const results = [];
  results.push(
    await timed(async () => {
      const check = await testTcpConnect("127.0.0.1", settings.httpProxyPort);
      return check.ok ? { status: "PASS", detail: `HTTP/HTTPS CONNECT listener reachable on port ${settings.httpProxyPort}` } : { status: "FAILED", detail: `Listener unreachable on port ${settings.httpProxyPort}: ${check.error}` };
    }, { id: "proxy-http-port", group: "proxy", name: "HTTP Proxy Listener" })
  );
  results.push(
    await timed(async () => {
      const res = await testHttpProxyNoAuth(settings.httpProxyPort);
      if (res.statusCode === 407) {
        return { status: "PASS", detail: "Unauthenticated HTTP proxy request rejected with 407 Proxy Authentication Required" };
      }
      if (res.statusCode === 503) {
        return { status: "FAILED", detail: "Proxy credentials not yet configured (503). Configure credentials in Proxy Manager." };
      }
      return { status: "FAILED", detail: `Unexpected HTTP status ${res.statusCode}: ${res.body.slice(0, 80)}` };
    }, { id: "proxy-http-auth", group: "proxy", name: "HTTP Proxy Auth Enforcement" })
  );
  results.push(
    await timed(async () => {
      const code = await testSocks4HandshakeReject(settings.socks4ProxyPort);
      return code === 91 ? { status: "PASS", detail: "SOCKS4 frame parsed and unauthorized request rejected (reply 0x5B)" } : { status: "FAILED", detail: `Unexpected SOCKS4 reply code: 0x${code.toString(16)}` };
    }, { id: "proxy-socks4", group: "proxy", name: "SOCKS4 Protocol & Rejection" })
  );
  results.push(
    await timed(async () => {
      const code = await testSocks4aHandshakeReject(settings.socks4ProxyPort);
      return code === 91 ? { status: "PASS", detail: "SOCKS4a domain frame parsed and unauthorized request rejected (reply 0x5B)" } : { status: "FAILED", detail: `Unexpected SOCKS4a reply code: 0x${code.toString(16)}` };
    }, { id: "proxy-socks4a", group: "proxy", name: "SOCKS4a Protocol & Rejection" })
  );
  results.push(
    await timed(async () => {
      const method = await testSocks5NoAuthReject(settings.socks5ProxyPort);
      return method === 255 ? { status: "PASS", detail: "SOCKS5 rejected NO_AUTH (0x00) negotiation with 0xFF (open proxy prevented)" } : { status: "FAILED", detail: `Unexpected SOCKS5 method selection: 0x${method.toString(16)}` };
    }, { id: "proxy-socks5", group: "proxy", name: "SOCKS5 Auth Enforcement" })
  );
  results.push(
    await timed(async () => {
      const res = await proxyManager.dnsResolver.resolveAndValidate("example.com");
      return res.allowed && res.address ? { status: "PASS", detail: `Resolved example.com -> ${res.address} in ${res.dnsTimeMs} ms (${res.cached ? "cached" : "fresh"})` } : { status: "FAILED", detail: res.reason || "DNS lookup failed" };
    }, { id: "proxy-dns", group: "proxy", name: "DNS Resolution & Cache" })
  );
  results.push(
    await timed(async () => {
      const check = await testTcpConnect("127.0.0.1", apiPort);
      return check.ok ? { status: "PASS", detail: `API TCP socket accepting connections on port ${apiPort}` } : { status: "FAILED", detail: `API port unreachable: ${check.error}` };
    }, { id: "net-tcp-api", group: "network", name: "Local TCP Connectivity" })
  );
  results.push(
    await timed(async () => {
      const res = await fetch(`http://127.0.0.1:${apiPort}/api/health`);
      if (res.ok) {
        return { status: "PASS", detail: `Health endpoint returned HTTP ${res.status}` };
      }
      return { status: "FAILED", detail: `Health endpoint returned HTTP ${res.status}` };
    }, { id: "net-health", group: "network", name: "API Health Check" })
  );
  results.push(
    await timed(async () => {
      const blockedCases = ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "::1", "::ffff:127.0.0.1"];
      const failures = blockedCases.filter((ip) => isBlockedIp(ip).allowed);
      return failures.length === 0 ? { status: "PASS", detail: `All ${blockedCases.length} loopback/private/mapped IPv6 targets blocked` } : { status: "FAILED", detail: `Unblocked private targets: ${failures.join(", ")}` };
    }, { id: "sec-private-ip", group: "security", name: "Private IP & Loopback Blocking" })
  );
  results.push(
    await timed(async () => {
      const metaTargets = ["169.254.169.254", "metadata.google.internal", "localhost"];
      const failures = metaTargets.filter((t) => validateDestinationHost(t).allowed);
      return failures.length === 0 ? { status: "PASS", detail: "Cloud metadata and localhost endpoints blocked" } : { status: "FAILED", detail: `Unblocked metadata targets: ${failures.join(", ")}` };
    }, { id: "sec-metadata", group: "security", name: "Cloud Metadata SSRF Guard" })
  );
  results.push(
    await timed(async () => {
      const port22 = validateDestinationPort(22, settings.allowedDestinationPorts);
      const port443 = validateDestinationPort(443, settings.allowedDestinationPorts);
      return !port22.allowed && port443.allowed ? { status: "PASS", detail: "Port 22 restricted while port 443 permitted by outbound policy" } : { status: "FAILED", detail: `Unexpected port policy (22 allowed=${port22.allowed}, 443 allowed=${port443.allowed})` };
    }, { id: "sec-port-policy", group: "security", name: "Outbound Port Restrictions" })
  );
  results.push(
    await timed(async () => {
      const rl = new SecurityRateLimiter(6e4, 2, 2, 1e4);
      const r1 = rl.checkRateLimit("diag-test");
      const r2 = rl.checkRateLimit("diag-test");
      const r3 = rl.checkRateLimit("diag-test");
      return r1.allowed && r2.allowed && !r3.allowed ? { status: "PASS", detail: "Sliding-window rate limiter enforced threshold cleanly" } : { status: "FAILED", detail: "Rate limiter did not block request exceeding threshold" };
    }, { id: "sec-ratelimit", group: "security", name: "Rate Limiting Policy" })
  );
  results.push(
    await timed(async () => {
      const res = await fetch(`http://127.0.0.1:${apiPort}/api/status`);
      return res.status === 401 ? { status: "PASS", detail: "Unauthenticated dashboard API call rejected with HTTP 401" } : { status: "FAILED", detail: `Expected HTTP 401 on /api/status, received ${res.status}` };
    }, { id: "sec-api-auth", group: "security", name: "Unauthorized API Access Block" })
  );
  results.push(
    await timed(async () => {
      const lists = adblock.getFilterLists();
      const total = lists.reduce((acc, l) => acc + l.domainCount, 0);
      return lists.length > 0 && total > 0 ? { status: "PASS", detail: `${lists.length} curated filter lists loaded (${total} total domain signatures)` } : { status: "FAILED", detail: "No AdBlock filter lists loaded" };
    }, { id: "adb-lists", group: "adblock", name: "AdBlock Filter List Loading" })
  );
  results.push(
    await timed(async () => {
      const wasEnabled = adblock.isEnabled();
      adblock.setEnabled(true);
      const blocked = adblock.evaluateDomain("ads.doubleclick.net", false);
      const allowed = adblock.evaluateDomain("github.com", false);
      adblock.setEnabled(false);
      const bypassed = adblock.evaluateDomain("ads.doubleclick.net", false);
      adblock.setEnabled(wasEnabled);
      const ok = blocked.blocked && !allowed.blocked && !bypassed.blocked;
      return ok ? { status: "PASS", detail: "ON blocks ad subdomains, allowlist overrides, OFF bypasses cleanly" } : { status: "FAILED", detail: `Unexpected decision (blocked=${blocked.blocked}, allowlisted=${allowed.blocked}, offBypass=${bypassed.blocked})` };
    }, { id: "adb-toggle", group: "adblock", name: "AdBlock ON/OFF & Allowlist Behavior" })
  );
  return results;
}

// server/api/routes.ts
var LoginSchema = z.object({
  password: z.string().min(1).max(200)
});
var ProxyCredsSchema = z.object({
  username: z.string().trim().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/, "Username may contain letters, numbers, ., _, -"),
  password: z.string().min(6).max(128)
});
var SettingsSchema = z.object({
  publicHost: z.string().trim().max(255).optional(),
  httpProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks4ProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks5ProxyPort: z.number().int().min(1024).max(65535).optional(),
  maxConnections: z.number().int().min(5).max(5e3).optional(),
  connectionTimeoutMs: z.number().int().min(1e3).max(12e4).optional(),
  idleTimeoutMs: z.number().int().min(5e3).max(6e5).optional(),
  allowedDestinationPorts: z.array(z.number().int().min(1).max(65535)).min(1).max(100).optional(),
  rateLimitMaxPerMinute: z.number().int().min(10).max(5e3).optional(),
  bruteForceMaxAttempts: z.number().int().min(3).max(50).optional(),
  bruteForceLockoutMs: z.number().int().min(1e4).max(36e5).optional(),
  allowIpv6: z.boolean().optional()
});
var AdBlockFiltersSchema = z.object({
  enabled: z.boolean().optional(),
  categories: z.object({
    general_ads: z.boolean().optional(),
    banner_ads: z.boolean().optional(),
    popup_ads: z.boolean().optional(),
    video_ads: z.boolean().optional(),
    tracking: z.boolean().optional(),
    analytics: z.boolean().optional(),
    malicious: z.boolean().optional()
  }).optional(),
  customBlocklist: z.array(z.string().max(255)).max(1e3).optional(),
  allowlist: z.array(z.string().max(255)).max(1e3).optional()
});
var RecordClientSpeedTestSchema = z.object({
  downloadMbps: z.number().min(0).max(1e5),
  uploadMbps: z.number().min(0).max(1e5),
  pingMs: z.number().min(0).max(6e4),
  jitterMs: z.number().min(0).max(6e4),
  durationMs: z.number().min(0).max(12e4),
  bytesDownloaded: z.number().int().min(0).max(5e7),
  bytesUploaded: z.number().int().min(0).max(5e7)
});
var RedirectCheckSchema = z.object({
  url: z.string().trim().min(1).max(512),
  sourceDomain: z.string().trim().max(255).optional(),
  redirectCount: z.number().int().min(0).max(50).optional(),
  recordEvent: z.boolean().optional()
});
function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket.remoteAddress || "unknown";
}
function createApiRouter(ctx) {
  const router = express.Router();
  let lastDiagnostics = [];
  const sseClients = /* @__PURE__ */ new Set();
  const streamTickets = /* @__PURE__ */ new Map();
  const speedPayloadBuffer = crypto5.randomBytes(SPEED_TEST_DEFAULT_BYTES);
  ctx.telemetry.setSampleListener((sample) => {
    if (sseClients.size === 0) return;
    const payload = JSON.stringify({
      sample,
      snapshot: ctx.telemetry.getLatestSnapshot(),
      activeConnections: ctx.proxyManager.connectionManager.getActiveCount(),
      adblockStats: ctx.adblock.getStatistics(),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
    for (const res of sseClients) {
      res.write(`event: telemetry
data: ${payload}

`);
    }
  });
  function resolveDisplayHost(req) {
    const state = ctx.store.getState();
    if (ctx.env.publicHost) return ctx.env.publicHost;
    if (state.settings.publicHost) return state.settings.publicHost;
    const hostHeader = req?.headers.host?.split(":")[0];
    return hostHeader || "localhost";
  }
  function isAdminPasswordValid(password) {
    if (!ctx.env.adminSecret) return false;
    return safeCompareStrings(password, ctx.env.adminSecret);
  }
  function requireAuth(req, res, next) {
    const token = extractBearerToken(req.headers.authorization);
    if (!ctx.sessions.validateToken(token)) {
      res.status(401).json({ error: "Authentication required" });
      return;
    }
    next();
  }
  router.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && ctx.env.frontendOrigin && origin === ctx.env.frontendOrigin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
      if (req.method === "OPTIONS") {
        res.status(204).end();
        return;
      }
    }
    next();
  });
  router.get("/health", (_req, res) => {
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      status: "ok",
      service: "AX Proxy Gateway Ultimate",
      uptimeSeconds: Math.floor(process.uptime()),
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      adminAuthConfigured: Boolean(ctx.env.adminSecret),
      proxyAuthState: proxyAuth.state,
      timestamp: Date.now()
    });
  });
  router.get("/auth/status", (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    const authenticated = ctx.sessions.validateToken(token);
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      setupRequired: false,
      adminSecretMissing: !ctx.env.adminSecret,
      authenticated,
      envSecretActive: Boolean(ctx.env.adminSecret),
      proxyCredentialsConfigured: proxyAuth.state === "configured",
      proxyAuthState: proxyAuth.state
    });
  });
  router.post("/auth/setup", (_req, res) => {
    res.status(403).json({
      error: "First-run admin claim is disabled. Configure ADMIN_SECRET via environment variables."
    });
  });
  router.post("/auth/login", (req, res) => {
    if (!ctx.env.adminSecret) {
      res.status(503).json({
        error: "ADMIN_SECRET is not configured on this server. Set ADMIN_SECRET in your environment variables and restart."
      });
      return;
    }
    const ip = getClientIp(req);
    const lock = ctx.rateLimiter.isLockedOut(`admin:${ip}`);
    if (lock.locked) {
      res.status(429).json({
        error: `Too many failed attempts. Try again in ${Math.ceil(lock.retryAfterMs / 1e3)}s.`
      });
      return;
    }
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Password is required" });
      return;
    }
    if (!isAdminPasswordValid(parsed.data.password)) {
      ctx.rateLimiter.recordAuthFailure(`admin:${ip}`);
      res.status(401).json({ error: "Invalid admin password" });
      return;
    }
    ctx.rateLimiter.recordAuthSuccess(`admin:${ip}`);
    const session = ctx.sessions.createSession();
    res.json({ token: session.token, expiresAt: session.expiresAt });
  });
  router.post("/auth/logout", requireAuth, (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    ctx.sessions.revokeToken(token);
    res.json({ ok: true });
  });
  router.post("/events/ticket", requireAuth, (_req, res) => {
    const ticket = crypto5.randomBytes(24).toString("hex");
    streamTickets.set(ticket, Date.now() + 3e4);
    const now = Date.now();
    for (const [k, exp] of streamTickets.entries()) {
      if (now > exp) streamTickets.delete(k);
    }
    res.json({ ticket });
  });
  router.get("/events", (req, res) => {
    const ticket = typeof req.query.ticket === "string" ? req.query.ticket : "";
    const expires = streamTickets.get(ticket);
    if (!ticket || !expires || Date.now() > expires) {
      res.status(401).json({ error: "Invalid or expired stream ticket" });
      return;
    }
    streamTickets.delete(ticket);
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no"
    });
    res.write(`event: connected
data: ${JSON.stringify({ timestamp: Date.now() })}

`);
    sseClients.add(res);
    const keepAlive = setInterval(() => {
      res.write(": keepalive\n\n");
    }, 15e3);
    req.on("close", () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });
  router.get("/status", requireAuth, (req, res) => {
    const state = ctx.store.getState();
    const snapshot = ctx.telemetry.getLatestSnapshot();
    const agg = ctx.proxyManager.connectionManager.getAggregateCounters();
    const displayHost = resolveDisplayHost(req);
    const protocols = ctx.proxyManager.getProtocolStatuses(displayHost);
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      publicHost: displayHost,
      usingPublicEnvHost: Boolean(ctx.env.publicHost),
      proxyUsername: proxyAuth.username,
      proxyCredentialsConfigured: proxyAuth.state === "configured",
      proxyAuthState: proxyAuth.state,
      proxyAuthSource: proxyAuth.source,
      proxyPasswordRedacted: proxyAuth.passwordHash ? redactSecret(proxyAuth.passwordHash) : "Not configured",
      protocols,
      telemetry: snapshot,
      traffic: agg,
      security: {
        rateLimiter: ctx.rateLimiter.getStats(),
        dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
        allowedDestinationPorts: state.settings.allowedDestinationPorts,
        envSecretActive: Boolean(ctx.env.adminSecret)
      },
      adblockEnabled: ctx.adblock.isEnabled(),
      adblockStats: ctx.adblock.getStatistics()
    });
  });
  router.get("/protocols", requireAuth, (req, res) => {
    res.json({
      publicHost: resolveDisplayHost(req),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost(req))
    });
  });
  router.get("/connections", requireAuth, (_req, res) => {
    res.json({
      connections: ctx.proxyManager.connectionManager.getActiveConnections(),
      maxConnections: ctx.store.getState().settings.maxConnections
    });
  });
  router.delete("/connections/:id", requireAuth, (req, res) => {
    const ok = ctx.proxyManager.connectionManager.terminate(req.params.id);
    if (!ok) {
      res.status(404).json({ error: "Connection not found" });
      return;
    }
    res.json({ ok: true });
  });
  router.get("/traffic", requireAuth, (_req, res) => {
    res.json({
      aggregate: ctx.proxyManager.connectionManager.getAggregateCounters(),
      byProtocol: {
        http: ctx.proxyManager.connectionManager.getBucketCounters("http"),
        socks4: ctx.proxyManager.connectionManager.getBucketCounters("socks4"),
        socks5: ctx.proxyManager.connectionManager.getBucketCounters("socks5")
      }
    });
  });
  router.get("/network/speed", requireAuth, (_req, res) => {
    res.json({
      snapshot: ctx.telemetry.getLatestSnapshot(),
      historyResults: ctx.store.getState().speedTests
    });
  });
  router.get("/network/history", requireAuth, (req, res) => {
    const raw = typeof req.query.range === "string" ? req.query.range : "5m";
    const range = raw === "1m" || raw === "5m" || raw === "1h" || raw === "24h" ? raw : "5m";
    res.json({
      range,
      samples: ctx.telemetry.getHistory(range)
    });
  });
  router.get("/network/speed-test/ping", requireAuth, (_req, res) => {
    res.json({ ts: Date.now() });
  });
  router.get("/network/speed-test/download", requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest:${ip}`, 15);
    if (!rl.allowed) {
      res.status(429).json({ error: "Speed test rate limit reached. Wait a moment before retrying." });
      return;
    }
    const requested = Number.parseInt(String(req.query.bytes || SPEED_TEST_DEFAULT_BYTES), 10);
    const byteLen = Math.max(65536, Math.min(SPEED_TEST_MAX_BYTES, Number.isFinite(requested) ? requested : SPEED_TEST_DEFAULT_BYTES));
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", String(byteLen));
    res.setHeader("Cache-Control", "no-store");
    if (byteLen <= speedPayloadBuffer.length) {
      res.end(speedPayloadBuffer.subarray(0, byteLen));
    } else {
      res.write(speedPayloadBuffer);
      res.end(speedPayloadBuffer.subarray(0, byteLen - speedPayloadBuffer.length));
    }
  });
  router.post(
    "/network/speed-test/upload",
    requireAuth,
    express.raw({ type: "*/*", limit: `${Math.ceil(SPEED_TEST_MAX_BYTES / 1024 / 1024)}mb` }),
    (req, res) => {
      const ip = getClientIp(req);
      const rl = ctx.rateLimiter.checkRateLimit(`speedtest-up:${ip}`, 15);
      if (!rl.allowed) {
        res.status(429).json({ error: "Speed test upload rate limit reached." });
        return;
      }
      const receivedBytes = Buffer.isBuffer(req.body) ? req.body.length : 0;
      res.json({ receivedBytes, timestamp: Date.now() });
    }
  );
  router.post("/network/speed-test", requireAuth, async (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest-run:${ip}`, 10);
    if (!rl.allowed) {
      res.status(429).json({ error: "Speed test cooldown active. Please wait before running again." });
      return;
    }
    if (req.body?.mode === "record_client") {
      const parsed = RecordClientSpeedTestSchema.safeParse(req.body.result);
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid speed test metrics payload" });
        return;
      }
      const entry = {
        id: crypto5.randomBytes(6).toString("hex"),
        timestamp: Date.now(),
        ...parsed.data,
        packetLossPercent: 0,
        dnsTimeMs: ctx.proxyManager.dnsResolver.getAverageDnsTimeMs(),
        tcpConnectMs: ctx.proxyManager.connectionManager.getAverageTcpConnectMs(),
        testServer: `${resolveDisplayHost(req)} (client \u2194 server)`,
        scope: "client_to_server",
        note: "Measured directly between your browser and this gateway backend."
      };
      ctx.store.addSpeedTest(entry);
      res.json({ result: entry, history: ctx.store.getState().speedTests });
      return;
    }
    const result = await runServerOutboundProbe();
    ctx.store.addSpeedTest(result);
    res.json({ result, history: ctx.store.getState().speedTests });
  });
  router.post("/proxy/start", requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.startAll();
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
  });
  router.post("/proxy/stop", requireAuth, async (_req, res) => {
    await ctx.proxyManager.stopAll();
    res.json({
      ok: true,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
  });
  router.post("/proxy/restart", requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.restartAll();
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
  });
  router.put("/proxy/credentials", requireAuth, (req, res) => {
    if (ctx.store.isProxyAuthEnvManaged()) {
      res.status(409).json({
        error: "Proxy credentials are managed via PROXY_USERNAME and PROXY_PASSWORD_HASH environment variables. Update them in Railway Variables and redeploy."
      });
      return;
    }
    const parsed = ProxyCredsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid credentials" });
      return;
    }
    ctx.store.setProxyCredentials(parsed.data.username, hashPassword(parsed.data.password));
    res.json({
      ok: true,
      proxyUsername: parsed.data.username,
      proxyCredentialsConfigured: true
    });
  });
  router.get("/adblock/status", requireAuth, (_req, res) => {
    res.json({
      enabled: ctx.adblock.isEnabled(),
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/toggle", requireAuth, (req, res) => {
    const nextEnabled = typeof req.body?.enabled === "boolean" ? req.body.enabled : !ctx.adblock.isEnabled();
    ctx.adblock.setEnabled(nextEnabled);
    ctx.store.updateAdBlock({ enabled: nextEnabled });
    res.json({
      enabled: ctx.adblock.isEnabled(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.get("/adblock/statistics", requireAuth, (_req, res) => {
    res.json(ctx.adblock.getStatistics());
  });
  router.get("/adblock/filters", requireAuth, (_req, res) => {
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists()
    });
  });
  router.put("/adblock/filters", requireAuth, (req, res) => {
    const parsed = AdBlockFiltersSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid AdBlock configuration" });
      return;
    }
    const current = ctx.adblock.getConfig();
    const mergedCategories = {
      ...current.categories,
      ...parsed.data.categories ?? {}
    };
    const nextConfig = {
      enabled: parsed.data.enabled ?? current.enabled,
      categories: mergedCategories,
      customBlocklist: parsed.data.customBlocklist ?? current.customBlocklist,
      allowlist: parsed.data.allowlist ?? current.allowlist
    };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/refresh", requireAuth, (_req, res) => {
    const result = ctx.adblock.refreshFilters();
    res.json({
      ...result,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/check", requireAuth, (req, res) => {
    const domain = typeof req.body?.domain === "string" ? req.body.domain.trim() : "";
    if (!domain) {
      res.status(400).json({ error: "Domain is required" });
      return;
    }
    const decision = ctx.adblock.evaluateDomain(domain, false);
    res.json({ decision, adblockEnabled: ctx.adblock.isEnabled() });
  });
  router.get("/redirect-guard/events", requireAuth, (_req, res) => {
    res.json({
      events: ctx.store.getState().redirectEvents
    });
  });
  router.post("/redirect-guard/check", requireAuth, (req, res) => {
    const parsed = RedirectCheckSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid URL or domain" });
      return;
    }
    const result = evaluateRedirectRisk({
      rawUrlOrDomain: parsed.data.url,
      sourceDomain: parsed.data.sourceDomain,
      redirectCount: parsed.data.redirectCount
    });
    if (parsed.data.recordEvent !== false) {
      ctx.store.addRedirectEvent(result.event);
    }
    res.json(result);
  });
  router.delete("/redirect-guard/events", requireAuth, (_req, res) => {
    ctx.store.clearRedirectEvents();
    res.json({ ok: true });
  });
  router.get("/diagnostics", requireAuth, async (req, res) => {
    const runNow = req.query.run === "true" || lastDiagnostics.length === 0;
    if (runNow) {
      lastDiagnostics = await runDiagnosticsSuite({
        proxyManager: ctx.proxyManager,
        adblock: ctx.adblock,
        store: ctx.store,
        apiPort: ctx.env.apiPort
      });
    }
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now()
    });
  });
  router.post("/diagnostics/run", requireAuth, async (_req, res) => {
    lastDiagnostics = await runDiagnosticsSuite({
      proxyManager: ctx.proxyManager,
      adblock: ctx.adblock,
      store: ctx.store,
      apiPort: ctx.env.apiPort
    });
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now()
    });
  });
  router.get("/settings", requireAuth, (req, res) => {
    const state = ctx.store.getState();
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      settings: {
        ...state.settings,
        publicHost: resolveDisplayHost(req)
      },
      envOverrides: {
        publicHost: Boolean(ctx.env.publicHost),
        adminSecret: Boolean(ctx.env.adminSecret),
        proxyCredentials: ctx.store.isProxyAuthEnvManaged(),
        adblockEnabled: ctx.env.adblockEnabledEnv !== null
      },
      proxyUsername: proxyAuth.username,
      proxyCredentialsConfigured: proxyAuth.state === "configured",
      proxyAuthState: proxyAuth.state
    });
  });
  router.put("/settings", requireAuth, (req, res) => {
    const parsed = SettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid settings" });
      return;
    }
    const updated = ctx.store.updateSettings(parsed.data);
    ctx.proxyManager.applySettings();
    res.json({ settings: updated });
  });
  router.put("/settings/admin-password", requireAuth, (_req, res) => {
    res.status(400).json({
      error: "Admin authentication is managed exclusively via the ADMIN_SECRET environment variable."
    });
  });
  return router;
}

// server.ts
var __filename = fileURLToPath(import.meta.url);
var __dirname = path2.dirname(__filename);
function resolveDistDir() {
  const candidates = [
    path2.resolve(__dirname, "dist"),
    path2.resolve(process.cwd(), "dist")
  ];
  for (const dir of candidates) {
    if (fs2.existsSync(path2.join(dir, "index.html"))) {
      return dir;
    }
  }
  return candidates[0];
}
async function bootstrap() {
  const env = loadEnvConfig();
  if (env.isProduction || env.isRailway) {
    if (!env.adminSecret) {
      console.error(
        "[AX Proxy Gateway] FATAL: ADMIN_SECRET environment variable is required in production/Railway deployments. Refusing to start to prevent unauthorized access."
      );
      process.exit(1);
    }
    if (env.adminSecret.length < 8) {
      console.error(
        "[AX Proxy Gateway] FATAL: ADMIN_SECRET must be at least 8 characters (16+ random characters recommended). Refusing to start."
      );
      process.exit(1);
    }
  } else if (!env.adminSecret) {
    console.warn(
      "[AX Proxy Gateway] ADMIN_SECRET is not set. Admin login and first-run setup remain locked until ADMIN_SECRET is configured."
    );
  }
  const store = new StateStore(env);
  const state = store.getState();
  const proxyAuth = store.getProxyAuthStatus();
  if (proxyAuth.state === "configured") {
    console.log(`[AX Proxy Gateway] Proxy authentication configured (source: ${proxyAuth.source}, method: scrypt)`);
  } else if (proxyAuth.state === "invalid_hash") {
    console.warn(
      "[AX Proxy Gateway] WARNING: PROXY_PASSWORD_HASH format is invalid (expected scrypt:<salt>:<128-hex>). Proxy auth remains closed (HTTP 503 / SOCKS5 0xFF)."
    );
  } else if (proxyAuth.state === "partial") {
    console.warn(
      "[AX Proxy Gateway] WARNING: Proxy credentials are incomplete. Set both PROXY_USERNAME and PROXY_PASSWORD_HASH. Proxy auth remains closed (HTTP 503 / SOCKS5 0xFF)."
    );
  } else {
    console.warn(
      "[AX Proxy Gateway] WARNING: Proxy credentials not configured. Set PROXY_USERNAME and PROXY_PASSWORD_HASH (or configure via dashboard). Proxy auth remains closed (HTTP 503 / SOCKS5 0xFF)."
    );
  }
  const proxyPorts = [
    { name: "HTTP_PROXY_PORT", port: state.settings.httpProxyPort },
    { name: "SOCKS4_PROXY_PORT", port: state.settings.socks4ProxyPort },
    { name: "SOCKS5_PROXY_PORT", port: state.settings.socks5ProxyPort }
  ];
  const seenPorts = /* @__PURE__ */ new Map([[env.apiPort, "PORT"]]);
  for (const p of proxyPorts) {
    const existing = seenPorts.get(p.port);
    if (existing) {
      console.error(
        `[AX Proxy Gateway] FATAL: ${p.name} (${p.port}) conflicts with ${existing} (${p.port}). Use distinct ports.`
      );
      process.exit(1);
    }
    seenPorts.set(p.port, p.name);
  }
  const rateLimiter = new SecurityRateLimiter(
    6e4,
    state.settings.rateLimitMaxPerMinute,
    state.settings.bruteForceMaxAttempts,
    state.settings.bruteForceLockoutMs
  );
  const sessions = new SessionStore();
  const adblock = new AdBlockEngine(state.adblock);
  const proxyManager = new ProxyManager(store, rateLimiter, adblock, env.proxyBindHost);
  const telemetry = new TelemetryMonitor(
    proxyManager.connectionManager,
    proxyManager.dnsResolver,
    state.settings.monitoringIntervalMs
  );
  const proxyBoot = await proxyManager.startAll();
  if (!proxyBoot.ok) {
    console.warn("[AX Gateway] One or more proxy listeners reported errors:", proxyBoot.errors);
  }
  telemetry.start();
  const app = express2();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
  });
  app.use(express2.json({ limit: "512kb" }));
  app.use(
    "/api",
    createApiRouter({
      env,
      store,
      proxyManager,
      telemetry,
      adblock,
      rateLimiter,
      sessions
    })
  );
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found" });
  });
  const isProd = process.env.NODE_ENV === "production";
  const distDir = resolveDistDir();
  const indexHtmlPath = path2.join(distDir, "index.html");
  if (!isProd && fs2.existsSync(path2.resolve(process.cwd(), "index.html"))) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else if (fs2.existsSync(indexHtmlPath)) {
    console.log(`[AX Proxy Gateway] Serving frontend SPA from ${distDir}`);
    app.use(
      express2.static(distDir, {
        index: "index.html",
        fallthrough: true,
        maxAge: "1h",
        setHeaders: (res, filePath) => {
          if (filePath.endsWith("index.html")) {
            res.setHeader("Cache-Control", "no-cache");
          }
        }
      })
    );
    const staticAssetExt = /\.(js|mjs|css|map|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|eot|json|txt)$/i;
    app.get("*", (req, res) => {
      if (req.path === "/api" || req.path.startsWith("/api/")) {
        res.status(404).json({ error: "API endpoint not found" });
        return;
      }
      if (req.path.startsWith("/assets/") || staticAssetExt.test(req.path)) {
        res.status(404).type("text/plain").send("Asset not found");
        return;
      }
      res.setHeader("Cache-Control", "no-cache");
      res.sendFile(indexHtmlPath, (err) => {
        if (err && !res.headersSent) {
          console.error("[AX Proxy Gateway] Failed to send index.html:", err.message);
          res.status(500).type("text/plain").send("Failed to load frontend");
        }
      });
    });
  } else {
    console.error(
      `[AX Proxy Gateway] ERROR: Built frontend not found at ${indexHtmlPath}. Run "bun run build" and verify dist/ is copied into the Docker image.`
    );
  }
  const httpServer = http3.createServer(app);
  httpServer.listen(env.apiPort, "0.0.0.0", () => {
    const s = store.getState().settings;
    console.log(
      `[AX Proxy Gateway] API+UI listening on :${env.apiPort} | HTTP/CONNECT :${s.httpProxyPort} | SOCKS4/4a :${s.socks4ProxyPort} | SOCKS5 :${s.socks5ProxyPort}`
    );
  });
  let shuttingDown = false;
  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[AX Proxy Gateway] Received ${signal}, shutting down gracefully...`);
    telemetry.stop();
    await proxyManager.stopAll();
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 4e3);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}
bootstrap().catch((err) => {
  console.error("[AX Proxy Gateway] Fatal boot error:", err);
  process.exit(1);
});
