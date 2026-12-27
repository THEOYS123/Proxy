import dns from 'node:dns/promises';
import net from 'node:net';
import { isBlockedIp, normalizeHostInput, validateDestinationHost } from '../security/ipGuard.ts';

interface DnsCacheEntry {
  addresses: string[];
  expiresAt: number;
  resolvedAt: number;
}

export interface DnsResolveResult {
  allowed: boolean;
  address?: string;
  addresses?: string[];
  dnsTimeMs: number;
  cached: boolean;
  reason?: string;
}

export class SafeDnsResolver {
  private cache = new Map<string, DnsCacheEntry>();
  private recentTimingsMs: number[] = [];

  constructor(
    private maxEntries = 500,
    private ttlMs = 60_000,
    private allowIpv6 = true,
  ) {}

  configure(opts: { maxEntries?: number; ttlMs?: number; allowIpv6?: boolean }): void {
    if (opts.maxEntries) this.maxEntries = opts.maxEntries;
    if (opts.ttlMs) this.ttlMs = opts.ttlMs;
    if (typeof opts.allowIpv6 === 'boolean') this.allowIpv6 = opts.allowIpv6;
  }

  private recordTiming(ms: number): void {
    this.recentTimingsMs.push(ms);
    if (this.recentTimingsMs.length > 50) {
      this.recentTimingsMs.shift();
    }
  }

  getAverageDnsTimeMs(): number | null {
    if (this.recentTimingsMs.length === 0) return null;
    const sum = this.recentTimingsMs.reduce((a, b) => a + b, 0);
    return Math.round((sum / this.recentTimingsMs.length) * 100) / 100;
  }

  getCacheStats(): { entries: number; maxEntries: number } {
    return { entries: this.cache.size, maxEntries: this.maxEntries };
  }

  clearCache(): void {
    this.cache.clear();
  }

  async resolveAndValidate(rawHost: string): Promise<DnsResolveResult> {
    const start = performance.now();
    const host = normalizeHostInput(rawHost);

    const hostCheck = validateDestinationHost(host);
    if (!hostCheck.allowed) {
      return {
        allowed: false,
        dnsTimeMs: Math.round((performance.now() - start) * 100) / 100,
        cached: false,
        reason: hostCheck.reason,
      };
    }

    if (net.isIP(host)) {
      const ipCheck = isBlockedIp(host);
      return {
        allowed: ipCheck.allowed,
        address: ipCheck.allowed ? host : undefined,
        addresses: ipCheck.allowed ? [host] : undefined,
        dnsTimeMs: 0,
        cached: false,
        reason: ipCheck.reason,
      };
    }

    const now = Date.now();
    const existing = this.cache.get(host);
    if (existing && existing.expiresAt > now && existing.addresses.length > 0) {
      // Refresh LRU ordering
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
            reason: `DNS rebinding protection: ${recheck.reason}`,
          };
        }
      }
      return {
        allowed: true,
        address: existing.addresses[0],
        addresses: existing.addresses,
        dnsTimeMs: 0.1,
        cached: true,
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
          reason: `DNS lookup returned no addresses for '${host}'`,
        };
      }

      // Validate ALL returned addresses against SSRF policy before selecting any
      for (const rec of records) {
        const check = isBlockedIp(rec.address);
        if (!check.allowed) {
          return {
            allowed: false,
            dnsTimeMs,
            cached: false,
            reason: `DNS resolution for '${host}' (${rec.address}) blocked: ${check.reason}`,
          };
        }
      }

      const preferred = records.filter((r) => (this.allowIpv6 ? true : r.family === 4));
      const sorted = [
        ...preferred.filter((r) => r.family === 4),
        ...preferred.filter((r) => r.family === 6),
      ];
      if (sorted.length === 0) {
        return {
          allowed: false,
          dnsTimeMs,
          cached: false,
          reason: `No permitted IP family address found for '${host}'`,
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
        resolvedAt: now,
      });

      return {
        allowed: true,
        address: addresses[0],
        addresses,
        dnsTimeMs,
        cached: false,
      };
    } catch (err) {
      const dnsTimeMs = Math.round((performance.now() - start) * 100) / 100;
      this.recordTiming(dnsTimeMs);
      const message = err instanceof Error ? err.message : 'DNS resolution failed';
      return {
        allowed: false,
        dnsTimeMs,
        cached: false,
        reason: message,
      };
    }
  }
}
