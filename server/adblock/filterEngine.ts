import { CURATED_FILTER_LISTS } from './defaultLists.ts';
import type {
  AdBlockCategory,
  AdBlockConfig,
  AdBlockStatistics,
  FilterListSource,
} from '../types.ts';

export interface AdBlockDecision {
  blocked: boolean;
  domain: string;
  category?: AdBlockCategory | 'custom';
  source?: string;
  reason?: string;
}

export function normalizeDomain(raw: string): string {
  let d = raw.trim().toLowerCase();
  if (d.startsWith('http://') || d.startsWith('https://')) {
    try {
      d = new URL(d).hostname;
    } catch {
      // fall through
    }
  }
  if (d.startsWith('*.')) d = d.slice(2);
  if (d.endsWith('.')) d = d.slice(0, -1);
  return d;
}

export function isValidDomainPattern(domain: string): boolean {
  if (!domain || domain.length > 253) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain);
}

/**
 * Matches a domain or any parent suffix against a Set in O(labels) time.
 * E.g. 'ads.sub.doubleclick.net' matches 'doubleclick.net'.
 */
function lookupDomainInSet(domain: string, set: Set<string>): string | null {
  if (set.has(domain)) return domain;
  let dotIdx = domain.indexOf('.');
  while (dotIdx !== -1) {
    const parent = domain.slice(dotIdx + 1);
    if (set.has(parent)) return parent;
    dotIdx = domain.indexOf('.', dotIdx + 1);
  }
  return null;
}

export class AdBlockEngine {
  private config: AdBlockConfig;
  private allowSet = new Set<string>();
  private customBlockSet = new Set<string>();
  private categorySets = new Map<AdBlockCategory, Set<string>>();
  private lastFilterUpdate = Date.now();
  private filterUpdateStatus = 'Loaded curated local definitions';

  private totalBlockedRequests = 0;
  private totalAllowedRequests = 0;
  private byCategory: Record<AdBlockCategory, number> = {
    general_ads: 0,
    banner_ads: 0,
    popup_ads: 0,
    video_ads: 0,
    tracking: 0,
    analytics: 0,
    malicious: 0,
  };
  private recentBlocked: AdBlockStatistics['recentBlocked'] = [];

  constructor(initialConfig: AdBlockConfig) {
    this.config = {
      ...initialConfig,
      categories: { ...initialConfig.categories },
      customBlocklist: [...initialConfig.customBlocklist],
      allowlist: [...initialConfig.allowlist],
    };
    this.rebuildIndexes();
  }

  private rebuildIndexes(): void {
    this.allowSet = new Set(
      this.config.allowlist.map(normalizeDomain).filter(isValidDomainPattern),
    );
    this.customBlockSet = new Set(
      this.config.customBlocklist.map(normalizeDomain).filter(isValidDomainPattern),
    );
    this.categorySets.clear();
    for (const list of CURATED_FILTER_LISTS) {
      if (!this.config.categories[list.category]) continue;
      let set = this.categorySets.get(list.category);
      if (!set) {
        set = new Set<string>();
        this.categorySets.set(list.category, set);
      }
      for (const domain of list.domains) {
        set.add(normalizeDomain(domain));
      }
    }
    this.lastFilterUpdate = Date.now();
  }

  updateConfig(nextConfig: AdBlockConfig): void {
    this.config = {
      enabled: nextConfig.enabled,
      categories: { ...nextConfig.categories },
      customBlocklist: Array.from(new Set(nextConfig.customBlocklist.map(normalizeDomain).filter(isValidDomainPattern))),
      allowlist: Array.from(new Set(nextConfig.allowlist.map(normalizeDomain).filter(isValidDomainPattern))),
    };
    this.rebuildIndexes();
    this.filterUpdateStatus = `Rules rebuilt (${this.getTotalActiveDomainCount()} active domains)`;
  }

  setEnabled(enabled: boolean): void {
    this.config.enabled = enabled;
  }

  isEnabled(): boolean {
    return this.config.enabled;
  }

  getConfig(): AdBlockConfig {
    return {
      enabled: this.config.enabled,
      categories: { ...this.config.categories },
      customBlocklist: [...this.config.customBlocklist],
      allowlist: [...this.config.allowlist],
    };
  }

  getTotalActiveDomainCount(): number {
    let count = this.customBlockSet.size;
    for (const set of this.categorySets.values()) {
      count += set.size;
    }
    return count;
  }

  getFilterLists(): FilterListSource[] {
    return CURATED_FILTER_LISTS.map((list) => ({
      id: list.id,
      name: list.name,
      category: list.category,
      source: list.source,
      license: list.license,
      enabled: Boolean(this.config.categories[list.category]),
      domainCount: list.domains.length,
      lastUpdated: this.lastFilterUpdate,
      status: this.config.categories[list.category] ? 'active' : 'disabled',
    }));
  }

  /**
   * Evaluates a target host against AX AdBlock rules.
   * Zero-overhead bypass when master switch is OFF.
   */
  evaluateDomain(rawHost: string, recordStats = true): AdBlockDecision {
    if (!this.config.enabled) {
      return { blocked: false, domain: rawHost };
    }

    const domain = normalizeDomain(rawHost);
    if (!domain) return { blocked: false, domain: rawHost };

    if (lookupDomainInSet(domain, this.allowSet)) {
      if (recordStats) this.totalAllowedRequests += 1;
      return { blocked: false, domain, reason: 'Allowlisted domain' };
    }

    const customMatch = lookupDomainInSet(domain, this.customBlockSet);
    if (customMatch) {
      if (recordStats) {
        this.totalBlockedRequests += 1;
        this.byCategory.general_ads += 1;
        this.pushRecent({ timestamp: Date.now(), domain, category: 'custom', source: 'Custom Blocklist' });
      }
      return {
        blocked: true,
        domain,
        category: 'custom',
        source: 'Custom Blocklist',
        reason: `Matched custom block rule '${customMatch}'`,
      };
    }

    for (const [category, set] of this.categorySets.entries()) {
      const matched = lookupDomainInSet(domain, set);
      if (matched) {
        if (recordStats) {
          this.totalBlockedRequests += 1;
          this.byCategory[category] += 1;
          this.pushRecent({ timestamp: Date.now(), domain, category, source: `AX ${category.replace('_', ' ')}` });
        }
        return {
          blocked: true,
          domain,
          category,
          source: `AX ${category.replace('_', ' ')}`,
          reason: `Matched ${category} rule '${matched}'`,
        };
      }
    }

    if (recordStats) this.totalAllowedRequests += 1;
    return { blocked: false, domain };
  }

  private pushRecent(entry: AdBlockStatistics['recentBlocked'][number]): void {
    this.recentBlocked.unshift(entry);
    if (this.recentBlocked.length > 50) {
      this.recentBlocked.length = 50;
    }
  }

  getStatistics(): AdBlockStatistics {
    const totalAdvertisingBlocked =
      this.byCategory.general_ads +
      this.byCategory.banner_ads +
      this.byCategory.popup_ads +
      this.byCategory.video_ads;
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
      recentBlocked: [...this.recentBlocked],
    };
  }

  refreshFilters(): { updatedAt: number; totalDomains: number; status: string } {
    this.rebuildIndexes();
    this.filterUpdateStatus = `Verified ${this.getTotalActiveDomainCount()} active domains`;
    return {
      updatedAt: this.lastFilterUpdate,
      totalDomains: this.getTotalActiveDomainCount(),
      status: this.filterUpdateStatus,
    };
  }
}
