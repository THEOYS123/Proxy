import os from 'node:os';
import type { NetworkSample } from '../types.ts';
import type { ConnectionManager } from '../proxy/connectionManager.ts';
import type { SafeDnsResolver } from '../proxy/dnsCache.ts';

export class TelemetryMonitor {
  private history1s: NetworkSample[] = []; // kept up to 1800 samples (~1 hour at 2s)
  private history1m: NetworkSample[] = []; // aggregated 1-minute buckets up to 1440 (24h)
  private lastSampleTime = Date.now();
  private lastBytesIn = 0;
  private lastBytesOut = 0;
  private lastCpuTimes = this.readCpuTimes();
  private lastMinuteAggregateTime = Date.now();
  private pendingMinuteSamples: NetworkSample[] = [];

  private peakDownloadBps = 0;
  private peakUploadBps = 0;
  private latestDownloadBps = 0;
  private latestUploadBps = 0;
  private timer: NodeJS.Timeout | null = null;
  private onSample?: (sample: NetworkSample) => void;

  constructor(
    private connectionManager: ConnectionManager,
    private dnsResolver: SafeDnsResolver,
    private intervalMs = 2000,
  ) {}

  setSampleListener(cb: (sample: NetworkSample) => void): void {
    this.onSample = cb;
  }

  private readCpuTimes(): { idle: number; total: number } {
    const cpus = os.cpus();
    let idle = 0;
    let total = 0;
    for (const cpu of cpus) {
      idle += cpu.times.idle;
      total += cpu.times.user + cpu.times.nice + cpu.times.sys + cpu.times.idle + cpu.times.irq;
    }
    return { idle, total };
  }

  private computeCpuPercent(): number {
    const cur = this.readCpuTimes();
    const idleDelta = cur.idle - this.lastCpuTimes.idle;
    const totalDelta = cur.total - this.lastCpuTimes.total;
    this.lastCpuTimes = cur;
    if (totalDelta <= 0) return 0;
    const busy = Math.max(0, 1 - idleDelta / totalDelta);
    return Math.round(busy * 1000) / 10;
  }

  start(): void {
    if (this.timer) return;
    this.collectSample();
    this.timer = setInterval(() => {
      this.collectSample();
    }, this.intervalMs);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  collectSample(): NetworkSample {
    const now = Date.now();
    const dtSec = Math.max(0.25, (now - this.lastSampleTime) / 1000);
    const agg = this.connectionManager.getAggregateCounters();

    const deltaIn = Math.max(0, agg.bytesIn - this.lastBytesIn);
    const deltaOut = Math.max(0, agg.bytesOut - this.lastBytesOut);

    const downloadBps = Math.round((deltaIn * 8) / dtSec);
    const uploadBps = Math.round((deltaOut * 8) / dtSec);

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

    const sample: NetworkSample = {
      timestamp: now,
      downloadBps,
      uploadBps,
      cpuPercent: this.computeCpuPercent(),
      ramUsedBytes: usedMem,
      ramTotalBytes: totalMem,
      activeConnections: this.connectionManager.getActiveCount(),
      latencyMs: this.connectionManager.getAverageTcpConnectMs(),
      dnsAvgMs: this.dnsResolver.getAverageDnsTimeMs(),
    };

    this.history1s.push(sample);
    if (this.history1s.length > 1800) {
      this.history1s.shift();
    }

    this.pendingMinuteSamples.push(sample);
    if (now - this.lastMinuteAggregateTime >= 60_000 && this.pendingMinuteSamples.length > 0) {
      const n = this.pendingMinuteSamples.length;
      const avg = (fn: (s: NetworkSample) => number) =>
        Math.round(this.pendingMinuteSamples.reduce((acc, s) => acc + fn(s), 0) / n);
      const latVals = this.pendingMinuteSamples.map((s) => s.latencyMs).filter((v): v is number => v !== null);
      const dnsVals = this.pendingMinuteSamples.map((s) => s.dnsAvgMs).filter((v): v is number => v !== null);

      this.history1m.push({
        timestamp: now,
        downloadBps: avg((s) => s.downloadBps),
        uploadBps: avg((s) => s.uploadBps),
        cpuPercent: Math.round((this.pendingMinuteSamples.reduce((a, s) => a + s.cpuPercent, 0) / n) * 10) / 10,
        ramUsedBytes: avg((s) => s.ramUsedBytes),
        ramTotalBytes: totalMem,
        activeConnections: avg((s) => s.activeConnections),
        latencyMs: latVals.length ? Math.round((latVals.reduce((a, b) => a + b, 0) / latVals.length) * 10) / 10 : null,
        dnsAvgMs: dnsVals.length ? Math.round((dnsVals.reduce((a, b) => a + b, 0) / dnsVals.length) * 10) / 10 : null,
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
      dnsAvgMs: null,
    };

    const windowSamples = this.history1s.slice(-30);
    const avgDownloadBps = windowSamples.length
      ? Math.round(windowSamples.reduce((a, s) => a + s.downloadBps, 0) / windowSamples.length)
      : 0;
    const avgUploadBps = windowSamples.length
      ? Math.round(windowSamples.reduce((a, s) => a + s.uploadBps, 0) / windowSamples.length)
      : 0;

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
      ramPercent: latest.ramTotalBytes > 0 ? Math.round((latest.ramUsedBytes / latest.ramTotalBytes) * 1000) / 10 : 0,
      resourceWarning:
        latest.cpuPercent >= 85 ||
        (latest.ramTotalBytes > 0 && latest.ramUsedBytes / latest.ramTotalBytes >= 0.88),
      dnsAvgMs: this.dnsResolver.getAverageDnsTimeMs(),
      tcpConnectAvgMs: this.connectionManager.getAverageTcpConnectMs(),
    };
  }

  getHistory(range: '1m' | '5m' | '1h' | '24h'): NetworkSample[] {
    const now = Date.now();
    if (range === '1m') {
      return this.history1s.filter((s) => now - s.timestamp <= 60_000);
    }
    if (range === '5m') {
      return this.history1s.filter((s) => now - s.timestamp <= 5 * 60_000);
    }
    if (range === '1h') {
      const sliced = this.history1s.filter((s) => now - s.timestamp <= 60 * 60_000);
      // Downsample lightly if huge so charts stay responsive
      if (sliced.length <= 120) return sliced;
      const step = Math.ceil(sliced.length / 120);
      return sliced.filter((_, idx) => idx % step === 0);
    }
    // 24h from minute buckets (with recent 1s fallback if uptime < 1m)
    const buckets = this.history1m.filter((s) => now - s.timestamp <= 24 * 60 * 60_000);
    return buckets.length > 0 ? buckets : this.history1s.slice(-60);
  }
}
