import type { BrowserContext, CDPSession, Page, Route } from 'playwright-core';
import type { FaultConfig, RequestMetric, ResourceFilter } from './types.js';

/**
 * Mulberry32 deterministic PRNG so packet loss / DNS faults are reproducible with --seed
 */
export function createSeededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function matchesResourceFilter(resourceType: string, filter: ResourceFilter = 'all'): boolean {
  if (filter === 'all') return true;
  if (filter === 'api') {
    return resourceType === 'fetch' || resourceType === 'xhr' || resourceType === 'websocket';
  }
  if (filter === 'assets') {
    return (
      resourceType === 'script' ||
      resourceType === 'stylesheet' ||
      resourceType === 'image' ||
      resourceType === 'font' ||
      resourceType === 'media'
    );
  }
  return true;
}

export class NetworkChaosEngine {
  private readonly page: Page;
  private readonly context: BrowserContext;
  private cdp: CDPSession | null = null;
  private readonly rand: () => number;
  private readonly resolvedHosts = new Set<string>();
  private readonly requestStartMap = new Map<string, number>();
  private readonly injectedByUrl = new Map<string, RequestMetric['injectedFault']>();
  private readonly metrics: RequestMetric[] = [];
  private active = false;
  private offlineFlag = false;
  private routeHandler: ((route: Route) => Promise<void>) | null = null;
  private injectedFaultCount = 0;

  constructor(page: Page, context: BrowserContext, seed: number) {
    this.page = page;
    this.context = context;
    this.rand = createSeededRandom(seed);
  }

  async attachTelemetry(): Promise<void> {
    this.cdp = await this.context.newCDPSession(this.page);
    await this.cdp.send('Network.enable');

    this.page.on('request', (req) => {
      this.requestStartMap.set(`${req.method()}::${req.url()}`, Date.now());
    });

    this.page.on('response', (res) => {
      const req = res.request();
      const key = `${req.method()}::${req.url()}`;
      const startedAt = this.requestStartMap.get(key) ?? Date.now();
      const durationMs = Math.max(0, Date.now() - startedAt);
      const status = res.status();
      this.metrics.push({
        url: req.url(),
        method: req.method(),
        resourceType: req.resourceType(),
        startedAt,
        durationMs,
        status,
        failed: status >= 500,
        failureReason: status >= 500 ? `HTTP ${status}` : undefined,
        injectedFault: this.injectedByUrl.get(req.url()),
      });
    });

    this.page.on('requestfailed', (req) => {
      const key = `${req.method()}::${req.url()}`;
      const startedAt = this.requestStartMap.get(key) ?? Date.now();
      const durationMs = Math.max(0, Date.now() - startedAt);
      this.metrics.push({
        url: req.url(),
        method: req.method(),
        resourceType: req.resourceType(),
        startedAt,
        durationMs,
        failed: true,
        failureReason: req.failure()?.errorText ?? 'request_failed',
        injectedFault: this.injectedByUrl.get(req.url()) ?? (this.offlineFlag ? 'offline' : undefined),
      });
    });
  }

  async setOffline(offline: boolean): Promise<void> {
    if (offline && !this.offlineFlag) {
      this.injectedFaultCount++;
    }
    this.offlineFlag = offline;
    await this.context.setOffline(offline);
    if (this.cdp) {
      await this.cdp.send('Network.emulateNetworkConditions', {
        offline,
        latency: offline ? 0 : 0,
        downloadThroughput: offline ? 0 : -1,
        uploadThroughput: offline ? 0 : -1,
      });
    }
  }

  async applyFaults(faults: FaultConfig): Promise<void> {
    this.active = true;

    // Apply CDP bandwidth / base throttling if configured
    if (
      this.cdp &&
      (faults.downloadThroughputBps !== undefined ||
        faults.uploadThroughputBps !== undefined ||
        faults.baseLatencyMs !== undefined)
    ) {
      await this.cdp.send('Network.emulateNetworkConditions', {
        offline: false,
        latency: faults.baseLatencyMs ?? 0,
        downloadThroughput: faults.downloadThroughputBps ?? -1,
        uploadThroughput: faults.uploadThroughputBps ?? -1,
      });
    }

    const needsRouteInterception =
      (faults.packetLossRate ?? 0) > 0 ||
      (faults.dnsDelayMs ?? 0) > 0 ||
      (faults.dnsFailureRate ?? 0) > 0 ||
      (faults.jitterMs ?? 0) > 0 ||
      (faults.timeoutRate ?? 0) > 0;

    if (!needsRouteInterception) return;

    this.routeHandler = async (route: Route) => {
      if (!this.active) {
        await route.continue().catch(() => {});
        return;
      }

      const req = route.request();
      const url = req.url();
      const resourceType = req.resourceType();

      // Never break data:, blob:, about: schemes
      if (!url.startsWith('http://') && !url.startsWith('https://')) {
        await route.continue().catch(() => {});
        return;
      }

      let hostname = '';
      try {
        hostname = new URL(url).hostname;
      } catch {
        hostname = url;
      }

      // 1. Slow DNS / DNS Failure simulation (first resolution per hostname or probabilistic)
      if ((faults.dnsDelayMs ?? 0) > 0 || (faults.dnsFailureRate ?? 0) > 0) {
        const isFirstLookup = !this.resolvedHosts.has(hostname);
        if (isFirstLookup) {
          this.resolvedHosts.add(hostname);
          const dnsDelay = faults.dnsDelayMs ?? 0;
          if (dnsDelay > 0) {
            this.injectedFaultCount++;
            this.injectedByUrl.set(url, 'slow-dns');
            await sleep(dnsDelay);
            if (!this.active) {
              await route.continue().catch(() => {});
              return;
            }
          }
        }

        // Simulate occasional DNS failure on non-primary document requests
        if (
          (faults.dnsFailureRate ?? 0) > 0 &&
          resourceType !== 'document' &&
          this.rand() < (faults.dnsFailureRate ?? 0)
        ) {
          this.injectedFaultCount++;
          this.injectedByUrl.set(url, 'dns-fail');
          await sleep(Math.min(faults.dnsDelayMs ?? 400, 800));
          await route.abort('namenotresolved').catch(() => {});
          return;
        }
      }

      const targeted = matchesResourceFilter(resourceType, faults.targetResources);

      // 2. Packet Loss simulation (connection resets / aborts)
      if (targeted && (faults.packetLossRate ?? 0) > 0) {
        // Keep initial main document reachable on packet-loss test so app can boot and handle subsequent drops,
        // unless it's an API/subresource or reload check.
        const isSubresource = resourceType !== 'document';
        if (isSubresource && this.rand() < (faults.packetLossRate ?? 0)) {
          this.injectedFaultCount++;
          this.injectedByUrl.set(url, 'packet-loss');
          const dropErrors = ['connectionreset', 'aborted', 'failed'] as const;
          const chosenError = dropErrors[Math.floor(this.rand() * dropErrors.length)];
          await sleep(Math.floor(this.rand() * 120));
          await route.abort(chosenError).catch(() => {});
          return;
        }
      }

      // 3. Random Request Timeout / Stall simulation
      if (targeted && resourceType !== 'document' && (faults.timeoutRate ?? 0) > 0) {
        if (this.rand() < (faults.timeoutRate ?? 0)) {
          this.injectedFaultCount++;
          this.injectedByUrl.set(url, 'timeout');
          await sleep(faults.stallMs ?? 2000);
          await route.abort('timedout').catch(() => {});
          return;
        }
      }

      // 4. Jitter simulation
      if ((faults.jitterMs ?? 0) > 0) {
        const delay = Math.floor(this.rand() * (faults.jitterMs ?? 0));
        if (delay > 15) {
          this.injectedByUrl.set(url, this.injectedByUrl.get(url) ?? 'jitter');
          await sleep(delay);
        }
      }

      await route.continue().catch(() => {});
    };

    await this.page.route('**/*', this.routeHandler);
  }

  /**
   * Simulates unstable connection flapping (online <-> offline cycles)
   */
  async runFlapping(intervalMs: number, cycles: number): Promise<void> {
    for (let i = 0; i < cycles; i++) {
      await this.setOffline(true);
      await sleep(intervalMs);
      await this.setOffline(false);
      await sleep(Math.max(400, Math.floor(intervalMs * 0.75)));
    }
  }

  async clearFaults(): Promise<void> {
    this.active = false;
    await this.setOffline(false);
    if (this.routeHandler) {
      await this.page.unroute('**/*', this.routeHandler).catch(() => {});
      this.routeHandler = null;
    }
    if (this.cdp) {
      await this.cdp
        .send('Network.emulateNetworkConditions', {
          offline: false,
          latency: 0,
          downloadThroughput: -1,
          uploadThroughput: -1,
        })
        .catch(() => {});
    }
  }

  async detach(): Promise<void> {
    await this.clearFaults();
    if (this.cdp) {
      await this.cdp.detach().catch(() => {});
      this.cdp = null;
    }
  }

  getMetrics(): {
    all: RequestMetric[];
    totalRequests: number;
    failedRequests: number;
    injectedFaults: number;
    p50LatencyMs: number;
    p95LatencyMs: number;
    maxLatencyMs: number;
    failedSamples: RequestMetric[];
  } {
    const durations = this.metrics
      .map((m) => m.durationMs)
      .filter((d) => Number.isFinite(d) && d >= 0)
      .sort((a, b) => a - b);

    const percentile = (p: number): number => {
      if (durations.length === 0) return 0;
      const idx = Math.min(durations.length - 1, Math.floor((durations.length - 1) * p));
      return Math.round(durations[idx]);
    };

    const failed = this.metrics.filter((m) => m.failed);

    return {
      all: this.metrics,
      totalRequests: this.metrics.length,
      failedRequests: failed.length,
      injectedFaults: this.injectedFaultCount,
      p50LatencyMs: percentile(0.5),
      p95LatencyMs: percentile(0.95),
      maxLatencyMs: durations.length > 0 ? Math.round(durations[durations.length - 1]) : 0,
      failedSamples: failed.slice(0, 20),
    };
  }
}
