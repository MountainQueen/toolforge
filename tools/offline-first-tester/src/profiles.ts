import type { ProfileName, ScenarioDefinition, ScenarioId } from './types.js';

export const ALL_SCENARIOS: ScenarioId[] = [
  'outage',
  'packet-loss',
  'slow-dns',
  'unstable',
  'offline-reload',
];

export const BASE_SCENARIOS: Record<ScenarioId, ScenarioDefinition> = {
  outage: {
    id: 'outage',
    name: 'Internet Outage & Recovery',
    description:
      'Loads the app online, abruptly cuts connectivity mid-session, checks offline UX and stability, then restores network to verify recovery.',
    faults: {
      outageDurationMs: 2500,
    },
  },
  'packet-loss': {
    id: 'packet-loss',
    name: 'Packet Loss (35% Drops)',
    description:
      'Randomly drops network requests with connection resets and aborts to test retries, partial failure handling, and UI resilience.',
    faults: {
      packetLossRate: 0.35,
      baseLatencyMs: 80,
      jitterMs: 180,
      targetResources: 'all',
    },
  },
  'slow-dns': {
    id: 'slow-dns',
    name: 'Slow & Flaky DNS',
    description:
      'Injects heavy DNS lookup latency on first resolution per hostname plus occasional DNS resolution failures.',
    faults: {
      dnsDelayMs: 2200,
      dnsFailureRate: 0.15,
      baseLatencyMs: 50,
    },
  },
  unstable: {
    id: 'unstable',
    name: 'Unstable Connection (Jitter + Flapping)',
    description:
      'Combines bandwidth throttling, high latency jitter, intermittent timeouts, and rapid online/offline connection flapping.',
    faults: {
      downloadThroughputBps: 75 * 1024, // ~600 kbps (flaky 3G)
      uploadThroughputBps: 32 * 1024,
      baseLatencyMs: 280,
      jitterMs: 900,
      packetLossRate: 0.15,
      timeoutRate: 0.1,
      stallMs: 2400,
      flapIntervalMs: 1200,
      flapCycles: 2,
      targetResources: 'all',
    },
  },
  'offline-reload': {
    id: 'offline-reload',
    name: 'Offline Reload & Cache Audit',
    description:
      'Reloads the application while completely offline to evaluate Service Worker / Cache API readiness and offline fallback behavior.',
    faults: {
      reloadWhileOffline: true,
      outageDurationMs: 1800,
    },
  },
};

export const PROFILE_MODIFIERS: Record<
  ProfileName,
  { label: string; description: string; scale: Partial<Record<ScenarioId, Partial<ScenarioDefinition['faults']>>> }
> = {
  default: {
    label: 'Default Balanced',
    description: 'Realistic real-world poor network conditions suitable for everyday CI audits.',
    scale: {},
  },
  'subway-tunnel': {
    label: 'Subway Tunnel',
    description: 'Frequent rapid flapping, longer outages, and 45% packet loss.',
    scale: {
      outage: { outageDurationMs: 4000 },
      'packet-loss': { packetLossRate: 0.45, jitterMs: 400 },
      unstable: {
        downloadThroughputBps: 40 * 1024,
        uploadThroughputBps: 16 * 1024,
        flapIntervalMs: 900,
        flapCycles: 3,
        packetLossRate: 0.25,
      },
    },
  },
  'rural-dns': {
    label: 'Rural High-Latency DNS',
    description: 'Severe DNS lookup stalls (3.5s) with elevated DNS failure rate and 2G throughput.',
    scale: {
      'slow-dns': { dnsDelayMs: 3500, dnsFailureRate: 0.25 },
      unstable: {
        downloadThroughputBps: 30 * 1024,
        baseLatencyMs: 600,
        jitterMs: 1400,
      },
    },
  },
  'chaos-extreme': {
    label: 'Chaos Extreme',
    description: 'Aggressive stress test with 60% packet loss, heavy jitter, timeouts, and flapping.',
    scale: {
      outage: { outageDurationMs: 4500 },
      'packet-loss': { packetLossRate: 0.6, baseLatencyMs: 150, jitterMs: 600 },
      'slow-dns': { dnsDelayMs: 3800, dnsFailureRate: 0.35 },
      unstable: {
        downloadThroughputBps: 24 * 1024,
        uploadThroughputBps: 12 * 1024,
        baseLatencyMs: 500,
        jitterMs: 1600,
        packetLossRate: 0.35,
        timeoutRate: 0.2,
        stallMs: 3000,
        flapIntervalMs: 800,
        flapCycles: 3,
      },
    },
  },
};

export function resolveScenario(
  id: ScenarioId,
  profile: ProfileName,
  overrides?: Partial<ScenarioDefinition['faults']>
): ScenarioDefinition {
  const base = BASE_SCENARIOS[id];
  const profileOverride = PROFILE_MODIFIERS[profile]?.scale[id] ?? {};
  return {
    ...base,
    faults: {
      ...base.faults,
      ...profileOverride,
      ...(overrides ?? {}),
    },
  };
}
