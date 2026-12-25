export type ScenarioId =
  | 'outage'
  | 'packet-loss'
  | 'slow-dns'
  | 'unstable'
  | 'offline-reload';

export type ProfileName =
  | 'default'
  | 'subway-tunnel'
  | 'rural-dns'
  | 'chaos-extreme';

export type ResourceFilter = 'all' | 'api' | 'assets';

export interface FaultConfig {
  /** Cut network completely for this duration (ms) during mid-session outage */
  outageDurationMs?: number;
  /** Probability [0..1] of dropping a matching request */
  packetLossRate?: number;
  /** Simulated DNS lookup delay (ms) on first request per hostname */
  dnsDelayMs?: number;
  /** Probability [0..1] of returning ERR_NAME_NOT_RESOLVED for non-document hosts */
  dnsFailureRate?: number;
  /** Base added latency (ms) */
  baseLatencyMs?: number;
  /** Random jitter added on top of base latency [0..jitterMs] */
  jitterMs?: number;
  /** Download throughput limit in bytes/sec (CDP) */
  downloadThroughputBps?: number;
  /** Upload throughput limit in bytes/sec (CDP) */
  uploadThroughputBps?: number;
  /** Periodic online/offline flapping interval in ms */
  flapIntervalMs?: number;
  /** Number of flap cycles to run */
  flapCycles?: number;
  /** Probability [0..1] of stalling and timing out a request */
  timeoutRate?: number;
  /** Duration to stall timed-out requests before aborting (ms) */
  stallMs?: number;
  /** Which requests packet-loss/timeout rules target */
  targetResources?: ResourceFilter;
  /** Trigger a reload while offline */
  reloadWhileOffline?: boolean;
}

export interface ScenarioDefinition {
  id: ScenarioId;
  name: string;
  description: string;
  faults: FaultConfig;
}

export interface AuditOptions {
  url: string;
  scenarios: ScenarioId[];
  profile: ProfileName;
  headless: boolean;
  timeoutMs: number;
  settleMs: number;
  seed: number;
  browserPath?: string;
  screenshots: boolean;
  actionSelector?: string;
  customFaultOverrides?: Partial<FaultConfig>;
  failUnder?: number;
  quiet?: boolean;
}

export interface RequestMetric {
  url: string;
  method: string;
  resourceType: string;
  startedAt: number;
  durationMs: number;
  status?: number;
  failed: boolean;
  failureReason?: string;
  injectedFault?: 'packet-loss' | 'slow-dns' | 'dns-fail' | 'jitter' | 'timeout' | 'offline';
}

export interface PageDiagnostics {
  title: string;
  bodyTextLength: number;
  visibleElementsCount: number;
  isBlankScreen: boolean;
  hasOfflineIndicator: boolean;
  offlineIndicatorMatches: string[];
  hasRetryControl: boolean;
  stuckLoaderCount: number;
  hasServiceWorker: boolean;
  cacheStorageEntries: number;
  domReadyState: string;
}

export interface CheckResult {
  id: string;
  label: string;
  passed: boolean;
  severity: 'critical' | 'warning' | 'info';
  detail: string;
  scoreImpact: number;
}

export interface ScenarioResult {
  id: ScenarioId;
  name: string;
  description: string;
  durationMs: number;
  score: number;
  status: 'pass' | 'warn' | 'fail';
  checks: CheckResult[];
  consoleErrors: string[];
  pageErrors: string[];
  metrics: {
    totalRequests: number;
    failedRequests: number;
    injectedFaults: number;
    p50LatencyMs: number;
    p95LatencyMs: number;
    maxLatencyMs: number;
  };
  diagnosticsDuringFault: PageDiagnostics;
  diagnosticsAfterRecovery: PageDiagnostics;
  recoveredCleanly: boolean;
  failedRequestSamples: RequestMetric[];
  screenshotBase64?: string;
  recommendations: string[];
}

export interface AuditReport {
  tool: string;
  version: string;
  url: string;
  profile: ProfileName;
  seed: number;
  startedAt: string;
  finishedAt: string;
  totalDurationMs: number;
  overallScore: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  passed: boolean;
  failUnder?: number;
  environment: {
    nodeVersion: string;
    platform: string;
    browserExecutable: string;
  };
  scenarios: ScenarioResult[];
  summaryRecommendations: string[];
}

export interface ConfigFileSchema {
  url?: string;
  scenarios?: ScenarioId[];
  profile?: ProfileName;
  headless?: boolean;
  timeoutMs?: number;
  settleMs?: number;
  seed?: number;
  browserPath?: string;
  screenshots?: boolean;
  actionSelector?: string;
  failUnder?: number;
  faults?: Partial<FaultConfig>;
  htmlReport?: string;
  jsonReport?: string;
}
