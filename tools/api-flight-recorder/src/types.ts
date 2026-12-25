export interface RecordedExchange {
  id: number;
  sessionId: string;
  recordedAtUtc: string;
  method: string;
  path: string;
  requestHeaders: Record<string, string>;
  requestBody: string;
  responseStatus: number;
  responseHeaders: Record<string, string>;
  responseBody: string;
  durationMs: number;
  redactionsCount: number;
}

export interface ReplayEntryResult {
  exchangeId: number;
  method: string;
  path: string;
  expectedStatus: number;
  actualStatus: number;
  statusMatched: boolean;
  bodyShapeMatched: boolean;
  recordedDurationMs: number;
  replayDurationMs: number;
  diffNote?: string;
}

export interface ReplayReport {
  tool: string;
  version: string;
  dbPath: string;
  targetBaseUrl: string;
  replayedAtUtc: string;
  totalReplayed: number;
  passedCount: number;
  regressionCount: number;
  entries: ReplayEntryResult[];
}
