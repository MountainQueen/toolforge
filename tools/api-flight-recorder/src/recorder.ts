import http from 'node:http';
import { redactBody, redactHeaders } from './redactor.js';
import { FlightStore } from './store.js';
import type { ReplayEntryResult, ReplayReport } from './types.js';

export const TOOL_NAME = '@toolforge/api-flight-recorder';
export const TOOL_VERSION = '1.0.0';

function normalizeHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
}

export interface RecorderProxyHandle {
  proxyUrl: string;
  close: () => Promise<void>;
}

export async function startRecorderProxy(
  upstreamBaseUrl: string,
  store: FlightStore,
  sessionId: string,
  listenPort = 0
): Promise<RecorderProxyHandle> {
  const base = upstreamBaseUrl.replace(/\/$/, '');

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', async () => {
      const start = Date.now();
      const reqBody = Buffer.concat(chunks).toString('utf8');
      const reqPath = req.url || '/';
      const method = req.method || 'GET';
      const incomingHeaders = normalizeHeaders(req.headers);
      delete incomingHeaders['host'];

      try {
        const upstreamRes = await fetch(`${base}${reqPath}`, {
          method,
          headers: incomingHeaders,
          body: method === 'GET' || method === 'HEAD' ? undefined : reqBody,
        });

        const resBody = await upstreamRes.text();
        const durationMs = Date.now() - start;

        const rawResHeaders: Record<string, string> = {};
        upstreamRes.headers.forEach((v, k) => { rawResHeaders[k.toLowerCase()] = v; });

        // Redact secrets & PII before persisting to SQLite flight log
        const redReqH = redactHeaders(incomingHeaders);
        const redReqB = redactBody(reqBody);
        const redResH = redactHeaders(rawResHeaders);
        const redResB = redactBody(resBody);

        store.insert({
          sessionId,
          recordedAtUtc: new Date().toISOString(),
          method,
          path: reqPath,
          requestHeaders: redReqH.headers,
          requestBody: redReqB.body,
          responseStatus: upstreamRes.status,
          responseHeaders: redResH.headers,
          responseBody: redResB.body,
          durationMs,
          redactionsCount: redReqH.count + redReqB.count + redResH.count + redResB.count,
        });

        const forwardHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(rawResHeaders)) {
          if (k !== 'content-encoding' && k !== 'transfer-encoding' && k !== 'content-length') {
            forwardHeaders[k] = v;
          }
        }
        res.writeHead(upstreamRes.status, forwardHeaders);
        res.end(resBody);
      } catch (err) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end(`Recorder proxy upstream error: ${err instanceof Error ? err.message : String(err)}`);
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(listenPort, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };

  return {
    proxyUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function jsonKeysSignature(body: string): string | null {
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return Object.keys(parsed as Record<string, unknown>).sort().join(',');
    }
    return typeof parsed;
  } catch {
    return null;
  }
}

export async function replayRecordedSession(
  store: FlightStore,
  targetBaseUrl: string,
  sessionId?: string
): Promise<ReplayReport> {
  const base = targetBaseUrl.replace(/\/$/, '');
  const exchanges = store.listAll(sessionId);
  const entries: ReplayEntryResult[] = [];

  for (const ex of exchanges) {
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(ex.requestHeaders)) {
      if (k !== 'content-length' && k !== 'host' && !v.includes('[REDACTED')) {
        headers[k] = v;
      }
    }

    const t0 = Date.now();
    const res = await fetch(`${base}${ex.path}`, {
      method: ex.method,
      headers,
      body: ex.method === 'GET' || ex.method === 'HEAD' ? undefined : ex.requestBody,
    });
    const actualBody = await res.text();
    const replayDurationMs = Date.now() - t0;

    const statusMatched = res.status === ex.responseStatus;
    const expSig = jsonKeysSignature(ex.responseBody);
    const actSig = jsonKeysSignature(actualBody);
    const bodyShapeMatched = expSig === null || actSig === expSig;

    let diffNote: string | undefined;
    if (!statusMatched) {
      diffNote = `Status changed: expected ${ex.responseStatus}, got ${res.status}`;
    } else if (!bodyShapeMatched) {
      diffNote = `JSON response shape drifted: expected keys [${expSig}], got [${actSig ?? 'non-json'}]`;
    }

    entries.push({
      exchangeId: ex.id,
      method: ex.method,
      path: ex.path,
      expectedStatus: ex.responseStatus,
      actualStatus: res.status,
      statusMatched,
      bodyShapeMatched,
      recordedDurationMs: ex.durationMs,
      replayDurationMs,
      diffNote,
    });
  }

  const passedCount = entries.filter((e) => e.statusMatched && e.bodyShapeMatched).length;

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    dbPath: store.dbPath,
    targetBaseUrl: base,
    replayedAtUtc: new Date().toISOString(),
    totalReplayed: entries.length,
    passedCount,
    regressionCount: entries.length - passedCount,
    entries,
  };
}
