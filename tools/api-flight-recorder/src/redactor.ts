const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
]);

const SENSITIVE_JSON_KEYS = /(password|passwd|secret|token|api[_-]?key|authorization|ssn|credit[_-]?card|card[_-]?number|email)/i;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

export function redactHeaders(headers: Record<string, string>): { headers: Record<string, string>; count: number } {
  const out: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (SENSITIVE_HEADERS.has(k.toLowerCase())) {
      out[k] = '[REDACTED_HEADER]';
      count++;
    } else {
      const cleaned = redactString(v);
      out[k] = cleaned.text;
      count += cleaned.count;
    }
  }
  return { headers: out, count };
}

export function redactString(text: string): { text: string; count: number } {
  if (!text) return { text, count: 0 };
  let count = 0;
  let out = text.replace(JWT_RE, () => {
    count++;
    return '[REDACTED_JWT]';
  });
  out = out.replace(EMAIL_RE, () => {
    count++;
    return '[REDACTED_EMAIL]';
  });
  return { text: out, count };
}

function redactJsonValue(val: unknown, counter: { n: number }): unknown {
  if (Array.isArray(val)) return val.map((item) => redactJsonValue(item, counter));
  if (val && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (SENSITIVE_JSON_KEYS.test(k) && typeof v === 'string' && v.length > 0) {
        counter.n++;
        out[k] = `[REDACTED:${k.toUpperCase()}]`;
      } else {
        out[k] = redactJsonValue(v, counter);
      }
    }
    return out;
  }
  if (typeof val === 'string') {
    const r = redactString(val);
    counter.n += r.count;
    return r.text;
  }
  return val;
}

export function redactBody(body: string): { body: string; count: number } {
  if (!body.trim()) return { body, count: 0 };
  try {
    const parsed = JSON.parse(body);
    const counter = { n: 0 };
    const cleaned = redactJsonValue(parsed, counter);
    return { body: JSON.stringify(cleaned), count: counter.n };
  } catch {
    const r = redactString(body);
    return { body: r.text, count: r.count };
  }
}
