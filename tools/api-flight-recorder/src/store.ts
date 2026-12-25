import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import type { RecordedExchange } from './types.js';

// Load Node 22 built-in node:sqlite dynamically so TypeScript compiles cleanly across @types/node versions
interface SqliteStatement {
  run(...params: unknown[]): { lastInsertRowid: number | bigint };
  all(...params: unknown[]): Record<string, unknown>[];
}
interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}
const require = createRequire(import.meta.url);
const { DatabaseSync } = require('node:sqlite') as { DatabaseSync: new (path: string) => SqliteDatabase };

export class FlightStore {
  private readonly db: SqliteDatabase;
  public readonly dbPath: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath === ':memory:' ? ':memory:' : path.resolve(dbPath);
    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS exchanges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        recorded_at_utc TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        request_headers TEXT NOT NULL,
        request_body TEXT NOT NULL,
        response_status INTEGER NOT NULL,
        response_headers TEXT NOT NULL,
        response_body TEXT NOT NULL,
        duration_ms INTEGER NOT NULL,
        redactions_count INTEGER NOT NULL DEFAULT 0
      );
    `);
  }

  insert(ex: Omit<RecordedExchange, 'id'>): number {
    const stmt = this.db.prepare(`
      INSERT INTO exchanges (
        session_id, recorded_at_utc, method, path, request_headers, request_body,
        response_status, response_headers, response_body, duration_ms, redactions_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(
      ex.sessionId,
      ex.recordedAtUtc,
      ex.method,
      ex.path,
      JSON.stringify(ex.requestHeaders),
      ex.requestBody,
      ex.responseStatus,
      JSON.stringify(ex.responseHeaders),
      ex.responseBody,
      ex.durationMs,
      ex.redactionsCount
    );
    return Number(info.lastInsertRowid);
  }

  listAll(sessionId?: string): RecordedExchange[] {
    const rows = sessionId
      ? this.db.prepare('SELECT * FROM exchanges WHERE session_id = ? ORDER BY id ASC').all(sessionId)
      : this.db.prepare('SELECT * FROM exchanges ORDER BY id ASC').all();

    return rows.map((r) => ({
      id: Number(r.id),
      sessionId: String(r.session_id),
      recordedAtUtc: String(r.recorded_at_utc),
      method: String(r.method),
      path: String(r.path),
      requestHeaders: JSON.parse(String(r.request_headers)) as Record<string, string>,
      requestBody: String(r.request_body),
      responseStatus: Number(r.response_status),
      responseHeaders: JSON.parse(String(r.response_headers)) as Record<string, string>,
      responseBody: String(r.response_body),
      durationMs: Number(r.duration_ms),
      redactionsCount: Number(r.redactions_count),
    }));
  }

  close(): void {
    this.db.close();
  }
}
