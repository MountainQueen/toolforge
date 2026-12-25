import fs from 'node:fs';
import path from 'node:path';
import type { AuditReport } from '../types.js';

export function writeJsonReport(report: AuditReport, filePath: string): string {
  const absPath = path.resolve(filePath);
  fs.mkdirSync(path.dirname(absPath), { recursive: true });
  fs.writeFileSync(absPath, JSON.stringify(report, null, 2), 'utf8');
  return absPath;
}
