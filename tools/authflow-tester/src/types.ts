export type CheckSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface AuthFlowConfig {
  baseUrl: string;
  loginPath: string;
  registerPath?: string;
  protectedPath: string;
  adminPath?: string;
  logoutPath: string;
  sessionCookieName: string;
  usernameField?: string;
  passwordField?: string;
  submitSelector?: string;
  credentials: {
    username: string;
    password: string;
  };
  headless?: boolean;
}

export interface AuthCheckResult {
  ruleId: string;
  title: string;
  severity: CheckSeverity;
  passed: boolean;
  detail: string;
  recommendation?: string;
  scoreImpact: number;
}

export interface AuthAuditReport {
  tool: string;
  version: string;
  targetUrl: string;
  scannedAtUtc: string;
  durationMs: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  checks: AuthCheckResult[];
}
