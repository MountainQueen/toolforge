import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';
import type { AuthAuditReport, AuthCheckResult, AuthFlowConfig } from './types.js';

export const TOOL_NAME = '@toolforge/authflow-tester';
export const TOOL_VERSION = '1.0.0';

function findChromium(): string {
  try {
    const pw = chromium.executablePath();
    if (pw && fs.existsSync(pw)) return pw;
  } catch { /* fallback */ }
  for (const c of [
    process.env.CHROME_PATH || '',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
  ].filter(Boolean)) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error('No Chromium executable found.');
}

function joinUrl(base: string, p: string): string {
  return `${base.replace(/\/$/, '')}/${p.replace(/^\//, '')}`;
}

function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

export async function runAuthFlowAudit(cfg: AuthFlowConfig): Promise<AuthAuditReport> {
  const start = Date.now();
  const xdgTmp = path.join(os.tmpdir(), 'authflow-tester-xdg');
  fs.mkdirSync(xdgTmp, { recursive: true });

  const browser = await chromium.launch({
    executablePath: findChromium(),
    headless: cfg.headless ?? true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-crash-reporter'],
    env: { ...process.env, XDG_CONFIG_HOME: xdgTmp, XDG_CACHE_HOME: xdgTmp },
  });

  const checks: AuthCheckResult[] = [];
  const isHttps = cfg.baseUrl.startsWith('https://');

  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();

    // 1. Unauthenticated protected route check
    const unauthResp = await page.goto(joinUrl(cfg.baseUrl, cfg.protectedPath), { waitUntil: 'domcontentloaded' });
    const unauthStatus = unauthResp?.status() ?? 0;
    const redirectedToLogin = page.url().includes(cfg.loginPath);
    const blockedUnauth = unauthStatus === 401 || unauthStatus === 403 || redirectedToLogin;
    checks.push({
      ruleId: 'AUTH-001',
      title: 'Protected route rejects unauthenticated access',
      severity: 'critical',
      passed: blockedUnauth,
      detail: blockedUnauth
        ? `Unauthenticated request blocked (HTTP ${unauthStatus}${redirectedToLogin ? ', redirected to login' : ''}).`
        : `Protected endpoint returned HTTP ${unauthStatus} without authentication!`,
      recommendation: blockedUnauth ? undefined : 'Enforce authentication middleware on all protected routes (return 401 or redirect to login).',
      scoreImpact: 25,
    });

    // 2. Visit login page & capture pre-login session cookie
    await page.goto(joinUrl(cfg.baseUrl, cfg.loginPath), { waitUntil: 'domcontentloaded' });
    const preCookies = await context.cookies();
    const preSession = preCookies.find((c) => c.name === cfg.sessionCookieName)?.value;

    // Perform login
    const userSel = cfg.usernameField ?? 'input[name="username"]';
    const passSel = cfg.passwordField ?? 'input[name="password"]';
    const submitSel = cfg.submitSelector ?? 'button[type="submit"]';
    await page.fill(userSel, cfg.credentials.username);
    await page.fill(passSel, cfg.credentials.password);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {}),
      page.click(submitSel),
    ]);

    const postCookies = await context.cookies();
    const postSessionCookie = postCookies.find((c) => c.name === cfg.sessionCookieName);
    const profResp = await page.goto(joinUrl(cfg.baseUrl, cfg.protectedPath), { waitUntil: 'domcontentloaded' });
    const loginSucceeded = Boolean(postSessionCookie?.value) && (profResp?.status() ?? 0) === 200;

    checks.push({
      ruleId: 'AUTH-002',
      title: 'Login establishes valid authenticated session',
      severity: 'high',
      passed: loginSucceeded,
      detail: loginSucceeded
        ? `Authenticated successfully and accessed ${cfg.protectedPath} (HTTP 200).`
        : `Login flow failed or session cookie '${cfg.sessionCookieName}' not set.`,
      recommendation: loginSucceeded ? undefined : 'Verify login form submission and session issuance.',
      scoreImpact: 20,
    });

    // 3. Session cookie hardening (HttpOnly, SameSite, Secure on HTTPS)
    const cookieIssues: string[] = [];
    if (postSessionCookie) {
      if (!postSessionCookie.httpOnly) cookieIssues.push('missing HttpOnly');
      if (isHttps && !postSessionCookie.secure) cookieIssues.push('missing Secure on HTTPS');
      if (postSessionCookie.sameSite === 'None') cookieIssues.push('SameSite=None');
    } else {
      cookieIssues.push('session cookie not found');
    }
    checks.push({
      ruleId: 'AUTH-003',
      title: 'Session cookie security flags hardened',
      severity: 'high',
      passed: cookieIssues.length === 0,
      detail:
        cookieIssues.length === 0
          ? `Cookie '${cfg.sessionCookieName}' has HttpOnly=true, SameSite=${postSessionCookie?.sameSite}.`
          : `Cookie '${cfg.sessionCookieName}' issues: ${cookieIssues.join(', ')}.`,
      recommendation: cookieIssues.length === 0 ? undefined : 'Set `HttpOnly; Secure; SameSite=Strict` (or `Lax`) on session cookies.',
      scoreImpact: 15,
    });

    // 4. Session fixation protection (session ID rotated upon login)
    const rotated = Boolean(postSessionCookie?.value) && (!preSession || preSession !== postSessionCookie?.value);
    checks.push({
      ruleId: 'AUTH-004',
      title: 'Session ID rotates upon login (prevents session fixation)',
      severity: 'high',
      passed: rotated,
      detail: rotated
        ? 'Pre-login session identifier was regenerated on authentication.'
        : 'Session cookie value did NOT change after login (session fixation risk!).',
      recommendation: rotated ? undefined : 'Always regenerate the session identifier immediately after successful authentication.',
      scoreImpact: 20,
    });

    // 5. RBAC vertical privilege boundary check
    if (cfg.adminPath) {
      const adminResp = await page.goto(joinUrl(cfg.baseUrl, cfg.adminPath), { waitUntil: 'domcontentloaded' });
      const adminStatus = adminResp?.status() ?? 0;
      const rbacEnforced = adminStatus === 403 || adminStatus === 401;
      checks.push({
        ruleId: 'AUTH-005',
        title: 'RBAC blocks standard user from admin endpoint',
        severity: 'critical',
        passed: rbacEnforced,
        detail: rbacEnforced
          ? `Standard user denied on ${cfg.adminPath} (HTTP ${adminStatus}).`
          : `Broken access control: standard user accessed ${cfg.adminPath} with HTTP ${adminStatus}!`,
        recommendation: rbacEnforced ? undefined : 'Verify user role/claims server-side on every privileged route and return HTTP 403.',
        scoreImpact: 25,
      });
    }

    // 6. Server-side logout invalidation (replay old cookie in a fresh context)
    const savedCookie = postSessionCookie ? { ...postSessionCookie } : undefined;
    await page.goto(joinUrl(cfg.baseUrl, cfg.logoutPath), { waitUntil: 'domcontentloaded' });

    let invalidated = false;
    if (savedCookie) {
      const replayCtx = await browser.newContext({ ignoreHTTPSErrors: true });
      await replayCtx.addCookies([savedCookie]);
      const replayPage = await replayCtx.newPage();
      const replayResp = await replayPage.goto(joinUrl(cfg.baseUrl, cfg.protectedPath), { waitUntil: 'domcontentloaded' });
      const replayStatus = replayResp?.status() ?? 0;
      invalidated = replayStatus === 401 || replayStatus === 403 || replayPage.url().includes(cfg.loginPath);
      await replayCtx.close();
    }

    checks.push({
      ruleId: 'AUTH-006',
      title: 'Logout invalidates session server-side (blocks cookie replay)',
      severity: 'critical',
      passed: invalidated,
      detail: invalidated
        ? 'Replaying the pre-logout session cookie was rejected by the server.'
        : 'Pre-logout session cookie STILL granted access after logout (client-only logout bug!).',
      recommendation: invalidated ? undefined : 'Revoke session records or token JTI on the server upon logout.',
      scoreImpact: 25,
    });

    await context.close();
  } finally {
    await browser.close().catch(() => {});
  }

  let score = 100;
  for (const ch of checks) {
    if (!ch.passed) score -= ch.scoreImpact;
  }
  score = Math.max(0, score);

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    targetUrl: cfg.baseUrl,
    scannedAtUtc: new Date().toISOString(),
    durationMs: Date.now() - start,
    score,
    grade: scoreToGrade(score),
    checks,
  };
}
