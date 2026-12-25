import assert from 'node:assert/strict';
import test from 'node:test';
import { renderHtmlReport, runAuthFlowAudit, startAuthDemoServers } from '../dist/index.js';

test('AuthFlow Tester scores hardened auth 100 and catches fixation, RBAC & logout replay in flawed auth', async () => {
  const srv = await startAuthDemoServers();
  try {
    const base = {
      loginPath: '/login',
      protectedPath: '/profile',
      adminPath: '/admin',
      logoutPath: '/logout',
      sessionCookieName: 'sid',
      credentials: { username: 'alice', password: 'Password123!' },
    };

    const hardened = await runAuthFlowAudit({ ...base, baseUrl: srv.hardenedBaseUrl });
    const flawed = await runAuthFlowAudit({ ...base, baseUrl: srv.flawedBaseUrl });

    assert.equal(hardened.score, 100);
    assert.ok(hardened.checks.every((c) => c.passed));

    assert.ok(flawed.score <= 30, `Expected flawed score <= 30, got ${flawed.score}`);
    const failedIds = new Set(flawed.checks.filter((c) => !c.passed).map((c) => c.ruleId));
    assert.ok(failedIds.has('AUTH-003')); // weak cookie flags
    assert.ok(failedIds.has('AUTH-004')); // session fixation
    assert.ok(failedIds.has('AUTH-005')); // broken RBAC
    assert.ok(failedIds.has('AUTH-006')); // logout replay

    assert.ok(renderHtmlReport(flawed).includes('AuthFlow Security Audit'));
  } finally {
    await srv.close();
  }
});
