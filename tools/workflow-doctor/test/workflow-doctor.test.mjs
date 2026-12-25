import assert from 'node:assert/strict';
import test from 'node:test';
import { auditDemoWorkflows, renderHtmlReport } from '../dist/index.js';

test('WorkflowDoctor scores hardened workflow 100 and catches critical issues in legacy workflow', () => {
  const report = auditDemoWorkflows();
  assert.equal(report.totalWorkflows, 2);

  const healthy = report.workflows.find((w) => w.workflowName === 'Hardened CI');
  const legacy = report.workflows.find((w) => w.workflowName === 'Legacy Deploy Pipeline');

  assert.ok(healthy && legacy);
  assert.equal(healthy.score, 100);
  assert.equal(healthy.findings.length, 0);

  assert.ok(legacy.score < 30, `Expected legacy score < 30, got ${legacy.score}`);
  const ruleIds = new Set(legacy.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('SEC-002')); // write-all
  assert.ok(ruleIds.has('SEC-003')); // @main mutable ref
  assert.ok(ruleIds.has('SEC-005')); // pull_request_target + PR head checkout
  assert.ok(ruleIds.has('SEC-006')); // expression injection
  assert.ok(ruleIds.has('PERF-001')); // missing concurrency
  assert.ok(ruleIds.has('PERF-003')); // missing setup-node cache
  assert.ok(ruleIds.has('REL-001')); // missing timeout-minutes
  assert.ok(ruleIds.has('REL-004')); // ::set-output

  const html = renderHtmlReport(report);
  assert.ok(html.includes('WorkflowDoctor Audit Report'));
  assert.ok(html.includes('SEC-006'));
});
