import type { ParsedWorkflow, WorkflowFileReport, WorkflowFinding } from './types.js';

const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|comment\.body|commits\[.*\]\.message|head_commit\.message|discussion\.body)\s*\}\}/i;

const COMMIT_SHA_RE = /@[0-9a-f]{40}$/i;
const MUTABLE_REF_RE = /@(main|master|latest|HEAD|dev)$/i;
const SECRET_LEAK_RE = /(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})/;

export function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

export function analyzeWorkflow(wf: ParsedWorkflow): WorkflowFileReport {
  const findings: WorkflowFinding[] = [];
  const file = wf.filePath;

  const push = (f: Omit<WorkflowFinding, 'file'>) => findings.push({ ...f, file });

  // 1. Top-level permissions (least privilege)
  if (!wf.hasTopLevelPermissions) {
    const allJobsDeclarePerms = wf.jobs.length > 0 && wf.jobs.every((j) => j.permissions !== undefined);
    if (!allJobsDeclarePerms) {
      push({
        ruleId: 'SEC-001',
        category: 'security',
        severity: 'high',
        line: 1,
        title: 'Missing explicit `permissions:` block',
        detail: 'Workflow inherits default GITHUB_TOKEN permissions instead of least-privilege `contents: read`.',
        suggestion: 'Add `permissions:\\n  contents: read` at the top level and grant write scopes only per job.',
        scoreImpact: 12,
      });
    }
  } else if (wf.topLevelPermissions && /write-all/i.test(wf.topLevelPermissions)) {
    push({
      ruleId: 'SEC-002',
      category: 'security',
      severity: 'critical',
      line: 1,
      title: 'Overly broad `permissions: write-all`',
      detail: 'Granting `write-all` to GITHUB_TOKEN allows any compromised step to tamper with releases, packages, and code.',
      suggestion: 'Replace `write-all` with minimal per-job permissions (e.g. `contents: read`).',
      scoreImpact: 20,
    });
  }

  // 2. Concurrency group for PR/push workflows
  const hasPrOrPush = wf.triggers.includes('pull_request') || wf.triggers.includes('push');
  if (hasPrOrPush && !wf.hasConcurrency) {
    push({
      ruleId: 'PERF-001',
      category: 'performance',
      severity: 'medium',
      line: 1,
      title: 'Missing `concurrency:` group with cancel-in-progress',
      detail: 'Rapid pushes to the same PR/branch waste runner minutes running stale jobs concurrently.',
      suggestion: 'Add `concurrency: { group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true }`.',
      scoreImpact: 8,
    });
  } else if (wf.hasConcurrency && !wf.cancelInProgress && wf.triggers.includes('pull_request')) {
    push({
      ruleId: 'PERF-002',
      category: 'performance',
      severity: 'low',
      line: 1,
      title: '`concurrency:` lacks `cancel-in-progress: true`',
      detail: 'Stale PR runs queue up instead of cancelling automatically on new commits.',
      suggestion: 'Enable `cancel-in-progress: true` for PR workflows (keep false for prod deployments).',
      scoreImpact: 3,
    });
  }

  // 3. pull_request_target hazard
  const usesPrTarget = wf.triggers.includes('pull_request_target');

  let totalSteps = 0;
  for (const job of wf.jobs) {
    totalSteps += job.steps.length;

    // 4. Job timeout-minutes
    if (job.timeoutMinutes === undefined) {
      push({
        ruleId: 'REL-001',
        category: 'reliability',
        severity: 'medium',
        jobId: job.id,
        line: job.line,
        title: `Job '${job.id}' has no timeout-minutes`,
        detail: 'Hung jobs default to 360 minutes (6 hours), burning CI quota before failing.',
        suggestion: 'Add `timeout-minutes: 15` (or an appropriate ceiling) to every job.',
        scoreImpact: 6,
      });
    }

    // 5. Deprecated runner image
    if (job.runsOn && /(ubuntu-18\.04|ubuntu-20\.04|macos-11|macos-12|windows-2019)/i.test(job.runsOn)) {
      push({
        ruleId: 'REL-002',
        category: 'reliability',
        severity: 'high',
        jobId: job.id,
        line: job.line,
        title: `Deprecated runner image '${job.runsOn}'`,
        detail: 'Deprecated GitHub-hosted runner images are retired or slower than current LTS runners.',
        suggestion: 'Upgrade `runs-on` to `ubuntu-latest` / `ubuntu-24.04` / `windows-latest`.',
        scoreImpact: 10,
      });
    }

    for (const step of job.steps) {
      // 6. Action pinning & deprecation checks
      if (step.uses) {
        if (MUTABLE_REF_RE.test(step.uses)) {
          push({
            ruleId: 'SEC-003',
            category: 'security',
            severity: 'high',
            jobId: job.id,
            line: step.line,
            title: `Mutable branch ref in '${step.uses}'`,
            detail: 'Referencing `@main`/`@master`/`@latest` allows silent upstream breaking changes or supply-chain compromise.',
            suggestion: 'Pin actions to an immutable 40-char commit SHA (e.g. `actions/checkout@<sha> # v4`).',
            scoreImpact: 12,
          });
        } else if (!step.uses.startsWith('./') && !step.uses.startsWith('actions/') && !COMMIT_SHA_RE.test(step.uses)) {
          push({
            ruleId: 'SEC-004',
            category: 'security',
            severity: 'low',
            jobId: job.id,
            line: step.line,
            title: `Third-party action '${step.uses}' not pinned to commit SHA`,
            detail: 'Mutable version tags on third-party actions can be retargeted.',
            suggestion: 'Pin third-party actions to a full commit SHA with a version comment.',
            scoreImpact: 4,
          });
        }

        // Deprecated action versions
        if (/^actions\/(checkout|setup-node|setup-python|upload-artifact|download-artifact)@v[123]\b/i.test(step.uses)) {
          push({
            ruleId: 'REL-003',
            category: 'reliability',
            severity: 'medium',
            jobId: job.id,
            line: step.line,
            title: `Outdated action version '${step.uses}'`,
            detail: 'Legacy Node 16 / v1-v3 GitHub Actions are deprecated or slower.',
            suggestion: 'Upgrade to `@v4` (or latest pinned SHA).',
            scoreImpact: 6,
          });
        }

        // Missing dependency cache on setup-node / setup-python / setup-go
        if (/^actions\/setup-(node|python|go)@/i.test(step.uses)) {
          const hasCache = Boolean(step.with && step.with['cache']);
          if (!hasCache) {
            push({
              ruleId: 'PERF-003',
              category: 'performance',
              severity: 'medium',
              jobId: job.id,
              line: step.line,
              title: `Missing built-in cache on '${step.uses}'`,
              detail: 'Re-downloading dependencies on every CI run significantly increases build time.',
              suggestion: 'Enable built-in caching (e.g. `cache: npm`, `cache: pip`, or `cache: true` for setup-go).',
              scoreImpact: 7,
            });
          }
        }

        // pull_request_target + checkout of untrusted PR head
        if (usesPrTarget && /^actions\/checkout@/i.test(step.uses)) {
          const ref = step.with?.['ref'] ?? '';
          if (/pull_request\.head/i.test(ref)) {
            push({
              ruleId: 'SEC-005',
              category: 'security',
              severity: 'critical',
              jobId: job.id,
              line: step.line,
              title: 'Critical `pull_request_target` + untrusted PR head checkout',
              detail: 'Checking out fork PR code inside `pull_request_target` executes attacker code with write tokens and repository secrets.',
              suggestion: 'Use `pull_request` instead, or never execute untrusted code inside `pull_request_target`.',
              scoreImpact: 25,
            });
          }
        }
      }

      // 7. Shell script checks
      if (step.run) {
        if (UNTRUSTED_EXPR_RE.test(step.run)) {
          push({
            ruleId: 'SEC-006',
            category: 'security',
            severity: 'critical',
            jobId: job.id,
            line: step.line,
            title: 'GitHub Actions expression injection in `run:`',
            detail: 'Directly interpolating untrusted PR/issue metadata into a shell script allows arbitrary command injection.',
            suggestion: 'Pass untrusted `${{ github.event... }}` values via step `env:` variables and quote `"$VAR"` in shell.',
            scoreImpact: 22,
          });
        }

        if (/::set-output\s+name=/i.test(step.run) || /::save-state\s+name=/i.test(step.run)) {
          push({
            ruleId: 'REL-004',
            category: 'reliability',
            severity: 'medium',
            jobId: job.id,
            line: step.line,
            title: 'Removed `::set-output` / `::save-state` command',
            detail: 'Legacy workflow commands fail on modern GitHub Actions runners.',
            suggestion: 'Write outputs via `echo "key=value" >> "$GITHUB_OUTPUT"`.',
            scoreImpact: 8,
          });
        }

        if (/\bnpm\s+install\b/.test(step.run) && !/\bnpm\s+ci\b/.test(step.run)) {
          push({
            ruleId: 'PERF-004',
            category: 'performance',
            severity: 'low',
            jobId: job.id,
            line: step.line,
            title: 'Using `npm install` instead of `npm ci`',
            detail: '`npm ci` is faster and strictly respects `package-lock.json` for reproducible CI builds.',
            suggestion: 'Replace `npm install` with `npm ci` in CI jobs.',
            scoreImpact: 3,
          });
        }

        if (SECRET_LEAK_RE.test(step.run)) {
          push({
            ruleId: 'SEC-007',
            category: 'security',
            severity: 'critical',
            jobId: job.id,
            line: step.line,
            title: 'Potential hardcoded secret in workflow script',
            detail: 'Detected token pattern resembling a GitHub/OpenAI/AWS credential in `run:`.',
            suggestion: 'Revoke the exposed credential immediately and move it to `${{ secrets.* }}`.',
            scoreImpact: 25,
          });
        }
      }
    }
  }

  let score = 100;
  for (const f of findings) score -= f.scoreImpact;
  score = Math.max(0, Math.min(100, score));

  const perfIssues = findings.filter((f) => f.category === 'performance').length;
  const estimatedTimeSavingsHint =
    perfIssues === 0
      ? 'Caching & concurrency look healthy.'
      : `Addressing ${perfIssues} performance issue(s) can typically cut CI runtime & runner minutes by 25–55%.`;

  return {
    filePath: wf.filePath,
    workflowName: wf.name,
    triggers: wf.triggers,
    jobCount: wf.jobs.length,
    stepCount: totalSteps,
    score,
    grade: scoreToGrade(score),
    findings,
    estimatedTimeSavingsHint,
  };
}
