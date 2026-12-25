# OfflineFirst Tester (`@toolforge/offline-first-tester`)

A Playwright + Node.js network-chaos auditing tool that tests how well your web application survives bad networks:

- **Internet Outage (`outage`)**: Cuts connectivity mid-session, verifies UI stability & offline UX feedback, then restores network to verify self-healing recovery.
- **Packet Loss (`packet-loss`)**: Deterministically drops requests with connection resets & aborts (`--seed` reproducible) to test retries and partial failure handling.
- **Slow & Flaky DNS (`slow-dns`)**: Injects heavy per-host DNS resolution latency and occasional `ERR_NAME_NOT_RESOLVED` failures.
- **Unstable Connection (`unstable`)**: Combines CDP bandwidth throttling, latency jitter, random request timeouts, and online/offline connection flapping.
- **Offline Reload & Cache Audit (`offline-reload`)**: Reloads while offline and inspects Service Worker + Cache Storage readiness.

Produces a **0–100 Resilience Score**, actionable recommendations, rich CLI output, JSON reports, and self-contained dark-mode HTML reports with embedded screenshots.

## Quick Start

From the `toolforge` monorepo root:

```bash
npm install
npm run build

# Try the built-in local demo app (resilient vs fragile)
npm run demo:offline-tester
npm run offline-tester -- --demo --demo-mode compare

# Audit any URL and generate an HTML + JSON report
npm run offline-tester -- --url http://localhost:3000 --html ./reports/audit.html --json ./reports/audit.json
```

> **Chromium Detection:** OfflineFirst Tester automatically detects system-installed Chromium/Chrome (`/usr/bin/chromium`, `/usr/bin/google-chrome`, macOS/Windows Chrome) or Playwright's managed browser. If no browser is installed on your machine, run:
> ```bash
> npm run install-browser --workspace=@toolforge/offline-first-tester
> ```

## Profiles

| Profile | Description |
| :--- | :--- |
| `default` | Balanced poor-network conditions for daily CI runs |
| `subway-tunnel` | Frequent connection flapping, longer outages, 45% packet loss |
| `rural-dns` | 3.5s DNS stalls, 25% DNS failure rate, 2G bandwidth throttling |
| `chaos-extreme` | 60% packet loss, heavy jitter, timeouts, and aggressive flapping |

## CLI Reference

```bash
offline-first-tester --url <URL> [options]
```

| Flag | Description |
| :--- | :--- |
| `-u, --url <url>` | Target web application URL |
| `-s, --scenarios <list>` | `outage,packet-loss,slow-dns,unstable,offline-reload` or `all` |
| `-p, --profile <name>` | `default`, `subway-tunnel`, `rural-dns`, `chaos-extreme` |
| `-c, --config <path>` | Load options from a JSON config file |
| `--packet-loss <0..1>` | Override packet loss rate (e.g. `0.4`) |
| `--dns-delay <ms>` | Override simulated DNS delay in milliseconds |
| `--action-selector <css>` | Click a button/control during faults and recovery |
| `--seed <number>` | Deterministic PRNG seed for reproducible chaos in CI |
| `--html <path>` | Save standalone HTML report |
| `--json <path>` | Save JSON report |
| `--screenshots` | Embed screenshots taken during each fault |
| `--fail-under <0..100>` | Exit code `1` if overall score is below threshold |
| `--headed` | Run with visible browser window |
| `--browser-path <path>` | Explicit Chromium/Chrome binary path |
| `--demo` | Launch built-in demo server and audit it |
| `--demo-mode <mode>` | `resilient`, `fragile`, or `compare` |

## Programmatic API

```ts
import { runOfflineAudit, writeHtmlReport } from '@toolforge/offline-first-tester';

const report = await runOfflineAudit({
  url: 'http://localhost:3000',
  scenarios: ['outage', 'packet-loss', 'slow-dns', 'unstable', 'offline-reload'],
  profile: 'subway-tunnel',
  headless: true,
  timeoutMs: 15000,
  settleMs: 800,
  seed: 42,
  screenshots: true,
});

console.log(`Score: ${report.overallScore}/100 (Grade ${report.grade})`);
writeHtmlReport(report, './reports/offline-audit.html');
```
