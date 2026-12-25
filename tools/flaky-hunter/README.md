# FlakyHunter (`@toolforge/flaky-hunter`)

A **Node.js + Playwright** flaky test hunter that detects non-deterministic test failures across repeated runs or Playwright JSON reports, builds pass/fail heatmaps, computes flakiness scores & duration jitter, and exports quarantine manifests for CI.

## Usage

```bash
# Run live headless Playwright flaky-test detection demo (stable vs timing-race vs broken)
npm run demo:flaky-hunter

# Repeat any test command N times and fail CI if flakiness appears
npm run flaky-hunter -- run --cmd "npm test" --runs 5 --html ./reports/flaky.html --quarantine ./quarantine.json --fail-on-flaky

# Analyze Playwright --reporter=json output files
npm run flaky-hunter -- parse ./pw-run-1.json ./pw-run-2.json --html ./reports/flaky.html
```
