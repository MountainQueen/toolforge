# ConfigDiff (`@toolforge/config-diff`)

Zero-dependency **Python 3.11+ CLI** comparator and drift auditor for `dev`, `staging`, and `production` configuration files (`.env`, `.json`, `.yaml`/`.yml`, `.toml`, `.ini`).

## What It Catches

- **Missing Keys (`CD-001`)**: Keys present in dev/staging but missing in production (prevents runtime crashes on deploy).
- **Type Mismatches (`CD-002`)**: Scalar type drift (e.g. `int` in dev vs `str` in prod).
- **Production Debug Enabled (`CD-003`)**: `DEBUG=true` in production configs.
- **Localhost Endpoints in Staging/Prod (`CD-004`)**: `localhost` / `127.0.0.1` / `0.0.0.0` leaking into non-dev configs.
- **Weak/Placeholder Secrets (`CD-005`)** & **Dev↔Prod Secret Reuse (`CD-006`)**: Automatically detects identical credentials shared between dev and production, while masking secrets in all reports by default.

## Usage

```bash
# Built-in dev/staging/prod drift demo
npm run demo:config-diff

# Compare real environment files with HTML report and CI gate
PYTHONPATH=tools/config-diff/src python3 -m config_diff \
  --env dev=.env.dev --env staging=.env.staging --env prod=.env.prod \
  --html ./reports/config-diff.html --fail-on-critical
```
