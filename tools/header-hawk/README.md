# HeaderHawk (`@toolforge/header-hawk`)

A fast, zero-dependency **Go CLI** security auditor that inspects websites you own or manage for **HTTP security headers**, **Content-Security-Policy (CSP)**, **CORS misconfigurations**, **cookie security flags**, and **TLS/certificate health** — producing a **0–100 score (`A+`–`F`)** and copy-pasteable fix recommendations.

## What It Audits

- **HTTP Security Headers**: `Strict-Transport-Security` (HSTS `max-age` & `includeSubDomains`), `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` (COOP), and backend version leakage (`Server`, `X-Powered-By`, `X-AspNet-Version`).
- **CSP Deep Analysis**: Parses directives and flags Report-Only mode, `'unsafe-inline'`, `'unsafe-eval'`, `*`/`http:`/`data:` script sources, missing `object-src 'none'`, and missing `base-uri`.
- **Active CORS Probing**: Sends untrusted `Origin` and `Origin: null` probes to detect arbitrary origin reflection (especially critical with `Access-Control-Allow-Credentials: true`), `* + Credentials`, `null` origin allowance, and missing `Vary: Origin`.
- **Cookie Security Flags**: Checks `Secure`, `HttpOnly`, `SameSite`, `__Host-` / `__Secure-` prefix compliance, and sensitive session cookie names.
- **TLS & Certificates**: Checks negotiated TLS version (flags TLS 1.0/1.1, rewards TLS 1.3), cipher suite strength (flags RC4/3DES/CBC), certificate validity, issuer, SANs, and days remaining before expiry.

## Build & Run

Requires **Go 1.22+** (zero external modules!).

```bash
# From toolforge root
npm run build
npm test

# Run built-in HTTPS demo (audits both a hardened A+ site and a misconfigured site)
npm run demo:header-hawk

# Build static Windows x64 binary (dist/win-x64/header-hawk.exe)
npm run build:header-hawk:win
```

Or directly with `go`:

```bash
cd tools/header-hawk
go build -o dist/header-hawk ./cmd/header-hawk
go test -v ./...
```

## CLI Usage

```bash
# Audit one or multiple sites concurrently
./dist/header-hawk https://yourdomain.com https://api.yourdomain.com

# Generate HTML + JSON + Markdown reports
./dist/header-hawk --html ./reports/headers.html --json ./reports/headers.json --md ./reports/headers.md https://yourdomain.com

# CI quality gate (exit code 1 if score < 85)
./dist/header-hawk --fail-under 85 https://staging.yourdomain.com

# Local demo comparison (Hardened A+ vs Misconfigured site)
./dist/header-hawk --demo --html ./reports/demo.html
```
