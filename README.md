# ToolForge

An open-source monorepo of practical developer, testing, and reliability tools — with a unified, fast build system and zero-friction CLI experience.

## Tools

| Tool | Stack | Description | Docs |
| :--- | :--- | :--- | :--- |
| **[OfflineFirst Tester](./tools/offline-first-tester)** | Node.js, TypeScript, Playwright | Simulates internet outages, packet loss, slow DNS, and unstable connections to audit how well web apps survive bad networks. | [README](./tools/offline-first-tester/README.md) |
| **[DLL Detective](./tools/dll-detective)** | C#, .NET 8, WinAPI | Reveals which DLLs a program loads, traces where they came from, checks digital signatures (`WinVerifyTrust` / Authenticode), and flags missing dependencies & side-loading risks. | [README](./tools/dll-detective/README.md) |
| **[RegistryTime](./tools/registry-time)** | C#, .NET 8, WinForms | Captures Windows Registry snapshots before & after software installs, diffs added/removed/modified keys & values, alerts on autostart persistence, and exports rollback `.reg` scripts. | [README](./tools/registry-time/README.md) |
| **[CrashLens](./tools/crash-lens)** | C#, .NET 8 | Collects post-mortem crash diagnostic bundles: exception chains, annotated call stacks, OS event logs, secret-redacted app logs, and system specs (`.zip` / HTML / JSON / Markdown). | [README](./tools/crash-lens/README.md) |
| **[StartupMap](./tools/startup-map)** | C#, .NET 8, WPF | Visualizes Windows startup mechanisms (Scheduled Tasks, Auto-Start Services, Startup folders, Registry Run keys), tracks changes since last run, and flags suspicious persistence entries. | [README](./tools/startup-map/README.md) |
| **[HeaderHawk](./tools/header-hawk)** | Go 1.22+, CLI | Audits HTTP security headers, CSP directives, active CORS reflection, cookie flags, and TLS/certificates with 0–100 scoring and fix recommendations. | [README](./tools/header-hawk/README.md) |
| **[PortGuardian](./tools/port-guardian)** | Rust, Tauri v2 | Monitors open listening ports, owning processes, active TCP/UDP connections, public exposure risks, and real-time port diffs (Desktop GUI + CLI). | [README](./tools/port-guardian/README.md) |
| **[WorkflowDoctor](./tools/workflow-doctor)** | TypeScript, YAML | Audits and optimizes GitHub Actions workflows for security (permissions, pinning, injection), caching, concurrency, timeouts, and deprecated actions. | [README](./tools/workflow-doctor/README.md) |
| **[DockerSlim](./tools/docker-slim)** | Go 1.22+, Docker | Analyzes Dockerfiles, live Docker images, and `docker save` `.tar` archives for layer bloat, wasted/overwritten bytes, cache-busting, and container security. | [README](./tools/docker-slim/README.md) |
| **[ConfigDiff](./tools/config-diff)** | Python 3.11+, CLI | Compares `dev`, `staging`, and `prod` configs (`.env`, JSON, YAML, TOML, INI) to catch drift, missing prod keys, type mismatches, and leaked/reused secrets. | [README](./tools/config-diff/README.md) |
| **[FlakyHunter](./tools/flaky-hunter)** | Node.js, Playwright | Hunts flaky automated tests via repeated runs or Playwright JSON reports, builds pass/fail heatmaps, and exports CI quarantine manifests. | [README](./tools/flaky-hunter/README.md) |
| **[RepoStarter](./tools/repo-starter)** | TypeScript, CLI | Scaffolds production-ready open-source repos (`node-ts`, `go-cli`, `python-cli`, `dotnet-cli`, `rust-cli`) with hardened CI/CD, tests, LICENSE, and Dockerfiles. | [README](./tools/repo-starter/README.md) |
| **[DependencyRadar](./tools/dependency-radar)** | Python 3.11+, GitHub API | Scans multi-ecosystem manifests (`npm`, `pip`, `go`, `nuget`, `rust`), queries the GitHub Advisory Database API, flags typosquatting, and exports SARIF/HTML/JSON. | [README](./tools/dependency-radar/README.md) |
| **[SandboxWatch](./tools/sandbox-watch)** | C#, .NET 8, ETW | Monitors process launches, filesystem mutations, dropped executables, and Windows ETW telemetry inside a sandbox with behavioral IOC risk scoring. | [README](./tools/sandbox-watch/README.md) |
| **[AuthFlow Tester](./tools/authflow-tester)** | Node.js, Playwright | Defensive auditor for login flows, session cookie flags, session-ID rotation, server-side logout invalidation, and RBAC privilege boundaries. | [README](./tools/authflow-tester/README.md) |
| **[LogSanitizer](./tools/log-sanitizer)** | Rust, Regex | High-speed scanner & redactor for secrets (AWS, GitHub, JWT, DB URIs, Bearer) and PII (emails, Luhn-verified cards, SSNs, IPs) in logs and streams. | [README](./tools/log-sanitizer/README.md) |
| **[NetChaos](./tools/net-chaos)** | Go 1.22+, Tauri v2 | Programmable HTTP/TCP network chaos proxy simulating latency, jitter, packet loss, bandwidth throttling, and blackouts (CLI + Tauri control panel). | [README](./tools/net-chaos/README.md) |
| **[TimeShift](./tools/time-shift)** | Python 3.11+, Docker | Runs test suites under shifted system clocks (Leap Day, Y2K38, DST transitions, month-end) via Docker `libfaketime` or local clock-injection hooks. | [README](./tools/time-shift/README.md) |
| **[API Flight Recorder](./tools/api-flight-recorder)** | Node.js 22, SQLite | Records live HTTP API traffic into native `node:sqlite`, redacts secrets & PII on the fly, and replays captured sessions to detect regressions & schema drift. | [README](./tools/api-flight-recorder/README.md) |
| **[BuildCarbon](./tools/build-carbon)** | Go 1.22+, GitHub Actions | Estimates energy (Wh/kWh) and CO2e carbon footprint of GitHub Actions workflows & historical CI runs, with Green CI optimization recommendations. | [README](./tools/build-carbon/README.md) |
| **[BinaryCompare](./tools/binary-compare)** | Rust, Tauri v2 | Structural comparator for Windows PE (`.exe`/`.dll`) and Linux ELF executables — diffs sections, size deltas, Shannon entropy (packing), entry points, and strings. | [README](./tools/binary-compare/README.md) |

> More tools are added inside `tools/` as independent workspace packages sharing one convenient root build.

## Quick Start

```bash
git clone https://github.com/MountainQueen/toolforge.git
cd toolforge

# Install all workspace dependencies
npm install

# Build every tool in the monorepo
npm run build

# Run all tests
npm test
```

## Running Tools

### OfflineFirst Tester

```bash
# Run built-in interactive demo (spins up a local web app and runs all chaos scenarios)
npm run demo:offline-tester

# Audit any live or local URL
npm run offline-tester -- --url https://example.com --html ./reports/report.html

# CI quality gate (fails with exit code 1 if resilience score < 70)
npm run offline-tester -- --url http://localhost:3000 --fail-under 70 --json ./reports/report.json
```

### DLL Detective

```bash
# Run built-in synthetic PE demo (shows missing DLLs, x86/x64 mismatch, side-loading risks)
npm run demo:dll-detective

# Inspect any Windows executable or DLL
npm run dll-detective -- /path/to/app.exe --html ./reports/dll-report.html

# Cross-compile single-file Windows x64 .exe (dist/win-x64/dll-detective.exe)
npm run build:dll-detective:win
```

### RegistryTime

```bash
# Build single-file Windows x64 WinForms app (dist/win-x64/RegistryTime.exe)
npm run build:registry-time:win

# Run unit & diff engine tests
npm test --workspace=@toolforge/registry-time
```

### CrashLens

```bash
# Run built-in multi-layer crash demo
npm run demo:crash-lens

# Watch any command and auto-capture a .zip crash bundle on failure
npm run crash-lens -- watch --app MyApp --zip ./reports/crash.zip -- dotnet ./MyApp.dll

# Cross-compile single-file Windows x64 .exe (dist/win-x64/crash-lens.exe)
npm run build:crash-lens:win
```

### StartupMap

```bash
# Build single-file Windows x64 WPF desktop app (dist/win-x64/StartupMap.exe)
npm run build:startup-map:win

# Run unit & diff tests
npm test --workspace=@toolforge/startup-map
```

### HeaderHawk

```bash
# Run built-in HTTPS demo (Hardened A+ vs Misconfigured site)
npm run demo:header-hawk

# Audit your site with HTML + Markdown reports
npm run header-hawk -- --html ./reports/headers.html https://yourdomain.com

# Cross-compile static Windows x64 binary (dist/win-x64/header-hawk.exe)
npm run build:header-hawk:win
```

### PortGuardian

```bash
# Scan currently open ports, owning processes & exposure risks
npm run scan:port-guardian

# Run demo posture report with exposed DB alerts & port diff
npm run demo:port-guardian

# Build Tauri v2 desktop app (requires WebView2 on Windows or WebKit2GTK 4.1 on Linux)
npm run tauri:build --workspace=@toolforge/port-guardian
```

### DevOps & GitHub Automation Suite

```bash
# WorkflowDoctor — audit GitHub Actions workflows
npm run demo:workflow-doctor

# DockerSlim — analyze Dockerfiles & image .tar layers
npm run demo:docker-slim

# ConfigDiff — compare dev / staging / prod configs with secret masking
npm run demo:config-diff

# FlakyHunter — hunt flaky Playwright & CLI tests with pass/fail heatmaps
npm run demo:flaky-hunter

# RepoStarter — scaffold production-ready repos with CI/CD & tests
npm run demo:repo-starter
```

### Cybersecurity Suite

```bash
# DependencyRadar — multi-ecosystem vulnerability & typosquatting radar
npm run demo:dependency-radar

# SandboxWatch — behavioral process/file/ETW sandbox monitor
npm run demo:sandbox-watch

# AuthFlow Tester — Playwright auth, session rotation & RBAC auditor
npm run demo:authflow-tester

# LogSanitizer — Rust/Regex secrets & PII redactor
npm run demo:log-sanitizer
```

### Testing & Experimental Suite

```bash
# NetChaos — Go network chaos proxy (latency, jitter, packet drop, blackout)
npm run demo:net-chaos

# TimeShift — Python / Docker libfaketime clock-skew test runner (Leap Day, Y2K38)
npm run demo:time-shift

# API Flight Recorder — Node.js 22 + native SQLite HTTP recorder, redactor & replay
npm run demo:api-flight-recorder

# BuildCarbon — GitHub Actions CI energy & CO2e carbon footprint estimator
npm run demo:build-carbon

# BinaryCompare — Rust/Tauri PE & ELF structural binary comparator
npm run demo:binary-compare
```

## Monorepo Scripts

| Command | Description |
| :--- | :--- |
| `npm run build` | Builds all tools (`tsc` types + bundled standalone CLIs) |
| `npm run typecheck` | Strict TypeScript type checking across all workspaces |
| `npm test` | Runs unit and end-to-end test suites across all tools |
| `npm run clean` | Removes all `dist/` directories |

## Adding a New Tool

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the workspace conventions and template structure.

## License

[MIT](./LICENSE)
