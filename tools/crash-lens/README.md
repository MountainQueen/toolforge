# CrashLens (`@toolforge/crash-lens`)

A **C# / .NET 8** post-mortem crash diagnostic collector & library that captures everything needed to debug a crash: **full exception chains**, **annotated call stacks**, **OS event logs**, **secret-redacted application logs**, and **host system telemetry** — packaged into a portable **`.zip`**, **HTML**, **JSON**, or **GitHub-Issue-ready Markdown** report.

## Features

- **Process Crash Watcher (`crash-lens watch`)**: Wraps any process, streams stdout/stderr live, and if the process exits with a non-zero code, automatically parses the crash stack, collects system metrics + OS event logs, and writes a complete diagnostic bundle.
- **Drop-In Global .NET Hook (`CrashLens.Core`)**: Add `CrashCaptureHook.Install(...)` to any .NET app to automatically catch `AppDomain.UnhandledException` and `TaskScheduler.UnobservedTaskException`.
- **Deep Exception & Stack Analysis**:
  - Unwraps nested `InnerException` and `AggregateException` chains.
  - Highlights user code vs BCL/framework stack frames.
  - Generates a deterministic **Crash Fingerprint** (`SHA-256` short hash) to deduplicate recurring crashes.
  - Produces automated **Diagnostic Hints** (network/timeout, OOM, missing DLLs, permissions, low disk space).
- **Automatic Secret Redaction**: Scrubs `Bearer` tokens, JWTs, `password=`, `api_key=`, `ghp_`/`sk-`/`AKIA` tokens from stack messages and logs before saving bundles.
- **OS Event Logs & System Telemetry**:
  - Windows Application Event Log (`wevtutil`) / Linux `journalctl` errors & warnings.
  - OS, CPU cores, .NET runtime, working set / GC heap / Gen0-2 collections, threads, drive free space, loaded assemblies, and whitelisted safe env vars.
- **Portable Diagnostic Bundles**: Exports a single `.zip` containing `crash-report.json`, `crash-report.html`, `summary.md`, `events.txt`, and `logs/*.log`.

## Build & Run

Requires **.NET 8 SDK** (zero external runtime NuGet dependencies in Core/CLI!).

```bash
# From toolforge root
npm run build
npm test

# Run built-in multi-layer crash demo
npm run demo:crash-lens

# Build single-file Windows x64 executable (dist/win-x64/crash-lens.exe)
npm run build:crash-lens:win
```

## CLI Usage

```bash
# Simulate a realistic production crash & export HTML + ZIP bundle
crash-lens --demo --html ./reports/crash.html --zip ./reports/crash.zip

# Watch any app and auto-capture diagnostics on crash
crash-lens watch --app MyService --log-file ./app.log --zip ./reports/myservice-crash.zip -- dotnet ./MyService.dll

# Analyze an existing crash log and produce a GitHub-ready Markdown summary
crash-lens analyze ./logs/error.log --md ./reports/issue.md

# Collect current system + OS event logs + app log tails on demand
crash-lens collect --app DesktopApp --log-file ./desktop.log --zip ./reports/diag.zip
```

## Drop-In C# Library Usage

```csharp
using CrashLens.Core.Hooks;

CrashCaptureHook.Install(new CrashHookOptions(
    ApplicationName: "MyApp",
    OutputDirectory: "./crash-reports",
    LogFiles: ["./logs/app.log"],
    CollectOsEvents: true,
    CreateZipBundle: true
));
```
