# RegistryTime (`@toolforge/registry-time`)

A **C# / WinForms (.NET 8)** desktop application that captures snapshots of selected Windows Registry branches **before and after installing software**, reveals every added, removed, or modified key/value, flags autostart/persistence changes, and generates a ready-to-review **Rollback `.reg`** script.

## Features

- **Selective Branch Snapshots**: Built-in presets for high-signal installer targets (`HKCU`/`HKLM` `Run`, `Uninstall`, `Software`, `WOW6432Node`, `Services`) plus custom registry paths.
- **Non-Blocking Async Capture**: Uses `Microsoft.Win32.Registry` asynchronously with live key/value progress, `AccessDenied` resilience, and cancellation support so the WinForms UI stays responsive.
- **Full Before → After Diff**:
  - Color-coded WinForms `ListView` showing **Added Keys**, **Removed Keys**, **Added Values**, **Removed Values**, and **Modified Values** (both value data and type changes).
  - Live search & filtering (`All`, `Added`, `Removed`, `Modified`, `Persistence / Security Alerts`).
  - Side-by-side Old vs New Value Inspector pane.
- **Persistence & Security Watcher**: Automatically flags changes under `Run`, `RunOnce`, `Services`, `Image File Execution Options`, `Winlogon`, `AppInit_DLLs`, `Shell\Open\Command`, and `Uninstall`.
- **One-Click Rollback `.reg` Generator**: Creates a UTF-16 LE Windows Registry Editor Version 5.00 script that deletes added keys/values and restores deleted/modified values to their original state.
- **Snapshot Persistence & `.reg` Import**: Save/load `.rtsnap.json` snapshots or import standard `.reg` exports to compare offline.
- **Exports**: Interactive dark-mode HTML diff report, structured JSON report, and Rollback `.reg`.
- **Built-in Demo Mode**: Click **Load Demo Diff** inside the app (or run with `--demo --html diff.html --rollback undo.reg`) to test the full diff & rollback experience immediately.

## Build & Run

Requires **.NET 8 SDK** (supports cross-building the Windows WinForms `.exe` from Linux/macOS via `EnableWindowsTargeting`).

```bash
# From toolforge root
npm run build
npm test

# Build single-file Windows x64 GUI executable (dist/win-x64/RegistryTime.exe)
npm run build:registry-time:win
```

Or directly with `dotnet`:

```bash
cd tools/registry-time
dotnet build RegistryTime.sln -c Release
dotnet test tests/RegistryTime.Tests/RegistryTime.Tests.csproj -c Release

# Launch the WinForms GUI on Windows
dotnet run --project src/RegistryTime.App/RegistryTime.App.csproj -c Release
```

## Architecture

- `src/RegistryTime.Core` (`net8.0`): Registry snapshot capture, `.reg` parser, diff engine, persistence detector, rollback `.reg` generator, JSON/HTML exporters.
- `src/RegistryTime.App` (`net8.0-windows`, WinForms): Modern dark-themed WinForms desktop interface + optional headless CLI export flags (`--demo`, `--before`, `--after`, `--html`, `--json`, `--rollback`).
- `tests/RegistryTime.Tests` (`net8.0`, xUnit): Unit & integration tests for diffing, `.reg` parsing, rollback generation, and reporting.
