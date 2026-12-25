# DLL Detective (`@toolforge/dll-detective`)

A **C# / WinAPI** diagnostic & security tool that reveals every DLL loaded or imported by a Windows program, traces exactly **where each DLL came from**, checks **digital signatures** via WinAPI (`WinVerifyTrust`) + embedded Authenticode PKCS#7 inspection, and highlights **missing dependencies**, **architecture mismatches**, and **DLL side-loading / hijacking risks**.

## Features

- **Live Process Inspection (Windows / WinAPI)**: Enumerates all DLLs actually loaded in memory for any running `--pid` or `--process <name>` using `CreateToolhelp32Snapshot` (`Module32FirstW` / `Module32NextW`) with `EnumProcessModulesEx` (`psapi.dll`) fallback.
- **Recursive Static PE32 / PE32+ Analysis (Cross-Platform)**: Pure-C# PE binary parser inspects standard Import Tables and Delay-Load Import Tables recursively (with cycle detection) to catch missing DLLs even before running the app.
- **Origin Tracing**: Resolves and classifies every DLL according to Windows Safe DLL Search Order (`AppDirectory`, `System32`, `SysWOW64`, `WindowsDirectory`, `PathEnvironment`, `CustomSearchDir`, `ApiSetVirtual`, `LoadedInMemory`, or `Missing`).
- **Digital Signature Verification**:
  - **On Windows**: Full OS trust-chain & catalog verification via `wintrust.dll::WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`).
  - **Cross-Platform**: Extracts & validates embedded PE Authenticode (`IMAGE_DIRECTORY_ENTRY_SECURITY`) PKCS#7 certificates (`Subject`, `Issuer`, `Thumbprint`, expiry) via `SignedCms`.
- **Security & Broken-Build Alerts**:
  - `MISSING_REQUIRED_DLL` (`0xc0000135` crash risk) & `MISSING_DELAY_LOAD_DLL`
  - `ARCHITECTURE_MISMATCH` (`x64` vs `x86` `0xc000007b` crash risk)
  - `DLL_SIDELOAD_RISK` (unsigned local shadow copy of sensitive Windows DLLs like `version.dll`, `winmm.dll`, `winhttp.dll` sitting in the app directory)
  - `INVALID_SIGNATURE` & `UNSIGNED_LOCAL_DLL`
- **Rich Outputs**: Colored ANSI dependency tree in terminal, structured JSON, and a self-contained dark-mode HTML report with live search filtering.

## Build & Run

Requires **.NET 8 SDK** (also integrated into the root `toolforge` monorepo build).

```bash
# From toolforge root
npm run build
npm test

# Run built-in synthetic PE demo
npm run demo:dll-detective

# Build a single-file Windows x64 executable (dist/win-x64/dll-detective.exe)
npm run build:win-x64 --workspace=@toolforge/dll-detective
```

Or directly with `dotnet`:

```bash
cd tools/dll-detective
dotnet build DllDetective.sln -c Release
dotnet test DllDetective.sln -c Release
dotnet run --project src/DllDetective -c Release -- --demo --html ./reports/dll-demo.html
```

## CLI Usage

```bash
# Inspect a Windows executable or DLL statically
dll-detective C:\MyApp\MyApp.exe --html ./reports/myapp-dlls.html

# Inspect a live running Windows process (WinAPI)
dll-detective --process explorer
dll-detective --pid 4812 --unsigned-only --json ./reports/proc.json

# CI quality gate: exit code 1 if any required DLL is missing
dll-detective ./build/MyApp.exe --fail-on-missing

# Run built-in demo (creates synthetic PE32/PE32+ binaries showing missing, mismatch & side-load risks)
dll-detective --demo
```

| Flag | Description |
| :--- | :--- |
| `<file>` | Path to `.exe` or `.dll` for recursive PE dependency analysis |
| `--pid <id>` | Inspect loaded DLLs in a live Windows process via WinAPI |
| `--process <name>` | Inspect a live Windows process by executable name |
| `--depth <n>` | Maximum recursive dependency depth (default: `6`) |
| `--search-dir <dir>` | Extra search directory for DLL resolution (repeatable) |
| `--sys32 <dir>` | Override System32 path (useful for offline cross-platform audits) |
| `--json <path>` | Export JSON report |
| `--html <path>` | Export interactive HTML report |
| `--missing-only` | Display only missing DLLs |
| `--unsigned-only` | Display only unsigned or invalidly signed DLLs |
| `--fail-on-missing` | Exit with code `1` if required dependencies are missing |
| `--no-color` | Plain text output without ANSI colors |
| `--demo` | Run built-in synthetic PE sandbox demo |
