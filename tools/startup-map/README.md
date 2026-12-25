# StartupMap (`@toolforge/startup-map`)

A **C# / WPF (.NET 8)** desktop visualizer that maps all major Windows autostart mechanisms in one place and tracks **exactly what changed since the last run**.

## Covered Windows Startup Mechanisms

1. **Registry Run & RunOnce Keys**:
   - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce`
   - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` & `RunOnce`
   - `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` & `RunOnce`
2. **Startup Folders**:
   - Current User Startup (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
   - All Users Common Startup (`%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp`)
3. **Scheduled Tasks**:
   - Queries logon/boot/startup tasks via `schtasks /query /fo CSV /v`.
4. **Auto-Start Windows Services**:
   - Scans `HKLM\SYSTEM\CurrentControlSet\Services` for automatic Win32 services (`Start = 2`).

## Key Features

- **Visual Mechanism Tiles & Breakdown Bar**: Clickable category tiles (`Run Keys`, `Startup Folders`, `Scheduled Tasks`, `Auto Services`, `Changed / Risks`) + proportional breakdown bar.
- **Changes Since Last Run**: Saves a local baseline snapshot (`%LocalAppData%\ToolForge\StartupMap\last-snapshot.json`) and highlights every **Added**, **Removed**, and **Modified** startup entry with Old → New command comparison.
- **Heuristic Risk Detection**: Flags encoded PowerShell (`-enc` / `-EncodedCommand`), binaries running from `Temp`/`Downloads`/`Public`, and LOLBins (`mshta`, `wscript`, `cscript`, `regsvr32`, `certutil`).
- **Exports & Demo Mode**: Export self-contained dark-mode HTML visual reports or JSON, or click **Load Demo Map** to explore realistic startup changes immediately.

## Build & Run

Requires **.NET 8 SDK** (supports cross-building the Windows WPF `.exe` from Linux/macOS via `EnableWindowsTargeting`).

```bash
# From toolforge root
npm run build
npm test

# Build single-file Windows x64 WPF executable (dist/win-x64/StartupMap.exe)
npm run build:startup-map:win
```

Or directly with `dotnet`:

```bash
cd tools/startup-map
dotnet build StartupMap.sln -c Release
dotnet test tests/StartupMap.Tests/StartupMap.Tests.csproj -c Release

# Launch WPF app on Windows
dotnet run --project src/StartupMap.App/StartupMap.App.csproj -c Release
```
