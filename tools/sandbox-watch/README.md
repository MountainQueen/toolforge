# SandboxWatch (`@toolforge/sandbox-watch`)

A **C# / .NET 8 / ETW** behavioral sandbox monitor that observes process launches, filesystem mutations, dropped executables/scripts, and Windows ETW (`advapi32.dll` kernel providers + managed `EventListener`) telemetry — computing a **0–100 behavioral risk score** and HTML/JSON timeline report.

## Usage

```bash
# Built-in detonation timeline demo
npm run demo:sandbox-watch

# Watch a live sandbox directory while executing a command
dotnet run --project tools/sandbox-watch/src/SandboxWatch.Cli -c Release -- watch --dir ./sandbox --html ./reports/sbx.html -- /path/to/program

# Build single-file Windows x64 executable (dist/win-x64/sandbox-watch.exe)
npm run build:sandbox-watch:win
```
