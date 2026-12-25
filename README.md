# ToolForge

An open-source monorepo of practical developer, testing, and reliability tools — with a unified, fast build system and zero-friction CLI experience.

## Tools

| Tool | Stack | Description | Docs |
| :--- | :--- | :--- | :--- |
| **[OfflineFirst Tester](./tools/offline-first-tester)** | Node.js, TypeScript, Playwright | Simulates internet outages, packet loss, slow DNS, and unstable connections to audit how well web apps survive bad networks. | [README](./tools/offline-first-tester/README.md) |
| **[DLL Detective](./tools/dll-detective)** | C#, .NET 8, WinAPI | Reveals which DLLs a program loads, traces where they came from, checks digital signatures (`WinVerifyTrust` / Authenticode), and flags missing dependencies & side-loading risks. | [README](./tools/dll-detective/README.md) |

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
