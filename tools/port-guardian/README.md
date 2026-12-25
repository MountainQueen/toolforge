# PortGuardian (`@toolforge/port-guardian`)

A **Rust / Tauri v2** desktop & CLI monitor for **open listening ports**, **owning processes**, **active TCP/UDP network connections**, **public exposure risk alerts**, and **live opened/closed port diffs**.

## Architecture

- **`crates/port-guardian-core`**: Cross-platform Rust engine
  - **Linux**: Native `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` inode-to-PID/cmdline/exe resolver (zero external binaries).
  - **Windows**: `netstat -ano` + `tasklist /FO CSV /NH` socket-to-process mapper.
  - **Risk Engine**: Classifies `Loopback` vs `LanBound` vs `PublicAllInterfaces` (`0.0.0.0` / `::`) and flags exposed databases (`5432`, `3306`, `6379`, `27017`, `9200`), unencrypted Docker (`2375`), Telnet (`23`), RDP (`3389`), SMB (`445`), and public dev servers.
  - **Live Diff & Safe Control**: Detects newly opened/closed ports between scans and supports protected process termination (`PID > 4`).
- **`crates/port-guardian-cli`**: Standalone fast CLI (`port-guardian`) for `scan`, `watch`, `--demo`, JSON/HTML reports, and CI gates (`--fail-on-critical`).
- **`src-tauri/` + `ui/`**: Full **Tauri v2** desktop application exposing live Rust IPC commands (`scan_ports`, `load_demo_snapshot`, `stop_process`, `export_report`) with a dark-mode real-time dashboard.

## Build & Run

Requires **Rust 1.78+ (`cargo`)**. For the Tauri desktop GUI, see [Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/) (WebView2 on Windows, WebKit2GTK 4.1 on Linux).

```bash
# From toolforge root
npm run build
npm test

# Live CLI port scan on this machine
npm run scan:port-guardian

# Run realistic demo snapshot with risk alerts & port diffs
npm run demo:port-guardian

# Build Tauri v2 desktop app (Windows / macOS / Linux with WebKit2GTK 4.1)
npm run tauri:build --workspace=@toolforge/port-guardian
```

Or directly with `cargo`:

```bash
cd tools/port-guardian
cargo test --workspace
cargo build --release --workspace
./target/release/port-guardian scan --listening-only
./target/release/port-guardian watch --interval 2
./target/release/port-guardian --demo --html ./reports/ports.html
```
