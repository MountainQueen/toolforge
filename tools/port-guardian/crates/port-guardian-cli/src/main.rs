use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use port_guardian_core::collectors::{build_snapshot, collect_live_snapshot};
use port_guardian_core::control::terminate_process;
use port_guardian_core::demo::create_demo_scan_with_diff;
use port_guardian_core::diff::diff_snapshots;
use port_guardian_core::models::{ExposureScope, NetworkSnapshot, ScanWithDiff, TOOL_VERSION};
use port_guardian_core::report::{format_console, write_html_report, write_json_report};

const HELP: &str = "\
PortGuardian v1.0.0 (ToolForge — Rust / Tauri)
Monitors open ports, owning processes, active network connections,
public-exposure security risks, and live port changes.

USAGE:
  port-guardian scan [options]
  port-guardian watch [--interval <sec>] [options]
  port-guardian --demo [options]
  port-guardian --kill <PID>

OPTIONS:
  --listening-only      Show only listening sockets
  --exposed-only        Show only ports bound to all interfaces (0.0.0.0 / ::)
  --proto <tcp|udp>     Filter by protocol family
  --port <num>          Filter by local or remote port number
  --interval <sec>      Refresh interval for `watch` mode (default: 2)
  --iterations <n>      Stop `watch` mode after N polls (0 = infinite)
  --json <path>         Export JSON report
  --html <path>         Export standalone dark-mode HTML report
  --fail-on-critical    Exit with code 1 if any Critical exposure risk is found
  --no-color            Disable ANSI colors
  --kill <PID>          Safely terminate a local process by PID
  --demo                Run against built-in realistic demo network snapshot
  -v, --version         Print version
  -h, --help            Show help";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return run_scan_once(false, false, None, None, None, None, false, false, false);
    }

    let mut mode = "scan";
    let mut listening_only = false;
    let mut exposed_only = false;
    let mut proto_filter: Option<String> = None;
    let mut port_filter: Option<u16> = None;
    let mut interval_sec: u64 = 2;
    let mut iterations: usize = 0;
    let mut json_out: Option<PathBuf> = None;
    let mut html_out: Option<PathBuf> = None;
    let mut fail_on_critical = false;
    let mut no_color = false;
    let mut demo = false;
    let mut kill_pid: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("Missing value for {name}"))
        };

        let res: Result<(), String> = match arg {
            "-h" | "--help" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "-v" | "--version" => {
                println!("{TOOL_VERSION}");
                return ExitCode::SUCCESS;
            }
            "scan" => {
                mode = "scan";
                Ok(())
            }
            "watch" => {
                mode = "watch";
                Ok(())
            }
            "--demo" => {
                demo = true;
                Ok(())
            }
            "--listening-only" => {
                listening_only = true;
                Ok(())
            }
            "--exposed-only" => {
                exposed_only = true;
                Ok(())
            }
            "--proto" => next(&mut i, arg).map(|v| proto_filter = Some(v.to_lowercase())),
            "--port" => next(&mut i, arg).and_then(|v| {
                v.parse::<u16>()
                    .map(|p| port_filter = Some(p))
                    .map_err(|_| format!("Invalid port: {v}"))
            }),
            "--interval" => next(&mut i, arg).and_then(|v| {
                v.parse::<u64>()
                    .map(|s| interval_sec = s.max(1))
                    .map_err(|_| format!("Invalid interval: {v}"))
            }),
            "--iterations" => next(&mut i, arg).and_then(|v| {
                v.parse::<usize>()
                    .map(|n| iterations = n)
                    .map_err(|_| format!("Invalid iterations: {v}"))
            }),
            "--json" => next(&mut i, arg).map(|v| json_out = Some(PathBuf::from(v))),
            "--html" => next(&mut i, arg).map(|v| html_out = Some(PathBuf::from(v))),
            "--fail-on-critical" => {
                fail_on_critical = true;
                Ok(())
            }
            "--no-color" => {
                no_color = true;
                Ok(())
            }
            "--kill" => next(&mut i, arg).and_then(|v| {
                v.parse::<u32>()
                    .map(|p| kill_pid = Some(p))
                    .map_err(|_| format!("Invalid PID: {v}"))
            }),
            other => Err(format!("Unknown argument: {other}. Run with --help for usage.")),
        };

        if let Err(err) = res {
            eprintln!("[port-guardian] Error: {err}");
            return ExitCode::from(2);
        }
        i += 1;
    }

    if let Some(pid) = kill_pid {
        match terminate_process(pid) {
            Ok(msg) => {
                println!("[port-guardian] {msg}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("[port-guardian] {err}");
                return ExitCode::from(1);
            }
        }
    }

    if mode == "watch" && !demo {
        let mut prev: Option<NetworkSnapshot> = None;
        let mut count = 0usize;
        loop {
            let current = apply_filters(
                collect_live_snapshot(),
                listening_only,
                exposed_only,
                proto_filter.as_deref(),
                port_filter,
            );
            let changes = diff_snapshots(prev.as_ref(), &current);
            let scan = ScanWithDiff {
                snapshot: current.clone(),
                changes,
            };
            print!("{}", format_console(&scan, !no_color));
            prev = Some(current);
            count += 1;
            if iterations > 0 && count >= iterations {
                break;
            }
            thread::sleep(Duration::from_secs(interval_sec));
        }
        return ExitCode::SUCCESS;
    }

    run_scan_once(
        demo,
        listening_only,
        proto_filter.as_deref(),
        port_filter,
        json_out.as_ref(),
        html_out.as_ref(),
        exposed_only,
        fail_on_critical,
        no_color,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scan_once(
    demo: bool,
    listening_only: bool,
    proto_filter: Option<&str>,
    port_filter: Option<u16>,
    json_out: Option<&PathBuf>,
    html_out: Option<&PathBuf>,
    exposed_only: bool,
    fail_on_critical: bool,
    no_color: bool,
) -> ExitCode {
    let mut scan = if demo {
        create_demo_scan_with_diff()
    } else {
        ScanWithDiff {
            snapshot: collect_live_snapshot(),
            changes: Vec::new(),
        }
    };

    scan.snapshot = apply_filters(scan.snapshot, listening_only, exposed_only, proto_filter, port_filter);
    print!("{}", format_console(&scan, !no_color));

    if let Some(p) = json_out {
        match write_json_report(&scan, p) {
            Ok(saved) => eprintln!("  [port-guardian] JSON report saved to {saved}"),
            Err(err) => {
                eprintln!("[port-guardian] Failed to save JSON: {err}");
                return ExitCode::from(1);
            }
        }
    }

    if let Some(p) = html_out {
        match write_html_report(&scan, p) {
            Ok(saved) => eprintln!("  [port-guardian] HTML report saved to {saved}"),
            Err(err) => {
                eprintln!("[port-guardian] Failed to save HTML: {err}");
                return ExitCode::from(1);
            }
        }
    }

    if fail_on_critical && scan.snapshot.summary.critical_risks > 0 {
        eprintln!(
            "[port-guardian] Security gate failed: {} critical port exposure(s) detected.",
            scan.snapshot.summary.critical_risks
        );
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

fn apply_filters(
    snapshot: NetworkSnapshot,
    listening_only: bool,
    exposed_only: bool,
    proto_filter: Option<&str>,
    port_filter: Option<u16>,
) -> NetworkSnapshot {
    let host_os = snapshot.host_os;
    let filtered = snapshot
        .entries
        .into_iter()
        .filter(|e| !listening_only || e.is_listening)
        .filter(|e| !exposed_only || matches!(e.exposure, ExposureScope::PublicAllInterfaces))
        .filter(|e| match proto_filter {
            Some("tcp") => e.protocol.is_tcp(),
            Some("udp") => !e.protocol.is_tcp(),
            _ => true,
        })
        .filter(|e| match port_filter {
            Some(p) => e.local_port == p || e.remote_port == p,
            None => true,
        })
        .collect();

    build_snapshot(filtered, host_os)
}
