use std::fs;
use std::process::ExitCode;

use binary_compare_core::{compare_binaries, parse_binary, run_demo_comparison, BinaryDiffReport, TOOL_VERSION};

const HELP: &str = "\
BinaryCompare v1.0.0 (ToolForge — Rust / Tauri)
Structural comparator for Windows PE (.exe/.dll) and Linux ELF executables:
diffs sections, sizes, Shannon entropy (packing alerts), entry points, and strings.

USAGE:
  binary-compare diff <old-binary> <new-binary> [--json report.json]
  binary-compare --demo [--json report.json]";

fn print_report(r: &BinaryDiffReport) {
    println!("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("  BinaryCompare v{}", r.version);
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("  Old : {} [{}/{}] {} bytes (entropy {:.2})", r.old_binary.label, r.old_binary.format, r.old_binary.architecture, r.old_binary.file_size, r.old_binary.overall_entropy);
    println!("  New : {} [{}/{}] {} bytes (entropy {:.2})", r.new_binary.label, r.new_binary.format, r.new_binary.architecture, r.new_binary.file_size, r.new_binary.overall_entropy);
    println!("  Delta: {:+} bytes | entropy {:+.3} | entry changed: {}\n", r.size_delta, r.entropy_delta, r.entry_point_changed);

    println!("  Sections:");
    for s in &r.section_diffs {
        let pack = if s.packing_alert { " [HIGH-ENTROPY / PACKED!]" } else { "" };
        println!("    [{:<9}] {:<12} sizeDelta={:<+8} entDelta={:+.2}{}", s.status.to_uppercase(), s.name, s.size_delta, s.entropy_delta, pack);
    }

    if !r.added_strings.is_empty() {
        println!("\n  Newly Added Strings (sample):");
        for st in r.added_strings.iter().take(8) {
            println!("    + {st}");
        }
    }

    if !r.alerts.is_empty() {
        println!("\n  Structural Alerts:");
        for a in &r.alerts {
            println!("    ! {a}");
        }
    }
    println!("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("{TOOL_VERSION}");
        return ExitCode::SUCCESS;
    }

    let json_out = args.windows(2).find(|w| w[0] == "--json").map(|w| w[1].clone());

    let rep = if args.iter().any(|a| a == "--demo") {
        run_demo_comparison()
    } else if args.len() >= 3 && args[0] == "diff" {
        let b1 = match fs::read(&args[1]) {
            Ok(b) => b,
            Err(e) => { eprintln!("[binary-compare] Failed reading {}: {e}", args[1]); return ExitCode::from(1); }
        };
        let b2 = match fs::read(&args[2]) {
            Ok(b) => b,
            Err(e) => { eprintln!("[binary-compare] Failed reading {}: {e}", args[2]); return ExitCode::from(1); }
        };
        compare_binaries(parse_binary(&args[1], &b1), parse_binary(&args[2], &b2))
    } else {
        println!("{HELP}");
        return ExitCode::from(2);
    };

    print_report(&rep);
    if let Some(p) = json_out {
        if let Ok(js) = serde_json::to_string_pretty(&rep) {
            let _ = fs::write(&p, js);
            eprintln!("  [binary-compare] JSON saved to {p}");
        }
    }
    ExitCode::SUCCESS
}
