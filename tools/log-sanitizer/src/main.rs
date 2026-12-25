use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use log_sanitizer::report::{format_console, write_json};
use log_sanitizer::sanitizer::{build_report, sanitize_text, SanitizeOptions, TOOL_VERSION};

const HELP: &str = "\
LogSanitizer v1.0.0 (ToolForge — Rust / Regex)
High-speed scanner and redactor for secrets and PII in log files and stdin streams.

USAGE:
  log-sanitizer scan <file-or-dir> [--fail-on-findings] [--mask-ip] [--json report.json]
  log-sanitizer sanitize <input-file-or--> [--out <path>] [--hash] [--mask-ip]
  log-sanitizer --demo

OPTIONS:
  --out <path>          Write sanitized output to file (defaults to stdout)
  --hash                Pseudonymize matches with deterministic hashes ([EMAIL:#a1b2c3d4])
  --mask-ip             Also mask IPv4 addresses
  --json <path>         Write JSON scan summary
  --fail-on-findings    Exit code 1 if any secret or PII is found (CI/pre-commit gate)
  --no-color            Disable ANSI colors
  --demo                Scan & sanitize a built-in dirty production log sample
  -v, --version         Print version
  -h, --help            Show help";

const DEMO_LOG: &str = "\
2026-12-25T04:01:02Z INFO  Login succeeded for jane.doe@company.com from 203.0.113.42
2026-12-25T04:01:03Z DEBUG Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqYW5lIn0.demoSig987654321
2026-12-25T04:01:04Z WARN  Billing retry card=4532-0151-1283-0366 order_id=1111222233334445 ssn=123-45-6789
2026-12-25T04:01:05Z ERROR Failed connecting postgres://svc:ProdDbSecret99@db.internal:5432/prod
2026-12-25T04:01:06Z ERROR GitHub sync failed with token ghp_1234567890abcdefghijklmnop and aws=AKIAIOSFODNN7EXAMPLE
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        println!("{HELP}");
        return ExitCode::from(2);
    }

    let mut mode = "";
    let mut target: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut hash_mode = false;
    let mut mask_ip = false;
    let mut fail_on_findings = false;
    let mut no_color = false;
    let mut demo = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize| -> Option<String> {
            *idx += 1;
            args.get(*idx).cloned()
        };
        match a {
            "-h" | "--help" => { println!("{HELP}"); return ExitCode::SUCCESS; }
            "-v" | "--version" => { println!("{TOOL_VERSION}"); return ExitCode::SUCCESS; }
            "scan" => mode = "scan",
            "sanitize" => mode = "sanitize",
            "--demo" => demo = true,
            "--hash" => hash_mode = true,
            "--mask-ip" => mask_ip = true,
            "--fail-on-findings" => fail_on_findings = true,
            "--no-color" => no_color = true,
            "--out" => out_path = next(&mut i).map(PathBuf::from),
            "--json" => json_out = next(&mut i).map(PathBuf::from),
            _ if target.is_none() => target = Some(a.to_string()),
            other => {
                eprintln!("[log-sanitizer] Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let opts = SanitizeOptions {
        hash_pseudonymize: hash_mode,
        mask_ipv4: mask_ip || demo,
    };

    if demo {
        let out = sanitize_text("demo/production.log", DEMO_LOG, &opts);
        let rep = build_report(1, out.lines_scanned, out.findings);
        print!("{}", format_console(&rep, !no_color));
        println!("  Sanitized Log Output:\n");
        for line in out.sanitized_text.lines() {
            println!("    {line}");
        }
        println!();
        if let Some(j) = json_out {
            let _ = write_json(&rep, &j);
        }
        return ExitCode::SUCCESS;
    }

    if mode == "sanitize" {
        let (label, content) = match target.as_deref() {
            None | Some("-") => {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("[log-sanitizer] stdin error: {e}");
                    return ExitCode::from(1);
                }
                ("stdin".to_string(), buf)
            }
            Some(path) => match fs::read_to_string(path) {
                Ok(c) => (path.to_string(), c),
                Err(e) => {
                    eprintln!("[log-sanitizer] Failed reading {path}: {e}");
                    return ExitCode::from(1);
                }
            },
        };

        let out = sanitize_text(&label, &content, &opts);
        if let Some(p) = out_path {
            if let Err(e) = fs::write(&p, &out.sanitized_text) {
                eprintln!("[log-sanitizer] Failed writing {}: {e}", p.display());
                return ExitCode::from(1);
            }
            eprintln!("[log-sanitizer] Sanitized {} finding(s) -> {}", out.findings.len(), p.display());
        } else {
            print!("{}", out.sanitized_text);
        }
        return ExitCode::SUCCESS;
    }

    if mode == "scan" {
        let Some(t) = target else {
            eprintln!("[log-sanitizer] Missing target file or directory.");
            return ExitCode::from(2);
        };
        let files = collect_files(Path::new(&t));
        let mut all_findings = Vec::new();
        let mut total_lines = 0usize;
        for f in &files {
            if let Ok(text) = fs::read_to_string(f) {
                let out = sanitize_text(&f.to_string_lossy(), &text, &opts);
                total_lines += out.lines_scanned;
                all_findings.extend(out.findings);
            }
        }
        let rep = build_report(files.len(), total_lines, all_findings);
        print!("{}", format_console(&rep, !no_color));
        if let Some(j) = json_out {
            let _ = write_json(&rep, &j);
        }
        if fail_on_findings && rep.total_findings > 0 {
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    println!("{HELP}");
    ExitCode::from(2)
}

fn collect_files(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return vec![path.to_path_buf()];
    }
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            } else if p.is_dir() && p.file_name().and_then(|n| n.to_str()) != Some(".git") {
                out.extend(collect_files(&p));
            }
        }
    }
    out
}
