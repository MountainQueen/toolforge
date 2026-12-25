use std::fs;
use std::path::Path;

use crate::rules::RuleCategory;
use crate::sanitizer::ScanReport;

pub fn format_console(r: &ScanReport, use_color: bool) -> String {
    let c = |code: &'static str| if use_color { code } else { "" };
    let (rst, b, d, red, grn, yel, cyn) = (
        c("\x1b[0m"), c("\x1b[1m"), c("\x1b[2m"),
        c("\x1b[31m"), c("\x1b[32m"), c("\x1b[33m"), c("\x1b[36m"),
    );

    let mut out = String::new();
    out.push_str(&format!("\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}\n"));
    out.push_str(&format!("{b}  LogSanitizer {d}v{}{rst}\n", r.version));
    out.push_str(&format!("{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}\n"));
    out.push_str(&format!(
        "  Scanned : {} file(s), {} line(s) | Findings: {}{}{rst} ({red}Secrets={}{rst}, {yel}PII={}{rst})\n\n",
        r.files_scanned,
        r.lines_scanned,
        if r.total_findings > 0 { red } else { grn },
        r.total_findings,
        r.secrets_count,
        r.pii_count
    ));

    if r.findings.is_empty() {
        out.push_str(&format!("  {grn}✓ No secrets or PII leaks detected!{rst}\n"));
    } else {
        for f in r.findings.iter().take(40) {
            let col = match f.category {
                RuleCategory::Secret => red,
                RuleCategory::Pii => yel,
            };
            out.push_str(&format!(
                "  {col}[{:<18}]{rst} {}:{}  {d}preview={}{rst}\n",
                f.rule_id, f.file, f.line, f.masked_preview
            ));
        }
        if r.findings.len() > 40 {
            out.push_str(&format!("  {d}... and {} more finding(s){rst}\n", r.findings.len() - 40));
        }
    }

    out.push_str(&format!("\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}\n"));
    out
}

pub fn write_json(r: &ScanReport, path: &Path) -> Result<String, String> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
    }
    let json = serde_json::to_string_pretty(r).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}
