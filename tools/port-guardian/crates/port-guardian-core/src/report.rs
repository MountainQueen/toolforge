use std::fs;
use std::path::Path;

use crate::models::{ChangeKind, ExposureScope, RiskLevel, ScanWithDiff};

pub fn format_console(scan: &ScanWithDiff, use_color: bool) -> String {
    let c = |code: &'static str| if use_color { code } else { "" };
    let r = c("\x1b[0m");
    let b = c("\x1b[1m");
    let d = c("\x1b[2m");
    let red = c("\x1b[31m");
    let grn = c("\x1b[32m");
    let yel = c("\x1b[33m");
    let cyn = c("\x1b[36m");

    let s = &scan.snapshot.summary;
    let mut out = String::new();
    out.push_str(&format!("\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{r}\n"));
    out.push_str(&format!("{b}  PortGuardian {d}v{} ({}){r}\n", scan.snapshot.version, scan.snapshot.host_os));
    out.push_str(&format!("{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{r}\n"));
    out.push_str(&format!(
        "  Listening: {b}{}{r} (Public: {}{}{r}, Loopback: {}{}{r}) | Active Conns: {} | Risks: {}CRIT={}{r} {}HIGH={}{r} {}WATCH={}{r}\n\n",
        s.listening_ports,
        if s.public_exposed_listening > 0 { yel } else { grn }, s.public_exposed_listening,
        grn, s.loopback_listening,
        s.active_connections,
        if s.critical_risks > 0 { red } else { d }, s.critical_risks,
        if s.high_risks > 0 { red } else { d }, s.high_risks,
        if s.watch_risks > 0 { yel } else { d }, s.watch_risks,
    ));

    out.push_str(&format!(
        "  {d}{:<6} {:<24} {:<22} {:<11} {:<8} {:<18} {}{r}\n",
        "PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS", "RISK"
    ));

    for e in &scan.snapshot.entries {
        let local = format!("{}:{}", e.local_addr, e.local_port);
        let remote = if e.remote_port == 0 {
            "*".to_string()
        } else {
            format!("{}:{}", e.remote_addr, e.remote_port)
        };
        let pid_str = e.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        let risk_color = match e.risk {
            RiskLevel::Critical | RiskLevel::High => red,
            RiskLevel::Watch => yel,
            RiskLevel::Info => cyn,
            RiskLevel::Safe => grn,
        };
        let exp_badge = match e.exposure {
            ExposureScope::PublicAllInterfaces if e.is_listening => " [PUBLIC]",
            _ => "",
        };
        out.push_str(&format!(
            "  {:<6} {:<24} {:<22} {:<11} {:<8} {:<18} {}{}{}{}\n",
            e.protocol.as_str(),
            truncate(&local, 23),
            truncate(&remote, 21),
            e.state,
            pid_str,
            truncate(&e.process_name, 17),
            risk_color,
            e.risk.as_str(),
            exp_badge,
            r
        ));
        if let Some(reason) = &e.risk_reason {
            if e.risk >= RiskLevel::Watch {
                out.push_str(&format!("         {d}↳ {reason}{r}\n"));
            }
        }
    }

    if !scan.changes.is_empty() {
        out.push_str(&format!("\n  {b}Changes Since Previous Scan ({}):{r}\n", scan.changes.len()));
        for ch in &scan.changes {
            let (tag, col) = match ch.kind {
                ChangeKind::Opened => ("OPENED", grn),
                ChangeKind::Closed => ("CLOSED", red),
            };
            out.push_str(&format!(
                "    {col}[{tag}]{r} {} {}:{} ({})\n",
                ch.entry.protocol.as_str(),
                ch.entry.local_addr,
                ch.entry.local_port,
                ch.entry.process_name
            ));
        }
    }

    out.push_str(&format!("\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{r}\n"));
    out
}

pub fn write_json_report(scan: &ScanWithDiff, path: &Path) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let json = serde_json::to_string_pretty(scan).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

pub fn render_html(scan: &ScanWithDiff) -> String {
    let s = &scan.snapshot.summary;
    let mut rows = String::new();
    for e in &scan.snapshot.entries {
        let risk_cls = e.risk.as_str().to_lowercase();
        let pid_str = e.pid.map(|p| p.to_string()).unwrap_or_else(|| "—".into());
        let remote = if e.remote_port == 0 {
            "*".to_string()
        } else {
            format!("{}:{}", e.remote_addr, e.remote_port)
        };
        rows.push_str(&format!(
            r#"<tr class="row-{risk_cls}"><td>{}</td><td class="mono">{}:{}</td><td class="mono">{}</td><td>{}</td><td class="mono">{}</td><td><strong>{}</strong><div class="muted small">{}</div></td><td><span class="badge {risk_cls}">{}</span></td></tr>"#,
            escape_html(e.protocol.as_str()),
            escape_html(&e.local_addr),
            e.local_port,
            escape_html(&remote),
            escape_html(&e.state),
            pid_str,
            escape_html(&e.process_name),
            escape_html(e.risk_reason.as_deref().or(e.service_hint.as_deref()).unwrap_or("")),
            e.risk.as_str(),
        ));
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>PortGuardian Network Posture Report</title>
  <style>
    :root {{ --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:26px; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
    .wrap {{ max-width:1240px; margin:0 auto; }}
    header, .card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }}
    h1 {{ margin:0 0 6px; font-size:24px; }}
    .muted {{ color:var(--muted); font-size:13px; }}
    .small {{ font-size:12px; }}
    .stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:10px; margin-top:14px; }}
    .stat {{ background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:12px; }}
    .stat span {{ display:block; font-size:11px; color:var(--muted); text-transform:uppercase; }}
    .stat strong {{ font-size:22px; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
    th {{ color:var(--muted); }}
    .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
    .badge {{ font-size:11px; font-weight:700; padding:2px 8px; border-radius:6px; }}
    .badge.critical, .badge.high {{ background:rgba(239,68,68,.22); color:#f87171; }}
    .badge.watch {{ background:rgba(234,179,8,.22); color:#facc15; }}
    .badge.info {{ background:rgba(56,189,248,.2); color:#38bdf8; }}
    .badge.safe {{ background:rgba(34,197,94,.18); color:#4ade80; }}
    tr.row-critical {{ background:rgba(239,68,68,.09); }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>PortGuardian Network Posture Report</h1>
      <div class="muted">Host OS: {} · ToolForge v{}</div>
      <div class="stats">
        <div class="stat"><span>Listening Ports</span><strong>{}</strong></div>
        <div class="stat"><span>Public Exposed</span><strong style="color:#facc15">{}</strong></div>
        <div class="stat"><span>Active Conns</span><strong>{}</strong></div>
        <div class="stat"><span>Critical Risks</span><strong style="color:#f87171">{}</strong></div>
        <div class="stat"><span>High Risks</span><strong style="color:#fb923c">{}</strong></div>
        <div class="stat"><span>Diff Changes</span><strong>{}</strong></div>
      </div>
    </header>
    <section class="card">
      <table>
        <thead><tr><th>Proto</th><th>Local Endpoint</th><th>Remote Endpoint</th><th>State</th><th>PID</th><th>Process / Detail</th><th>Risk</th></tr></thead>
        <tbody>{}</tbody>
      </table>
    </section>
  </div>
</body>
</html>"#,
        escape_html(&scan.snapshot.host_os),
        escape_html(&scan.snapshot.version),
        s.listening_ports,
        s.public_exposed_listening,
        s.active_connections,
        s.critical_risks,
        s.high_risks,
        scan.changes.len(),
        rows
    )
}

pub fn write_html_report(scan: &ScanWithDiff, path: &Path) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(path, render_html(scan)).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max.saturating_sub(1)])
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
