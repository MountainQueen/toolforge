from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path

from .advisories import RadarReport


def format_console(report: RadarReport, use_color: bool = True) -> str:
    def c(code: str) -> str:
        return code if use_color else ""

    rst, b, d, red, grn, yel, cyn = c("\x1b[0m"), c("\x1b[1m"), c("\x1b[2m"), c("\x1b[31m"), c("\x1b[32m"), c("\x1b[33m"), c("\x1b[36m")
    eco_str = ", ".join(f"{k}={v}" for k, v in sorted(report.ecosystems.items())) or "none"
    lines = [
        "",
        f"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}",
        f"{b}  DependencyRadar {d}v{report.version} ({report.mode}){rst}",
        f"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}",
        f"  Target       : {b}{report.target}{rst}",
        f"  Dependencies : {report.total_dependencies} ({eco_str})",
        f"  Alerts       : {red}CRIT={report.critical_count}{rst}  {red}HIGH={report.high_count}{rst}  {yel}MED={report.medium_count}{rst}  {cyn}LOW={report.low_count}{rst}",
        "",
    ]

    if not report.alerts:
        lines.append(f"  {grn}✓ No known vulnerabilities or supply-chain risks detected!{rst}")
    else:
        for a in report.alerts:
            sc = red if a.severity in ("critical", "high") else yel if a.severity == "medium" else cyn
            cve = f" / {a.cve_id}" if a.cve_id else ""
            lines.append(f"  {sc}[{a.severity.upper():<8}]{rst} {b}{a.ecosystem}/{a.package}@{a.installed_version}{rst}  {d}({a.id}{cve}){rst}")
            lines.append(f"             {a.summary}")
            if a.patched_version:
                lines.append(f"             {grn}Fix:{rst} Upgrade / Action → {a.patched_version}")
            if a.url:
                lines.append(f"             {d}Ref: {a.url}{rst}")

    lines.append(f"\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}")
    return "\n".join(lines)


def render_sarif(report: RadarReport) -> dict:
    results = []
    for a in report.alerts:
        level = "error" if a.severity in ("critical", "high") else "warning"
        results.append(
            {
                "ruleId": a.id,
                "level": level,
                "message": {"text": f"{a.ecosystem}/{a.package}@{a.installed_version}: {a.summary} (fix: {a.patched_version or 'see advisory'})"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": a.manifest}}}],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "DependencyRadar", "version": report.version}},
                "results": results,
            }
        ],
    }


def render_html(report: RadarReport) -> str:
    e = html.escape
    rows = "".join(
        f"<tr><td><span class='badge {e(a.severity)}'>{e(a.severity.upper())}</span></td>"
        f"<td class='mono'>{e(a.ecosystem)}/{e(a.package)}@{e(a.installed_version)}</td>"
        f"<td class='mono'>{e(a.id)}</td>"
        f"<td>{e(a.summary)}</td>"
        f"<td class='fix'>{e(a.patched_version or '—')}</td></tr>"
        for a in report.alerts
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>DependencyRadar Report</title>
<style>
:root {{ --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }}
body {{ margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }}
.wrap {{ max-width:1180px; margin:0 auto; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th, td {{ text-align:left; padding:8px; border-bottom:1px solid var(--border); }}
th {{ color:var(--muted); }}
.mono {{ font-family:ui-monospace,Menlo,monospace; font-size:12px; }}
.fix {{ color:#86efac; }}
.badge {{ font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }}
.badge.critical, .badge.high {{ background:rgba(239,68,68,.22); color:#f87171; }}
.badge.medium {{ background:rgba(234,179,8,.22); color:#facc15; }}
.badge.low {{ background:rgba(56,189,248,.2); color:#38bdf8; }}
</style></head><body><div class="wrap">
<div class="card"><h1>DependencyRadar Report</h1><div>Scanned {report.total_dependencies} dependencies · Critical: {report.critical_count} · High: {report.high_count} · Medium: {report.medium_count}</div></div>
<div class="card"><table><thead><tr><th>Severity</th><th>Package</th><th>Advisory</th><th>Summary</th><th>Patched / Action</th></tr></thead><tbody>{rows}</tbody></table></div>
</div></body></html>"""


def write_text(content: str, path: str | Path) -> Path:
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def write_json(report: RadarReport, path: str | Path) -> Path:
    return write_text(json.dumps(asdict(report), indent=2), path)


def write_sarif(report: RadarReport, path: str | Path) -> Path:
    return write_text(json.dumps(render_sarif(report), indent=2), path)
