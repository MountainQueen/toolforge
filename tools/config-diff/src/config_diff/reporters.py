from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path

from .analyzer import ConfigDiffReport


def format_console(report: ConfigDiffReport, use_color: bool = True) -> str:
    def c(code: str) -> str:
        return code if use_color else ""

    rst, b, d, red, grn, yel, cyn = c("\x1b[0m"), c("\x1b[1m"), c("\x1b[2m"), c("\x1b[31m"), c("\x1b[32m"), c("\x1b[33m"), c("\x1b[36m")
    lines = [
        "",
        f"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}",
        f"{b}  ConfigDiff {d}v{report.version}{rst}  ({', '.join(report.environments)})",
        f"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}",
        f"  Keys: {report.total_keys} | Match: {grn}{report.identical_keys}{rst} | Diff: {yel}{report.diff_keys}{rst} | Missing: {red}{report.missing_keys}{rst} | Type Mismatch: {red}{report.type_mismatches}{rst}",
        f"  Alerts: {red}CRIT={report.critical_findings}{rst}  {red}HIGH={report.high_findings}{rst}  Total={len(report.findings)}",
        "",
    ]

    header = f"  {d}{'KEY':<28} {'STATUS':<14} " + " ".join(f"{e.upper():<20}" for e in report.environments) + rst
    lines.append(header)

    for row in report.rows:
        st_col = grn if row.status == "match" else yel if row.status == "diff" else red
        vals = " ".join(
            f"{(row.values[e] if row.values[e] is not None else '<MISSING>')[:19]:<20}"
            for e in report.environments
        )
        lines.append(f"  {row.key[:27]:<28} {st_col}{row.status:<14}{rst} {vals}")

    if report.findings:
        lines.append("")
        lines.append(f"  {b}Drift & Security Findings ({len(report.findings)}):{rst}")
        for f in report.findings:
            sc = red if f.severity in ("critical", "high") else yel
            lines.append(f"    {sc}[{f.severity.upper()}]{rst} {b}{f.rule_id}{rst} ({f.env}) {f.title}")
            lines.append(f"      {d}{f.detail}{rst}")
            lines.append(f"      {grn}Fix:{rst} {f.recommendation}")

    lines.append(f"\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}")
    return "\n".join(lines)


def render_html(report: ConfigDiffReport) -> str:
    e = html.escape
    env_headers = "".join(f"<th>{e(env.upper())}</th>" for env in report.environments)
    matrix_rows = []
    for row in report.rows:
        cells = "".join(
            f"<td class='mono {'miss' if row.values[env] is None else ''}'>{e(row.values[env] if row.values[env] is not None else 'MISSING')}</td>"
            for env in report.environments
        )
        matrix_rows.append(
            f"<tr class='st-{e(row.status)}'><td class='mono'><strong>{e(row.key)}</strong></td>"
            f"<td><span class='badge {e(row.status)}'>{e(row.status.upper())}</span></td>{cells}</tr>"
        )

    finding_rows = "".join(
        f"<tr><td><span class='badge {e(f.severity)}'>{e(f.severity.upper())}</span></td>"
        f"<td class='mono'>{e(f.rule_id)}</td><td>{e(f.env)}</td>"
        f"<td><strong>{e(f.title)}</strong><div class='muted'>{e(f.detail)}</div></td>"
        f"<td class='fix'>{e(f.recommendation)}</td></tr>"
        for f in report.findings
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>ConfigDiff Matrix Report</title>
<style>
:root {{ --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }}
body {{ margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }}
.wrap {{ max-width:1240px; margin:0 auto; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th, td {{ text-align:left; padding:8px; border-bottom:1px solid var(--border); vertical-align:top; }}
th {{ color:var(--muted); }}
.mono {{ font-family:ui-monospace,Menlo,monospace; font-size:12px; }}
.miss {{ color:#f87171; font-weight:700; }}
.muted {{ color:var(--muted); font-size:12px; }}
.fix {{ color:#86efac; }}
.badge {{ font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }}
.badge.match {{ background:rgba(34,197,94,.2); color:#4ade80; }}
.badge.diff, .badge.medium {{ background:rgba(234,179,8,.22); color:#facc15; }}
.badge.missing, .badge.type-mismatch, .badge.critical, .badge.high {{ background:rgba(239,68,68,.22); color:#f87171; }}
</style></head><body><div class="wrap">
<div class="card"><h1>ConfigDiff Report ({', '.join(e(x) for x in report.environments)})</h1>
<div class="muted">Total Keys: {report.total_keys} · Missing: {report.missing_keys} · Type Mismatches: {report.type_mismatches} · Critical Alerts: {report.critical_findings}</div></div>
<div class="card"><h2>Environment Matrix</h2><table><thead><tr><th>Key</th><th>Status</th>{env_headers}</tr></thead><tbody>{''.join(matrix_rows)}</tbody></table></div>
<div class="card"><h2>Drift &amp; Security Findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Env</th><th>Finding</th><th>Recommendation</th></tr></thead><tbody>{finding_rows}</tbody></table></div>
</div></body></html>"""


def write_json(report: ConfigDiffReport, path: str | Path) -> Path:
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    return p


def write_html(report: ConfigDiffReport, path: str | Path) -> Path:
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_html(report), encoding="utf-8")
    return p
