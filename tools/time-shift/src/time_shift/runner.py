from __future__ import annotations

import html
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import TOOL_NAME, __version__
from .scenarios import SCENARIOS, TimeScenario

SHIM_CODE = """\
import datetime as _dt
import os as _os
import time as _time

_raw = _os.environ.get("TIMESHIFT_FAKE_UTC")
if _raw:
    _fixed = _dt.datetime.fromisoformat(_raw.replace("Z", "+00:00"))
    _fixed_ts = _fixed.timestamp()

    class _ShiftedDateTime(_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return _fixed.astimezone(tz) if tz else _fixed.replace(tzinfo=None)

        @classmethod
        def utcnow(cls):
            return _fixed.replace(tzinfo=None)

    _dt.datetime = _ShiftedDateTime
    _time.time = lambda: _fixed_ts
"""


@dataclass
class ScenarioRunResult:
    scenario_id: str
    scenario_name: str
    shifted_utc: str
    tz: str
    passed: bool
    exit_code: int
    duration_ms: int
    stdout_tail: str
    stderr_tail: str
    docker_command: str


@dataclass
class TimeShiftReport:
    tool: str
    version: str
    command: str
    mode: str
    generated_at_utc: str
    total_scenarios: int
    passed_count: int
    failed_count: int
    results: list[ScenarioRunResult]


def build_docker_command(image: str, scenario: TimeScenario, command: str, workdir: str = ".") -> str:
    abs_work = str(Path(workdir).resolve())
    return (
        f"docker run --rm -v {shlex.quote(abs_work)}:/workspace -w /workspace "
        f"-e FAKETIME={shlex.quote(scenario.faketime_spec)} "
        f"-e TZ={shlex.quote(scenario.tz)} "
        f"-e TIMESHIFT_FAKE_UTC={shlex.quote(scenario.iso_utc)} "
        f"{shlex.quote(image)} sh -c {shlex.quote(command)}"
    )


def run_time_scenarios(
    command: str,
    scenario_ids: list[str],
    docker_image: str = "toolforge/time-shift:latest",
    use_docker: bool = False,
    timeout_sec: int = 30,
) -> TimeShiftReport:
    results: list[ScenarioRunResult] = []

    with tempfile.TemporaryDirectory(prefix="timeshift-shim-") as shim_dir:
        Path(shim_dir, "sitecustomize.py").write_text(SHIM_CODE, encoding="utf-8")

        for sid in scenario_ids:
            sc = SCENARIOS[sid]
            docker_cmd = build_docker_command(docker_image, sc, command)
            env = os.environ.copy()
            env["TIMESHIFT_FAKE_UTC"] = sc.iso_utc
            env["FAKETIME"] = sc.faketime_spec
            env["TZ"] = sc.tz
            existing_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{shim_dir}{os.pathsep}{existing_pp}" if existing_pp else shim_dir

            exec_cmd = docker_cmd if use_docker else command
            t0 = time.monotonic()
            proc = subprocess.run(
                exec_cmd,
                shell=True,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            dur = int((time.monotonic() - t0) * 1000)

            results.append(
                ScenarioRunResult(
                    scenario_id=sc.id,
                    scenario_name=sc.name,
                    shifted_utc=sc.iso_utc,
                    tz=sc.tz,
                    passed=proc.returncode == 0,
                    exit_code=proc.returncode,
                    duration_ms=dur,
                    stdout_tail=(proc.stdout or "").strip()[-300:],
                    stderr_tail=(proc.stderr or "").strip()[-300:],
                    docker_command=docker_cmd,
                )
            )

    return TimeShiftReport(
        tool=TOOL_NAME,
        version=__version__,
        command=command,
        mode="docker-libfaketime" if use_docker else "local-clock-shim",
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        total_scenarios=len(results),
        passed_count=sum(1 for r in results if r.passed),
        failed_count=sum(1 for r in results if not r.passed),
        results=results,
    )


DEMO_TARGET_SCRIPT = """\
import datetime
import sys
import time

now = datetime.datetime.now(datetime.timezone.utc)
ts = int(time.time())
print(f"App observed clock: {now.isoformat()} (epoch={ts})")

# Bug 1: Naive annual renewal fails on Feb 29 (ValueError: day is out of range for month)
renewal = now.replace(year=now.year + 1)

# Bug 2: Legacy 32-bit signed timestamp check fails after Y2K38
if ts > 2147483647:
    print("ERROR: 32-bit timestamp overflow detected!", file=sys.stderr)
    sys.exit(2)

print(f"Renewal scheduled for {renewal.date().isoformat()}")
"""


def run_demo() -> TimeShiftReport:
    with tempfile.TemporaryDirectory(prefix="timeshift-demo-") as tmp:
        script = Path(tmp) / "billing_app.py"
        script.write_text(DEMO_TARGET_SCRIPT, encoding="utf-8")
        cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        return run_time_scenarios(cmd, list(SCENARIOS.keys()), use_docker=False)


def format_console(rep: TimeShiftReport, use_color: bool = True) -> str:
    c = lambda code: code if use_color else ""
    rst, b, d, red, grn, cyn = c("\x1b[0m"), c("\x1b[1m"), c("\x1b[2m"), c("\x1b[31m"), c("\x1b[32m"), c("\x1b[36m")
    lines = [
        "",
        f"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}",
        f"{b}  TimeShift {d}v{rep.version} ({rep.mode}){rst}",
        f"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}",
        f"  Scenarios : {rep.total_scenarios} | Passed: {grn}{rep.passed_count}{rst} | Failed: {red}{rep.failed_count}{rst}",
        "",
    ]
    for r in rep.results:
        badge = f"{grn}[PASS]{rst}" if r.passed else f"{red}[FAIL exit={r.exit_code}]{rst}"
        lines.append(f"  {badge}  {b}{r.scenario_name}{rst} {d}({r.shifted_utc} · TZ={r.tz} · {r.duration_ms}ms){rst}")
        if r.stdout_tail:
            lines.append(f"           {d}out: {r.stdout_tail.splitlines()[-1]}{rst}")
        if not r.passed and r.stderr_tail:
            lines.append(f"           {red}err: {r.stderr_tail.splitlines()[-1]}{rst}")
    lines.append(f"\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}")
    return "\n".join(lines)


def render_html(rep: TimeShiftReport) -> str:
    e = html.escape
    rows = "".join(
        f"<tr><td><span class='badge {'ok' if r.passed else 'fail'}'>{'PASS' if r.passed else 'FAIL'}</span></td>"
        f"<td><strong>{e(r.scenario_name)}</strong><div class='muted'>{e(r.shifted_utc)} ({e(r.tz)})</div></td>"
        f"<td class='mono'>{e(r.stderr_tail.splitlines()[-1] if not r.passed and r.stderr_tail else r.stdout_tail.splitlines()[-1] if r.stdout_tail else '—')}</td></tr>"
        for r in rep.results
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>TimeShift Report</title>
<style>
:root {{ --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }}
body {{ margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }}
.wrap {{ max-width:1080px; margin:0 auto; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th, td {{ text-align:left; padding:8px; border-bottom:1px solid var(--border); }}
.mono {{ font-family:ui-monospace,Menlo,monospace; font-size:12px; }}
.muted {{ color:var(--muted); font-size:12px; }}
.badge {{ font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }}
.badge.ok {{ background:rgba(34,197,94,.2); color:#4ade80; }}
.badge.fail {{ background:rgba(239,68,68,.22); color:#f87171; }}
</style></head><body><div class="wrap">
<div class="card"><h1>TimeShift Report ({rep.passed_count}/{rep.total_scenarios} passed)</h1><div class="muted">Mode: {e(rep.mode)}</div></div>
<div class="card"><table><thead><tr><th>Status</th><th>Time Scenario</th><th>Output / Failure</th></tr></thead><tbody>{rows}</tbody></table></div>
</div></body></html>"""


def write_json(rep: TimeShiftReport, path: str | Path) -> Path:
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(rep), indent=2), encoding="utf-8")
    return p


def write_html(rep: TimeShiftReport, path: str | Path) -> Path:
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_html(rep), encoding="utf-8")
    return p
