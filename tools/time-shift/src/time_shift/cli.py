from __future__ import annotations

import argparse
import sys

from . import __version__
from .runner import format_console, run_demo, run_time_scenarios, write_html, write_json
from .scenarios import SCENARIOS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="time-shift",
        description="Tests applications under shifted clocks (Leap Day, Y2K38, DST, month-end) locally or in Docker with libfaketime.",
    )
    parser.add_argument("--cmd", help="Command to execute under shifted system timestamps")
    parser.add_argument("--scenarios", default="all", help=f"Comma-separated scenarios or 'all': {', '.join(SCENARIOS)}")
    parser.add_argument("--docker", action="store_true", help="Run inside Docker container with libfaketime")
    parser.add_argument("--image", default="toolforge/time-shift:latest", help="Docker image with libfaketime")
    parser.add_argument("--demo", action="store_true", help="Run built-in billing app demo exposing Leap Day & Y2K38 bugs")
    parser.add_argument("--html", metavar="PATH", help="Write HTML report")
    parser.add_argument("--json", metavar="PATH", help="Write JSON report")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("-v", "--version", action="version", version=__version__)

    args = parser.parse_args(argv)

    if args.demo:
        rep = run_demo()
    elif args.cmd:
        sids = list(SCENARIOS.keys()) if args.scenarios == "all" else [s.strip() for s in args.scenarios.split(",") if s.strip()]
        for s in sids:
            if s not in SCENARIOS:
                print(f"[time-shift] Unknown scenario '{s}'. Available: {', '.join(SCENARIOS)}", file=sys.stderr)
                return 2
        rep = run_time_scenarios(args.cmd, sids, docker_image=args.image, use_docker=args.docker)
    else:
        parser.print_help()
        return 2

    print(format_console(rep, use_color=not args.no_color))
    if args.json:
        print(f"  [time-shift] JSON saved to {write_json(rep, args.json)}", file=sys.stderr)
    if args.html:
        print(f"  [time-shift] HTML saved to {write_html(rep, args.html)}", file=sys.stderr)

    return 1 if rep.failed_count > 0 and not args.demo else 0
