from __future__ import annotations

import argparse
import sys

from . import __version__
from .advisories import SEVERITY_RANK, scan_dependencies
from .parsers import DependencySpec, discover_dependencies
from .reporters import format_console, render_html, write_json, write_sarif, write_text


def demo_dependencies() -> list[DependencySpec]:
    return [
        DependencySpec("npm", "lodash", "4.17.19", "demo/package.json"),
        DependencySpec("npm", "expresss", "4.18.2", "demo/package.json"),  # typosquatting!
        DependencySpec("npm", "chalk", "*", "demo/package.json"),  # unpinned wildcard!
        DependencySpec("pip", "urllib3", "2.0.7", "demo/requirements.txt"),
        DependencySpec("nuget", "System.Security.Cryptography.Pkcs", "8.0.1", "demo/App.csproj"),
        DependencySpec("rust", "serde", "1.0.210", "demo/Cargo.toml"),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dependency-radar",
        description="Scans multi-ecosystem manifests and checks vulnerabilities via the GitHub Advisory Database API.",
    )
    parser.add_argument("target", nargs="?", default=".", help="Repository directory or manifest file")
    parser.add_argument("--offline", action="store_true", help="Skip live GitHub API calls and use offline advisories + heuristics")
    parser.add_argument("--token", help="GitHub personal access token (defaults to GITHUB_TOKEN env var)")
    parser.add_argument("--demo", action="store_true", help="Run built-in multi-ecosystem vulnerability & typosquatting demo")
    parser.add_argument("--json", metavar="PATH", help="Write JSON report")
    parser.add_argument("--html", metavar="PATH", help="Write HTML report")
    parser.add_argument("--sarif", metavar="PATH", help="Write SARIF 2.1.0 report for GitHub Code Scanning")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="Exit 1 if any alert >= severity")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("-v", "--version", action="version", version=__version__)

    args = parser.parse_args(argv)

    if args.demo:
        report = scan_dependencies("demo-workspace", demo_dependencies(), use_live_api=False, mode="demo")
    else:
        deps = discover_dependencies(args.target)
        report = scan_dependencies(
            args.target,
            deps,
            use_live_api=not args.offline,
            token=args.token,
            mode="offline" if args.offline else "live-github-api",
        )

    print(format_console(report, use_color=not args.no_color))

    if args.json:
        print(f"  [dependency-radar] JSON saved to {write_json(report, args.json)}", file=sys.stderr)
    if args.html:
        print(f"  [dependency-radar] HTML saved to {write_text(render_html(report), args.html)}", file=sys.stderr)
    if args.sarif:
        print(f"  [dependency-radar] SARIF saved to {write_sarif(report, args.sarif)}", file=sys.stderr)

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(a.severity, 0) >= threshold for a in report.alerts):
            return 1
    return 0
