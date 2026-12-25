from __future__ import annotations

import argparse
import sys

from . import __version__
from .analyzer import compare_environments
from .parsers import load_config_file
from .reporters import format_console, write_html, write_json


def create_demo_configs() -> dict[str, dict[str, object]]:
    return {
        "dev": {
            "APP_NAME": "billing-api",
            "DEBUG": True,
            "PORT": 3000,
            "DATABASE_URL": "postgres://localhost:5432/billing_dev",
            "JWT_SECRET": "shared-dev-secret-999",
            "STRIPE_API_KEY": "sk_test_devkey123456",
            "FEATURE_NEW_CHECKOUT": True,
            "RATE_LIMIT_RPM": 1000,
        },
        "staging": {
            "APP_NAME": "billing-api",
            "DEBUG": False,
            "PORT": 8080,
            "DATABASE_URL": "postgres://staging-db.internal:5432/billing",
            "JWT_SECRET": "staging-unique-jwt-secret-987654321",
            "STRIPE_API_KEY": "sk_test_stagingkey987654",
            "RATE_LIMIT_RPM": 500,
        },
        "prod": {
            "APP_NAME": "billing-api",
            "DEBUG": True,  # Critical prod mistake!
            "PORT": "8080",  # Type mismatch (str vs int)!
            "DATABASE_URL": "postgres://127.0.0.1:5432/billing_prod",  # Localhost in prod!
            "JWT_SECRET": "shared-dev-secret-999",  # Reused dev secret!
            "STRIPE_API_KEY": "changeme",  # Placeholder secret!
            "RATE_LIMIT_RPM": 300,
            # FEATURE_NEW_CHECKOUT missing in prod!
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="config-diff",
        description="Compare dev, staging, and production configurations (.env, JSON, YAML, TOML, INI) and detect drift & security mistakes.",
    )
    parser.add_argument(
        "--env",
        action="append",
        metavar="NAME=PATH",
        help="Environment config mapping, e.g. --env dev=.env.dev --env prod=.env.prod (repeatable)",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in dev/staging/prod drift demo")
    parser.add_argument("--reveal", action="store_true", help="Show unmasked secret values in output")
    parser.add_argument("--html", metavar="PATH", help="Write dark-mode HTML diff matrix")
    parser.add_argument("--json", metavar="PATH", help="Write JSON report")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit 1 if any critical finding exists")
    parser.add_argument("--fail-on-drift", action="store_true", help="Exit 1 if any missing key or type mismatch exists")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("-v", "--version", action="version", version=__version__)

    args = parser.parse_args(argv)

    if args.demo:
        configs = create_demo_configs()
    elif args.env and len(args.env) >= 2:
        configs = {}
        for item in args.env:
            if "=" not in item:
                print(f"[config-diff] Invalid --env format '{item}'. Use NAME=PATH.", file=sys.stderr)
                return 2
            name, filepath = item.split("=", 1)
            configs[name.strip()] = load_config_file(filepath.strip())
    else:
        parser.print_help()
        return 2

    report = compare_environments(configs, reveal_secrets=args.reveal)
    print(format_console(report, use_color=not args.no_color))

    if args.json:
        p = write_json(report, args.json)
        print(f"  [config-diff] JSON report saved to {p}", file=sys.stderr)
    if args.html:
        p = write_html(report, args.html)
        print(f"  [config-diff] HTML report saved to {p}", file=sys.stderr)

    if args.fail_on_critical and report.critical_findings > 0:
        return 1
    if args.fail_on_drift and (report.missing_keys > 0 or report.type_mismatches > 0):
        return 1
    return 0
