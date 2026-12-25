from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import TOOL_NAME, __version__
from .parsers import DependencySpec

GH_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pip": "pip",
    "go": "go",
    "nuget": "nuget",
    "rust": "rust",
}

POPULAR_PACKAGES = {
    "npm": ("lodash", "express", "axios", "react", "typescript", "chalk", "webpack", "playwright"),
    "pip": ("requests", "urllib3", "django", "flask", "numpy", "pandas", "fastapi", "pydantic"),
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "info": 0}


@dataclass
class AdvisoryAlert:
    id: str  # GHSA / CVE / HYGIENE rule id
    cve_id: str | None
    ecosystem: str
    package: str
    installed_version: str
    severity: str  # critical | high | medium | low
    summary: str
    patched_version: str | None
    url: str | None
    manifest: str
    source: str  # github-advisory-api | offline-db | supply-chain-heuristic


@dataclass
class RadarReport:
    tool: str
    version: str
    target: str
    scanned_at_utc: str
    mode: str  # live-github-api | offline | demo
    total_dependencies: int
    ecosystems: dict[str, int]
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    alerts: list[AdvisoryAlert] = field(default_factory=list)
    api_errors: list[str] = field(default_factory=list)


def _parse_ver_tuple(v: str) -> tuple[int, ...] | None:
    nums = re.findall(r"\d+", v)
    if not nums:
        return None
    return tuple(int(x) for x in nums[:4])


def version_matches_range(installed: str, vulnerable_range: str) -> bool:
    inst = _parse_ver_tuple(installed)
    if inst is None or not vulnerable_range:
        return True
    clauses = [c.strip() for c in vulnerable_range.split(",") if c.strip()]
    for clause in clauses:
        m = re.match(r"^(<=|>=|<|>|=)?\s*v?([0-9][0-9.]*)", clause)
        if not m:
            continue
        op = m.group(1) or "="
        bound = _parse_ver_tuple(m.group(2))
        if bound is None:
            continue
        # Pad tuples to equal length
        max_len = max(len(inst), len(bound))
        a = inst + (0,) * (max_len - len(inst))
        b = bound + (0,) * (max_len - len(bound))
        if op == "<" and not (a < b):
            return False
        if op == "<=" and not (a <= b):
            return False
        if op == ">" and not (a > b):
            return False
        if op == ">=" and not (a >= b):
            return False
        if op == "=" and not (a == b):
            return False
    return True


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def query_github_advisories(
    ecosystem: str,
    package: str,
    token: str | None = None,
    timeout: float = 8.0,
) -> list[dict]:
    gh_eco = GH_ECOSYSTEM_MAP.get(ecosystem)
    if not gh_eco:
        return []
    qs = urllib.parse.urlencode({"ecosystem": gh_eco, "affects": package, "per_page": 20})
    url = f"https://api.github.com/advisories?{qs}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"ToolForge-DependencyRadar/{__version__}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    tok = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# Compact offline baseline advisories for instant demo & offline validation
OFFLINE_ADVISORIES: dict[tuple[str, str], list[dict]] = {
    ("npm", "lodash"): [
        {
            "ghsa_id": "GHSA-35jh-r3h4-6jhm",
            "cve_id": "CVE-2021-23337",
            "severity": "high",
            "summary": "Command Injection in lodash template function",
            "html_url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
            "vulnerabilities": [{"vulnerable_version_range": "< 4.17.21", "first_patched_version": "4.17.21"}],
        }
    ],
    ("pip", "urllib3"): [
        {
            "ghsa_id": "GHSA-34jh-p97f-mpxf",
            "cve_id": "CVE-2024-37891",
            "severity": "medium",
            "summary": "urllib3 Proxy-Authorization header not stripped on cross-origin redirects",
            "html_url": "https://github.com/advisories/GHSA-34jh-p97f-mpxf",
            "vulnerabilities": [{"vulnerable_version_range": "< 2.2.2", "first_patched_version": "2.2.2"}],
        }
    ],
    ("nuget", "System.Security.Cryptography.Pkcs"): [
        {
            "ghsa_id": "GHSA-846f-f764-76mx",
            "cve_id": "CVE-2025-55315",
            "severity": "high",
            "summary": "Vulnerability in System.Security.Cryptography.Pkcs prior to patched 10.0.x",
            "html_url": "https://github.com/advisories/GHSA-846f-f764-76mx",
            "vulnerabilities": [{"vulnerable_version_range": "< 10.0.1", "first_patched_version": "10.0.16"}],
        }
    ],
}


def scan_dependencies(
    target: str,
    deps: list[DependencySpec],
    use_live_api: bool = True,
    token: str | None = None,
    mode: str = "live-github-api",
    fetcher: Callable[[str, str], list[dict]] | None = None,
) -> RadarReport:
    alerts: list[AdvisoryAlert] = []
    api_errors: list[str] = []
    eco_counts: dict[str, int] = {}
    cache: dict[tuple[str, str], list[dict]] = {}

    for dep in deps:
        eco_counts[dep.ecosystem] = eco_counts.get(dep.ecosystem, 0) + 1

        # 1. Supply-chain hygiene heuristics
        if dep.version in ("*", "latest", ""):
            alerts.append(
                AdvisoryAlert(
                    id="SUP-001",
                    cve_id=None,
                    ecosystem=dep.ecosystem,
                    package=dep.name,
                    installed_version=dep.version or "*",
                    severity="medium",
                    summary="Unpinned wildcard or `latest` version constraint",
                    patched_version="Pin an explicit SemVer range + lockfile",
                    url=None,
                    manifest=dep.manifest,
                    source="supply-chain-heuristic",
                )
            )

        if dep.version.startswith(("http://", "git://", "git+http://")):
            alerts.append(
                AdvisoryAlert(
                    id="SUP-002",
                    cve_id=None,
                    ecosystem=dep.ecosystem,
                    package=dep.name,
                    installed_version=dep.version,
                    severity="high",
                    summary="Insecure unencrypted git/HTTP dependency URL",
                    patched_version="Use registry SemVer package or pinned HTTPS commit",
                    url=None,
                    manifest=dep.manifest,
                    source="supply-chain-heuristic",
                )
            )

        # Typosquatting check (edit distance == 1 from popular package)
        for pop in POPULAR_PACKAGES.get(dep.ecosystem, ()):
            if dep.name.lower() != pop and _levenshtein(dep.name.lower(), pop) == 1:
                alerts.append(
                    AdvisoryAlert(
                        id="SUP-003",
                        cve_id=None,
                        ecosystem=dep.ecosystem,
                        package=dep.name,
                        installed_version=dep.version,
                        severity="critical",
                        summary=f"Potential typosquatting package `{dep.name}` (1 edit from popular `{pop}`)",
                        patched_version=f"Verify package authenticity; did you mean `{pop}`?",
                        url=None,
                        manifest=dep.manifest,
                        source="supply-chain-heuristic",
                    )
                )

        # 2. Advisory check (GitHub Advisory API or offline DB)
        key = (dep.ecosystem, dep.name)
        if key not in cache:
            if fetcher is not None:
                cache[key] = fetcher(dep.ecosystem, dep.name)
            elif use_live_api:
                try:
                    cache[key] = query_github_advisories(dep.ecosystem, dep.name, token=token)
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    api_errors.append(f"{dep.ecosystem}/{dep.name}: {exc}")
                    cache[key] = OFFLINE_ADVISORIES.get(key, [])
            else:
                cache[key] = OFFLINE_ADVISORIES.get(key, [])

        for adv in cache[key]:
            vulns = adv.get("vulnerabilities") or [{}]
            matched = False
            patched: str | None = None
            for v in vulns:
                rng = v.get("vulnerable_version_range") or ""
                if version_matches_range(dep.version, rng):
                    matched = True
                    patched = v.get("first_patched_version")
                    break
            if not matched:
                continue

            sev = str(adv.get("severity") or "medium").lower()
            if sev == "moderate":
                sev = "medium"
            alerts.append(
                AdvisoryAlert(
                    id=str(adv.get("ghsa_id") or "GHSA-UNKNOWN"),
                    cve_id=adv.get("cve_id"),
                    ecosystem=dep.ecosystem,
                    package=dep.name,
                    installed_version=dep.version,
                    severity=sev,
                    summary=str(adv.get("summary") or "Known vulnerability"),
                    patched_version=str(patched) if patched else None,
                    url=adv.get("html_url"),
                    manifest=dep.manifest,
                    source="github-advisory-api" if (use_live_api and not api_errors) else "offline-db",
                )
            )

    alerts.sort(key=lambda a: (-SEVERITY_RANK.get(a.severity, 0), a.package.lower()))

    return RadarReport(
        tool=TOOL_NAME,
        version=__version__,
        target=target,
        scanned_at_utc=datetime.now(timezone.utc).isoformat(),
        mode=mode,
        total_dependencies=len(deps),
        ecosystems=eco_counts,
        critical_count=sum(1 for a in alerts if a.severity == "critical"),
        high_count=sum(1 for a in alerts if a.severity == "high"),
        medium_count=sum(1 for a in alerts if a.severity == "medium"),
        low_count=sum(1 for a in alerts if a.severity == "low"),
        alerts=alerts,
        api_errors=api_errors,
    )
