from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import TOOL_NAME, __version__

SECRET_KEY_FRAGMENTS = (
    "secret",
    "password",
    "passwd",
    "pwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "auth",
    "jwt",
    "dsn",
    "connection_string",
)

WEAK_SECRET_VALUES = {
    "changeme",
    "secret",
    "password",
    "123456",
    "admin",
    "test",
    "test123",
    "dev-secret",
    "dev_secret",
    "todo",
    "replace-me",
    "xxx",
}


@dataclass
class DriftFinding:
    rule_id: str
    severity: str  # critical | high | medium | low
    key: str
    env: str
    title: str
    detail: str
    recommendation: str


@dataclass
class KeyMatrixRow:
    key: str
    is_secret: bool
    status: str  # match | diff | missing | type-mismatch
    values: dict[str, str | None] = field(default_factory=dict)
    types: dict[str, str | None] = field(default_factory=dict)


@dataclass
class ConfigDiffReport:
    tool: str
    version: str
    generated_at_utc: str
    environments: list[str]
    total_keys: int
    identical_keys: int
    diff_keys: int
    missing_keys: int
    type_mismatches: int
    critical_findings: int
    high_findings: int
    rows: list[KeyMatrixRow]
    findings: list[DriftFinding]


def is_secret_key(key: str) -> bool:
    low = key.lower()
    return any(frag in low for frag in SECRET_KEY_FRAGMENTS)


def is_prod_env(env_name: str) -> bool:
    low = env_name.lower()
    return low in ("prod", "production", "prd", "live") or "prod" in low


def is_dev_env(env_name: str) -> bool:
    low = env_name.lower()
    return low in ("dev", "development", "local") or "dev" in low


def format_value(val: Any, secret: bool, reveal: bool) -> str:
    if val is None:
        return "null"
    text = str(val)
    if secret and not reveal:
        if len(text) <= 4:
            return "••••"
        return f"••••••{text[-3:]}"
    return text


def value_type_name(val: Any) -> str:
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if val is None:
        return "null"
    return "str"


def compare_environments(
    env_configs: dict[str, dict[str, Any]],
    reveal_secrets: bool = False,
) -> ConfigDiffReport:
    envs = list(env_configs.keys())
    all_keys = sorted({k for cfg in env_configs.values() for k in cfg.keys()})

    rows: list[KeyMatrixRow] = []
    findings: list[DriftFinding] = []
    identical = 0
    diff_count = 0
    missing_count = 0
    type_mismatch_count = 0

    for key in all_keys:
        secret = is_secret_key(key)
        present_envs = [e for e in envs if key in env_configs[e]]
        missing_envs = [e for e in envs if key not in env_configs[e]]

        raw_vals = {e: env_configs[e][key] for e in present_envs}
        type_set = {value_type_name(v) for v in raw_vals.values() if v is not None}
        val_set = {repr(v) for v in raw_vals.values()}

        if missing_envs:
            status = "missing"
            missing_count += 1
            for m_env in missing_envs:
                sev = "critical" if is_prod_env(m_env) else "medium"
                findings.append(
                    DriftFinding(
                        rule_id="CD-001",
                        severity=sev,
                        key=key,
                        env=m_env,
                        title=f"Key `{key}` missing in {m_env}",
                        detail=f"Defined in {', '.join(present_envs)} but absent in {m_env}.",
                        recommendation=f"Add `{key}` to the {m_env} configuration or remove it if obsolete.",
                    )
                )
        elif len(type_set) > 1:
            status = "type-mismatch"
            type_mismatch_count += 1
            findings.append(
                DriftFinding(
                    rule_id="CD-002",
                    severity="high",
                    key=key,
                    env=",".join(envs),
                    title=f"Type mismatch for `{key}`",
                    detail="Types vary across environments: "
                    + ", ".join(f"{e}={value_type_name(raw_vals[e])}" for e in present_envs),
                    recommendation=f"Normalize `{key}` to a consistent scalar type across all environments.",
                )
            )
        elif len(val_set) > 1:
            status = "diff"
            diff_count += 1
        else:
            status = "match"
            identical += 1

        # Security & Production guardrails
        for env_name, val in raw_vals.items():
            sval = str(val).strip()
            low_key = key.lower()
            low_val = sval.lower()

            if is_prod_env(env_name) and ("debug" in low_key) and low_val in ("true", "1", "yes", "debug"):
                findings.append(
                    DriftFinding(
                        rule_id="CD-003",
                        severity="critical",
                        key=key,
                        env=env_name,
                        title=f"Debug mode enabled in {env_name}",
                        detail=f"`{key}` is set to `{sval}` in production.",
                        recommendation=f"Set `{key}=false` (or `info`/`warn`) in {env_name}.",
                    )
                )

            if not is_dev_env(env_name) and any(h in low_val for h in ("localhost", "127.0.0.1", "0.0.0.0")):
                findings.append(
                    DriftFinding(
                        rule_id="CD-004",
                        severity="high" if is_prod_env(env_name) else "medium",
                        key=key,
                        env=env_name,
                        title=f"Localhost address in {env_name}",
                        detail=f"`{key}` points to a local address (`{format_value(val, secret, reveal_secrets)}`).",
                        recommendation=f"Replace localhost/loopback host in `{key}` with the {env_name} service endpoint.",
                    )
                )

            if secret and (low_val in WEAK_SECRET_VALUES or (is_prod_env(env_name) and len(sval) < 12 and sval != "")):
                findings.append(
                    DriftFinding(
                        rule_id="CD-005",
                        severity="critical" if is_prod_env(env_name) else "medium",
                        key=key,
                        env=env_name,
                        title=f"Weak or placeholder secret in {env_name}",
                        detail=f"Secret key `{key}` appears to use a weak or placeholder value.",
                        recommendation=f"Rotate `{key}` to a high-entropy secret stored in a secret manager.",
                    )
                )

        # Detect secret reuse between dev and prod
        if secret:
            dev_vals = {str(raw_vals[e]) for e in present_envs if is_dev_env(e) and str(raw_vals[e]).strip()}
            for p_env in present_envs:
                if is_prod_env(p_env) and str(raw_vals[p_env]) in dev_vals:
                    findings.append(
                        DriftFinding(
                            rule_id="CD-006",
                            severity="critical",
                            key=key,
                            env=p_env,
                            title=f"Secret `{key}` is identical in dev and {p_env}",
                            detail="Reusing development credentials in production exposes prod if dev leaks.",
                            recommendation=f"Generate a unique secret for `{key}` in {p_env} immediately.",
                        )
                    )

        rows.append(
            KeyMatrixRow(
                key=key,
                is_secret=secret,
                status=status,
                values={e: (format_value(env_configs[e][key], secret, reveal_secrets) if key in env_configs[e] else None) for e in envs},
                types={e: (value_type_name(env_configs[e][key]) if key in env_configs[e] else None) for e in envs},
            )
        )

    return ConfigDiffReport(
        tool=TOOL_NAME,
        version=__version__,
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        environments=envs,
        total_keys=len(all_keys),
        identical_keys=identical,
        diff_keys=diff_count,
        missing_keys=missing_count,
        type_mismatches=type_mismatch_count,
        critical_findings=sum(1 for f in findings if f.severity == "critical"),
        high_findings=sum(1 for f in findings if f.severity == "high"),
        rows=rows,
        findings=findings,
    )
