from __future__ import annotations

import configparser
import json
import tomllib
from pathlib import Path
from typing import Any


def _coerce_scalar(raw: str) -> Any:
    val = raw.strip()
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    try:
        if val.isdigit() or (val.startswith("-") and val[1:].isdigit()):
            return int(val)
        return float(val)
    except ValueError:
        return val


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                out.update(_flatten(v, key))
            else:
                out[key] = v
    else:
        if prefix:
            out[prefix] = obj
    return out


def parse_env_text(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key:
            result[key] = _coerce_scalar(val)
    return result


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Minimal zero-dependency YAML mapping parser for nested config files."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().strip('"').strip("'")
        val = val.strip()
        if " #" in val:
            val = val.split(" #", 1)[0].strip()

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if val == "":
            nested: dict[str, Any] = {}
            parent[key] = nested
            stack.append((indent, nested))
        else:
            parent[key] = _coerce_scalar(val)

    return _flatten(root)


def parse_config_text(text: str, ext: str) -> dict[str, Any]:
    ext = ext.lower()
    if ext == ".json":
        return _flatten(json.loads(text))
    if ext == ".toml":
        return _flatten(tomllib.loads(text))
    if ext in (".yml", ".yaml"):
        return parse_yaml_subset(text)
    if ext == ".ini":
        cp = configparser.ConfigParser()
        cp.read_string(text)
        flat: dict[str, Any] = {}
        for section in cp.sections():
            for k, v in cp.items(section):
                flat[f"{section}.{k}"] = _coerce_scalar(v)
        return flat
    return parse_env_text(text)


def load_config_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Config file not found: {p}")
    ext = p.suffix.lower()
    if p.name.startswith(".env") or ".env" in p.name:
        ext = ".env"
    return parse_config_text(p.read_text(encoding="utf-8"), ext)
