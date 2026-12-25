from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DependencySpec:
    ecosystem: str  # npm | pip | go | nuget | rust
    name: str
    version: str
    manifest: str
    is_dev: bool = False


_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:[=<>!~]=?\s*([A-Za-z0-9_.\-*]+))?")
_GO_REQ_RE = re.compile(r"^\s*([A-Za-z0-9.\-/_]+)\s+v([0-9][^\s]*)")
_CARGO_DEP_RE = re.compile(r'^\s*([A-Za-z0-9_\-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")')


def _clean_version(raw: str) -> str:
    return raw.strip().lstrip("^~>=<v ").split(",")[0].strip() or "*"


def parse_package_json(path: Path) -> list[DependencySpec]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps: list[DependencySpec] = []
    for section, is_dev in (("dependencies", False), ("devDependencies", True)):
        for name, ver in (data.get(section) or {}).items():
            deps.append(DependencySpec("npm", name, _clean_version(str(ver)), str(path), is_dev))
    return deps


def parse_requirements_txt(path: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_RE.match(line)
        if m:
            deps.append(DependencySpec("pip", m.group(1), _clean_version(m.group(2) or "*"), str(path)))
    return deps


def parse_go_mod(path: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    in_block = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        target = line[8:].strip() if line.startswith("require ") else (line if in_block else "")
        if not target:
            continue
        m = _GO_REQ_RE.match(target)
        if m:
            deps.append(DependencySpec("go", m.group(1), m.group(2), str(path)))
    return deps


def parse_csproj(path: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8"))
    except ET.ParseError:
        return deps
    for elem in root.iter():
        if elem.tag.endswith("PackageReference"):
            name = elem.attrib.get("Include") or elem.attrib.get("Update")
            ver = elem.attrib.get("Version") or "*"
            if name:
                deps.append(DependencySpec("nuget", name, _clean_version(ver), str(path)))
    return deps


def parse_cargo_toml(path: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    in_deps = False
    is_dev = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            sec = line.strip("[] ").lower()
            in_deps = sec in ("dependencies", "dev-dependencies", "build-dependencies")
            is_dev = sec != "dependencies"
            continue
        if not in_deps or not line:
            continue
        m = _CARGO_DEP_RE.match(line)
        if m:
            ver = m.group(2) or m.group(3) or "*"
            deps.append(DependencySpec("rust", m.group(1), _clean_version(ver), str(path), is_dev))
    return deps


SKIP_DIRS = {".git", "node_modules", "dist", "target", "bin", "obj", ".venv", "__pycache__"}


def discover_dependencies(root_path: str | Path) -> list[DependencySpec]:
    root = Path(root_path).resolve()
    deps: list[DependencySpec] = []

    def walk(directory: Path) -> None:
        for entry in sorted(directory.iterdir()):
            if entry.is_dir():
                if entry.name not in SKIP_DIRS:
                    walk(entry)
                continue
            name = entry.name.lower()
            if name == "package.json":
                deps.extend(parse_package_json(entry))
            elif name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
                deps.extend(parse_requirements_txt(entry))
            elif name == "go.mod":
                deps.extend(parse_go_mod(entry))
            elif name.endswith(".csproj"):
                deps.extend(parse_csproj(entry))
            elif name == "cargo.toml":
                deps.extend(parse_cargo_toml(entry))

    if root.is_file():
        n = root.name.lower()
        if n == "package.json":
            return parse_package_json(root)
        if n.endswith(".txt"):
            return parse_requirements_txt(root)
        if n == "go.mod":
            return parse_go_mod(root)
        if n.endswith(".csproj"):
            return parse_csproj(root)
        if n == "cargo.toml":
            return parse_cargo_toml(root)
        return []

    walk(root)
    return deps
