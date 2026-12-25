# DependencyRadar (`@toolforge/dependency-radar`)

Zero-dependency **Python 3.11+ CLI** that scans multi-ecosystem manifests (`package.json`, `requirements.txt`, `go.mod`, `*.csproj`, `Cargo.toml`) and queries the **GitHub Advisory Database REST API** (`api.github.com/advisories`), combined with supply-chain heuristics (typosquatting detection, unpinned wildcards, insecure URLs) and **SARIF 2.1.0 / HTML / JSON** reports.

## Usage

```bash
# Built-in demo (CVEs + typosquatting + unpinned wildcard)
npm run demo:dependency-radar

# Scan any repository against live GitHub Advisory Database API
PYTHONPATH=tools/dependency-radar/src python3 -m dependency_radar . --sarif ./reports/deps.sarif --fail-on high
```
