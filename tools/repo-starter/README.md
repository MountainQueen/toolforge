# RepoStarter (`@toolforge/repo-starter`)

Zero-dependency **TypeScript CLI** that scaffolds production-ready open-source repositories with **hardened GitHub Actions CI/CD**, unit tests, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, and optional **multi-stage Dockerfiles**.

## Supported Templates

- `node-ts` — Node.js 22 + TypeScript + `node:test` + GitHub Actions
- `go-cli` — Go 1.22 + `cmd/` & `internal/` + `go test` + GitHub Actions
- `python-cli` — Python 3.11+ `pyproject.toml` + `src/` + `unittest` + GitHub Actions
- `dotnet-cli` — C# / .NET 8 + GitHub Actions
- `rust-cli` — Rust Cargo + unit tests + GitHub Actions

## Usage

```bash
# List available templates
npm run demo:repo-starter

# Generate a new Go CLI repository with Docker & git init
npm run repo-starter -- create my-service --template go-cli --docker --git-init --out /tmp
```
