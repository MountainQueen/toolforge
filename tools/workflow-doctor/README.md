# WorkflowDoctor (`@toolforge/workflow-doctor`)

Zero-dependency **TypeScript / YAML** static analyzer and optimizer for **GitHub Actions** workflows.

## What It Audits

- **Security**: `permissions: write-all` / missing `permissions:`, `pull_request_target` + untrusted checkout hazard, shell expression injection (`${{ github.event.pull_request.title }}` inside `run:`), mutable `@main`/`@latest` action refs, unpinned third-party actions, hardcoded secret patterns.
- **Performance**: Missing `concurrency:` with `cancel-in-progress: true`, missing built-in `cache:` on `setup-node`/`setup-python`/`setup-go`, `npm install` vs `npm ci`.
- **Reliability**: Missing `timeout-minutes`, deprecated runner images (`ubuntu-20.04`, etc.), outdated `@v1`–`@v3` actions, removed `::set-output` commands.

## Usage

```bash
# Built-in demo (Hardened CI vs Legacy Deploy Pipeline)
npm run demo:workflow-doctor

# Audit a repository's .github/workflows/ or a specific YAML file
npm run workflow-doctor -- ./path/to/repo --html ./reports/wf.html --fail-under 80
```
