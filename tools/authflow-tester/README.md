# AuthFlow Tester (`@toolforge/authflow-tester`)

Defensive **Playwright + Node.js** QA & security auditor for authentication, session hygiene, and RBAC boundaries on web applications you own.

## Automated Checks

- `AUTH-001` — Protected routes reject unauthenticated access
- `AUTH-002` — Login flow establishes an authenticated session
- `AUTH-003` — Session cookie security flags (`HttpOnly`, `SameSite`, `Secure` on HTTPS)
- `AUTH-004` — Session ID rotation upon login (prevents session fixation)
- `AUTH-005` — Vertical RBAC check (standard user receives `403` on admin routes)
- `AUTH-006` — Server-side logout invalidation (replaying pre-logout cookie fails)

## Usage

```bash
# Built-in comparison demo (Hardened 100/100 vs Flawed auth app)
npm run demo:authflow-tester

# Run against your own staging app via JSON config
npm run authflow-tester -- --config ./auth-flow.json --html ./reports/auth.html --fail-under 90
```
