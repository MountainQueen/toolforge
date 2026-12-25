# LogSanitizer (`@toolforge/log-sanitizer`)

High-speed **Rust + Regex** CLI & library for scanning and redacting **secrets** (AWS keys, GitHub/Slack/API tokens, JWTs, Bearer headers, DB URI passwords, private keys) and **PII** (emails, Luhn-verified credit cards, SSNs, IPv4 addresses) in log files, directories, and `stdin` pipelines.

## Usage

```bash
# Built-in dirty production log demo
npm run demo:log-sanitizer

# Scan logs in CI (fails with exit code 1 on any secret/PII leak)
./tools/log-sanitizer/target/release/log-sanitizer scan ./logs --mask-ip --fail-on-findings

# Sanitize a log file with deterministic pseudonymization hashes
./tools/log-sanitizer/target/release/log-sanitizer sanitize ./raw.log --out ./clean.log --hash --mask-ip
```
