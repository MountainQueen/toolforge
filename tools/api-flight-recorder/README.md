# API Flight Recorder (`@toolforge/api-flight-recorder`)

A **Node.js 22 + native SQLite (`node:sqlite`)** HTTP recording proxy, automatic PII/secret redactor, and regression replay runner.

## Usage

```bash
# Built-in demo: records live v1 traffic into SQLite, redacts secrets/PII, replays against v2
npm run demo:api-flight-recorder

# Record live traffic into SQLite
npm run api-flight-recorder -- record --target http://localhost:3000 --db ./flight.sqlite --port 8088

# Replay recorded traffic against staging/v2 and fail CI on status or JSON schema regressions
npm run api-flight-recorder -- replay --db ./flight.sqlite --target http://localhost:4000 --fail-on-regression
```
