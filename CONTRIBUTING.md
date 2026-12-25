# Contributing to ToolForge

ToolForge is structured as an npm workspaces monorepo where each tool lives under `tools/<tool-name>/`.

## Adding a New Tool

1. Create a folder `tools/<tool-name>/`.
2. Add a `package.json` with standard workspace scripts:
   - `build`
   - `typecheck`
   - `test`
   - `clean`
3. Extend `../../tsconfig.base.json` in your tool's `tsconfig.json` (for TypeScript tools).
4. Include a `README.md` documenting installation, CLI flags, and examples.
5. Add the tool to the root `README.md` table and optionally expose a convenience script in root `package.json`.

## Local Verification

```bash
npm install
npm run typecheck
npm run build
npm test
```
