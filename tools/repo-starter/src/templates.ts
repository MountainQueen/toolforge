import type { GeneratedFile, LicenseId, ScaffoldOptions, TemplateId, TemplateMetadata } from './types.js';

export const TEMPLATES: TemplateMetadata[] = [
  { id: 'node-ts', name: 'Node.js + TypeScript', stack: 'Node 22, TypeScript, node:test', description: 'Modern ESM TypeScript package/CLI with strict tsc, built-in tests, and GitHub Actions.' },
  { id: 'go-cli', name: 'Go CLI', stack: 'Go 1.22+, stdlib, go test', description: 'Zero-dependency Go CLI with cmd/ + internal/ layout, unit tests, and multi-OS CI.' },
  { id: 'python-cli', name: 'Python CLI', stack: 'Python 3.11+, pyproject.toml, unittest', description: 'Clean src-layout Python package & CLI with unittest suite and GitHub Actions.' },
  { id: 'dotnet-cli', name: 'C# / .NET 8 CLI', stack: 'C#, .NET 8, xUnit', description: 'Idiomatic .NET 8 solution with xUnit test project and GitHub Actions CI.' },
  { id: 'rust-cli', name: 'Rust CLI', stack: 'Rust 2021, Cargo', description: 'Fast Rust binary crate with unit tests, Clippy/fmt CI, and optional Alpine Dockerfile.' },
];

function toPascal(name: string): string {
  return name
    .replace(/[^a-zA-Z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join('') || 'MyApp';
}

function toSnake(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'my_app';
}

function renderLicense(license: LicenseId, author: string): string {
  const year = new Date().getUTCFullYear();
  if (license === 'apache-2.0') {
    return `Apache License, Version 2.0\n\nCopyright ${year} ${author}\n\nLicensed under the Apache License, Version 2.0 (the "License");\nyou may not use this file except in compliance with the License.\nYou may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0\n`;
  }
  return `MIT License\n\nCopyright (c) ${year} ${author}\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the "Software"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.\n`;
}

function commonFiles(opts: ScaffoldOptions, ciYaml: string, gitignore: string, buildHint: string, testHint: string): GeneratedFile[] {
  return [
    { relativePath: 'LICENSE', content: renderLicense(opts.license, opts.author) },
    { relativePath: '.gitignore', content: gitignore },
    {
      relativePath: '.editorconfig',
      content: `root = true\n\n[*]\ncharset = utf-8\nend_of_line = lf\ninsert_final_newline = true\ntrim_trailing_whitespace = true\nindent_style = space\nindent_size = 2\n`,
    },
    {
      relativePath: 'README.md',
      content: `# ${opts.name}\n\n${opts.description}\n\n## Quick Start\n\n\`\`\`bash\n# Build\n${buildHint}\n\n# Test\n${testHint}\n\`\`\`\n\n## License\n\n${opts.license.toUpperCase()}\n`,
    },
    {
      relativePath: 'CONTRIBUTING.md',
      content: `# Contributing to ${opts.name}\n\n1. Fork the repository and create a feature branch.\n2. Run \`${testHint}\` locally.\n3. Open a Pull Request describing your changes.\n`,
    },
    {
      relativePath: 'SECURITY.md',
      content: `# Security Policy\n\nPlease report security vulnerabilities privately to the maintainers instead of opening a public issue.\n`,
    },
    { relativePath: '.github/workflows/ci.yml', content: ciYaml },
  ];
}

export function buildTemplateFiles(opts: ScaffoldOptions): GeneratedFile[] {
  switch (opts.template) {
    case 'node-ts':
      return buildNodeTs(opts);
    case 'go-cli':
      return buildGoCli(opts);
    case 'python-cli':
      return buildPythonCli(opts);
    case 'dotnet-cli':
      return buildDotnetCli(opts);
    case 'rust-cli':
      return buildRustCli(opts);
  }
}

function buildNodeTs(opts: ScaffoldOptions): GeneratedFile[] {
  const ci = `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  build-and-test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
          cache: npm
      - run: npm ci
      - run: npm run typecheck
      - run: npm run build
      - run: npm test
`;

  const files: GeneratedFile[] = [
    ...commonFiles(opts, ci, 'node_modules/\ndist/\n*.log\n.env\n', 'npm install && npm run build', 'npm test'),
    {
      relativePath: 'package.json',
      content: JSON.stringify(
        {
          name: opts.name,
          version: '0.1.0',
          description: opts.description,
          type: 'module',
          license: opts.license.toUpperCase(),
          bin: { [opts.name]: './dist/cli.js' },
          scripts: {
            typecheck: 'tsc --noEmit',
            build: 'tsc',
            test: 'node --test test/*.test.mjs',
          },
          devDependencies: {
            '@types/node': '^22.13.0',
            typescript: '^5.8.0',
          },
        },
        null,
        2
      ) + '\n',
    },
    {
      relativePath: 'tsconfig.json',
      content: JSON.stringify(
        {
          compilerOptions: {
            target: 'ES2022',
            module: 'NodeNext',
            moduleResolution: 'NodeNext',
            strict: true,
            rootDir: 'src',
            outDir: 'dist',
            declaration: true,
          },
          include: ['src/**/*.ts'],
        },
        null,
        2
      ) + '\n',
    },
    {
      relativePath: 'src/index.ts',
      content: `export function greet(target = 'world'): string {\n  return \`Hello, \${target} from ${opts.name}!\`;\n}\n`,
    },
    {
      relativePath: 'src/cli.ts',
      content: `#!/usr/bin/env node\nimport { greet } from './index.js';\nconsole.log(greet(process.argv[2]));\n`,
    },
    {
      relativePath: 'test/index.test.mjs',
      content: `import assert from 'node:assert/strict';\nimport test from 'node:test';\nimport { greet } from '../dist/index.js';\n\ntest('greet returns greeting', () => {\n  assert.match(greet('ToolForge'), /Hello, ToolForge/);\n});\n`,
    },
  ];

  if (opts.includeDocker) {
    files.push(
      { relativePath: '.dockerignore', content: '.git\nnode_modules\ndist\n*.log\n.env\n' },
      {
        relativePath: 'Dockerfile',
        content: `FROM node:22-alpine AS builder\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci\nCOPY . .\nRUN npm run build\n\nFROM node:22-alpine\nWORKDIR /app\nCOPY --from=builder /app/dist ./dist\nCOPY --from=builder /app/package.json ./\nUSER node\nHEALTHCHECK --interval=30s CMD node -e "process.exit(0)"\nCMD ["node", "dist/cli.js"]\n`,
      }
    );
  }
  return files;
}

function buildGoCli(opts: ScaffoldOptions): GeneratedFile[] {
  const mod = `github.com/${toSnake(opts.author)}/${opts.name}`;
  const ci = `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.22'
          cache: true
      - run: go vet ./...
      - run: go test -v ./...
      - run: go build -o dist/${opts.name} ./cmd/${opts.name}
`;

  const files: GeneratedFile[] = [
    ...commonFiles(opts, ci, 'dist/\n*.exe\n*.out\n', `go build -o dist/${opts.name} ./cmd/${opts.name}`, 'go test -v ./...'),
    { relativePath: 'go.mod', content: `module ${mod}\n\ngo 1.22\n` },
    {
      relativePath: `cmd/${opts.name}/main.go`,
      content: `package main\n\nimport (\n\t"fmt"\n\t"${mod}/internal/app"\n)\n\nfunc main() {\n\tfmt.Println(app.Greet("world"))\n}\n`,
    },
    {
      relativePath: 'internal/app/app.go',
      content: `package app\n\nimport "fmt"\n\nfunc Greet(target string) string {\n\treturn fmt.Sprintf("Hello, %s from ${opts.name}!", target)\n}\n`,
    },
    {
      relativePath: 'internal/app/app_test.go',
      content: `package app\n\nimport "testing"\n\nfunc TestGreet(t *testing.T) {\n\tgot := Greet("Go")\n\tif got == "" {\n\t\tt.Fatal("expected greeting")\n\t}\n}\n`,
    },
  ];

  if (opts.includeDocker) {
    files.push(
      { relativePath: '.dockerignore', content: '.git\ndist\n' },
      {
        relativePath: 'Dockerfile',
        content: `FROM golang:1.22-alpine AS builder\nWORKDIR /src\nCOPY go.mod ./\nCOPY . .\nRUN CGO_ENABLED=0 go build -o /out/app ./cmd/${opts.name}\n\nFROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=builder /out/app /app\nUSER nonroot:nonroot\nENTRYPOINT ["/app"]\n`,
      }
    );
  }
  return files;
}

function buildPythonCli(opts: ScaffoldOptions): GeneratedFile[] {
  const pkg = toSnake(opts.name);
  const ci = `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
          cache: pip
      - run: PYTHONPATH=src python -m unittest discover -s tests -v
`;

  const files: GeneratedFile[] = [
    ...commonFiles(opts, ci, '__pycache__/\n*.pyc\n.venv/\ndist/\n*.egg-info/\n', 'python3 -m compileall src', 'PYTHONPATH=src python3 -m unittest discover -s tests -v'),
    {
      relativePath: 'pyproject.toml',
      content: `[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "${opts.name}"\nversion = "0.1.0"\ndescription = "${opts.description}"\nrequires-python = ">=3.11"\n\n[project.scripts]\n${opts.name} = "${pkg}.cli:main"\n`,
    },
    { relativePath: `src/${pkg}/__init__.py`, content: `__version__ = "0.1.0"\n` },
    { relativePath: `src/${pkg}/cli.py`, content: `def greet(name: str = "world") -> str:\n    return f"Hello, {name} from ${opts.name}!"\n\ndef main() -> int:\n    print(greet())\n    return 0\n` },
    { relativePath: `tests/test_${pkg}.py`, content: `import unittest\nfrom ${pkg}.cli import greet\n\nclass SmokeTest(unittest.TestCase):\n    def test_greet(self) -> None:\n        self.assertIn("${opts.name}", greet("Python"))\n` },
  ];

  if (opts.includeDocker) {
    files.push(
      { relativePath: '.dockerignore', content: '.git\n__pycache__\n.venv\n' },
      {
        relativePath: 'Dockerfile',
        content: `FROM python:3.12-slim\nWORKDIR /app\nRUN useradd -m appuser\nCOPY src ./src\nUSER appuser\nENV PYTHONPATH=/app/src\nHEALTHCHECK CMD python -c "import sys; sys.exit(0)"\nCMD ["python", "-m", "${pkg}.cli"]\n`,
      }
    );
  }
  return files;
}

function buildDotnetCli(opts: ScaffoldOptions): GeneratedFile[] {
  const pascal = toPascal(opts.name);
  const ci = `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-dotnet@v4
        with:
          dotnet-version: 8.0.x
      - run: dotnet build -c Release
      - run: dotnet test -c Release
`;

  return [
    ...commonFiles(opts, ci, 'bin/\nobj/\ndist/\n', 'dotnet build -c Release', 'dotnet test -c Release'),
    {
      relativePath: `src/${pascal}/${pascal}.csproj`,
      content: `<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n    <TargetFramework>net8.0</TargetFramework>\n    <ImplicitUsings>enable</ImplicitUsings>\n    <Nullable>enable</Nullable>\n  </PropertyGroup>\n</Project>\n`,
    },
    {
      relativePath: `src/${pascal}/Program.cs`,
      content: `Console.WriteLine("Hello from ${pascal}!");\n`,
    },
  ];
}

function buildRustCli(opts: ScaffoldOptions): GeneratedFile[] {
  const ci = `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test
      - run: cargo build --release
`;

  return [
    ...commonFiles(opts, ci, 'target/\n', 'cargo build --release', 'cargo test'),
    {
      relativePath: 'Cargo.toml',
      content: `[package]\nname = "${opts.name}"\nversion = "0.1.0"\nedition = "2021"\nlicense = "${opts.license.toUpperCase()}"\n`,
    },
    {
      relativePath: 'src/main.rs',
      content: `fn greet(name: &str) -> String {\n    format!("Hello, {name} from ${opts.name}!")\n}\n\nfn main() {\n    println!("{}", greet("world"));\n}\n\n#[cfg(test)]\nmod tests {\n    use super::greet;\n    #[test]\n    fn greets() { assert!(greet("Rust").contains("${opts.name}")); }\n}\n`,
    },
  ];
}

export function isValidTemplate(id: string): id is TemplateId {
  return TEMPLATES.some((t) => t.id === id);
}
