#!/usr/bin/env node
import { isValidTemplate, scaffoldRepository, TEMPLATES, TOOL_VERSION } from './index.js';
import type { LicenseId } from './types.js';

const HELP = `RepoStarter v${TOOL_VERSION} (ToolForge — TypeScript / CLI)
Generates production-ready open-source repository scaffolds with hardened GitHub Actions CI/CD,
unit tests, LICENSE, security policy, and optional multi-stage Dockerfiles.

USAGE:
  repo-starter create <project-name> --template <id> [options]
  repo-starter --list-templates

TEMPLATES:
  node-ts | go-cli | python-cli | dotnet-cli | rust-cli

OPTIONS:
  -t, --template <id>      Template stack (default: node-ts)
  -o, --out <dir>          Parent output directory (default: .)
  -a, --author <name>      Author/org name for LICENSE & module paths (default: Developer)
  -d, --description <text> Short project description
  -l, --license <id>       mit | apache-2.0 (default: mit)
      --docker             Include hardened multi-stage Dockerfile + .dockerignore
      --git-init           Run \`git init -b main\` in generated directory
      --dry-run            Preview files without writing to disk
      --list-templates     Print all available templates
  -v, --version            Print version
  -h, --help               Show help`;

function main(): void {
  const args = process.argv.slice(2);
  let name = '';
  let template = 'node-ts';
  let outDir = '.';
  let author = 'Developer';
  let description = 'Generated with ToolForge RepoStarter.';
  let license: LicenseId = 'mit';
  let includeDocker = false;
  let gitInit = false;
  let dryRun = false;

  if (args.length === 0) {
    console.log(HELP);
    return;
  }

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const next = () => {
      const v = args[++i];
      if (!v) throw new Error(`Missing value for ${a}`);
      return v;
    };
    switch (a) {
      case '-h':
      case '--help':
        console.log(HELP);
        return;
      case '-v':
      case '--version':
        console.log(TOOL_VERSION);
        return;
      case '--list-templates':
        console.log('\nAvailable RepoStarter Templates:\n');
        for (const t of TEMPLATES) {
          console.log(`  ${t.id.padEnd(12)} ${t.name.padEnd(22)} (${t.stack})`);
          console.log(`               ${t.description}\n`);
        }
        return;
      case 'create':
        name = next();
        break;
      case '-t':
      case '--template':
        template = next();
        break;
      case '-o':
      case '--out':
        outDir = next();
        break;
      case '-a':
      case '--author':
        author = next();
        break;
      case '-d':
      case '--description':
        description = next();
        break;
      case '-l':
      case '--license': {
        const l = next().toLowerCase();
        if (l !== 'mit' && l !== 'apache-2.0') throw new Error(`Unsupported license: ${l}`);
        license = l;
        break;
      }
      case '--docker':
        includeDocker = true;
        break;
      case '--git-init':
        gitInit = true;
        break;
      case '--dry-run':
        dryRun = true;
        break;
      default:
        if (!a.startsWith('-') && !name) name = a;
        else throw new Error(`Unknown argument: ${a}`);
    }
  }

  if (!name) throw new Error('Project name is required. Example: repo-starter create my-tool --template node-ts');
  if (!isValidTemplate(template)) {
    throw new Error(`Unknown template "${template}". Available: ${TEMPLATES.map((t) => t.id).join(', ')}`);
  }

  const res = scaffoldRepository({
    name,
    template,
    outDir,
    author,
    description,
    license,
    includeDocker,
    gitInit,
    dryRun,
  });

  console.log(`\n[repo-starter] ${dryRun ? 'Dry-run preview for' : 'Created'} ${res.template} repo at ${res.targetDir}:`);
  for (const f of res.files) {
    console.log(`  + ${f}`);
  }
  if (res.gitInitialized) console.log('  ✓ Initialized git repository (branch: main)');
}

try {
  main();
} catch (err) {
  console.error(`[repo-starter] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
}
