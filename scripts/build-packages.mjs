#!/usr/bin/env node
/**
 * Builds all distribution packages with STRICT SEPARATION between:
 *
 *  [EXTERNAL / SHAREABLE — PURE MARKDOWN ONLY (ZERO PROPRIETARY JS CODE)]
 *   1. packages/foss-remediator-skill/              (Pure-Markdown agentskills.io Skill: SKILL.md + references/*.md ONLY)
 *   2. packages/skills/secret-hygiene-skill/        (Pure-Markdown second Cyber Skill demonstrating multi-task core versatility)
 *
 *  [PRIVATE / INTERNAL CORE HARNESS & PLATFORM ADAPTERS]
 *   3. packages/cyber-core-harness/                 (Private Cyber Core Harness: CLI + MCP Server + Pluggable Skill Engine + SQLite WAL Ledger)
 *   4. packages/opencode-foss-guardrail/            (OpenCode v2.5+ Plugin — @opencode/plugin)
 *   5. packages/opencode-v1-foss-guardrail/         (OpenCode v1.19.x Plugin — @opencode-ai/plugin)
 *   6. packages/vscode-copilot-foss-remediator/     (VS Code GitHub Copilot — MCP Server + Pre/Post Hooks + Agents + Prompts)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertCoreIntelligencePresent,
  assertNoProprietaryCoreLeakage,
  assertPureMarkdownDir,
  REQUIRED_CORE_INTELLIGENCE_FILES
} from './ip-boundary-check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SKILL_DIR = path.join(ROOT, 'packages', 'foss-remediator-skill');
const EXTRA_SKILLS_DIR = path.join(ROOT, 'packages', 'skills');
const CORE_HARNESS_DIR = path.join(ROOT, 'packages', 'cyber-core-harness');
const PLUGIN_V2_DIR = path.join(ROOT, 'packages', 'opencode-foss-guardrail');
const PLUGIN_V1_DIR = path.join(ROOT, 'packages', 'opencode-v1-foss-guardrail');
const COPILOT_DIR = path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator');

function copyCleanDir(src, dst, { exclude = new Set() } = {}) {
  fs.rmSync(dst, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (exclude.has(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyCleanDir(s, d, { exclude });
    } else if (entry.isFile()) {
      fs.copyFileSync(s, d);
    }
  }
}

const HARNESS_EXCLUDES = new Set(['tests', 'run-java-demo.mjs', 'node_modules', '.git']);
const ADAPTER_EXCLUDES = new Set(['node_modules', '.git']);

// 1. Enforce STRICT Pure-Markdown + Zero-Proprietary-Graph/Ontology IP separation on external skills
fs.rmSync(path.join(SKILL_DIR, 'scripts'), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
assertPureMarkdownDir(SKILL_DIR);
assertNoProprietaryCoreLeakage(SKILL_DIR);
if (fs.existsSync(EXTRA_SKILLS_DIR)) {
  assertPureMarkdownDir(EXTRA_SKILLS_DIR);
  assertNoProprietaryCoreLeakage(EXTRA_SKILLS_DIR);
}

// 2. Private Core Cyber Harness Package (packages/cyber-core-harness/)
fs.mkdirSync(CORE_HARNESS_DIR, { recursive: true });
copyCleanDir(path.join(ROOT, 'harness'), path.join(CORE_HARNESS_DIR, 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(CORE_HARNESS_DIR, 'adapters'), { exclude: ADAPTER_EXCLUDES });
assertCoreIntelligencePresent(CORE_HARNESS_DIR);
fs.writeFileSync(
  path.join(CORE_HARNESS_DIR, 'package.json'),
  JSON.stringify(
    {
      name: '@hkbank/cyber-core-harness',
      version: '4.1.0',
      private: true,
      license: 'UNLICENSED',
      type: 'module',
      description:
        'Private proprietary Cyber Core Harness (Operational Cyber Ontology + Delta-Edge Knowledge Graph intelligence engine, 5-lane pipelined DAG scheduler, build-time Sonatype IQ discovery, SQLite WAL daily ledger, cross-agent query MCP) equipped by external thin pure-Markdown cyber skills.',
      proprietaryCoreModules: REQUIRED_CORE_INTELLIGENCE_FILES,
      bin: {
        'cyber-harness': './cli.mjs',
        'cyber-harness-mcp': './mcp-server.mjs'
      }
    },
    null,
    2
  ) + '\n',
  'utf8'
);
fs.writeFileSync(
  path.join(CORE_HARNESS_DIR, 'CORE_BOUNDARY_MANIFEST.json'),
  JSON.stringify(
    {
      schemaVersion: '1.0.0',
      classification: 'PROPRIETARY_CORE_ONLY',
      proprietaryCore: {
        packageName: '@hkbank/cyber-core-harness',
        private: true,
        license: 'UNLICENSED',
        intelligenceNamespace: 'harness/core/intelligence/',
        modules: REQUIRED_CORE_INTELLIGENCE_FILES
      },
      shareableThinSkills: {
        pureMarkdownOnly: true,
        proprietaryCoreLeakageChecked: true,
        packages: ['packages/foss-remediator-skill', 'packages/skills/secret-hygiene-skill']
      }
    },
    null,
    2
  ) + '\n',
  'utf8'
);
fs.writeFileSync(
  path.join(CORE_HARNESS_DIR, 'cli.mjs'),
  "#!/usr/bin/env node\nimport './harness/cli.mjs';\n",
  'utf8'
);
fs.writeFileSync(
  path.join(CORE_HARNESS_DIR, 'mcp-server.mjs'),
  "#!/usr/bin/env node\nimport './harness/mcp-server.mjs';\n",
  'utf8'
);

// 3. OpenCode v2.5+ Plugin (packages/opencode-foss-guardrail/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_V2_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_V2_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_V2_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_V2_DIR, 'agents'));

const pluginSrc = fs.readFileSync(path.join(ROOT, '.opencode', 'plugins', 'foss-guardrail.ts'), 'utf8');
const bundledPluginSrc = pluginSrc.replace(/\.\.\/\.\.\/harness\//g, '../vendor/harness/');
if (bundledPluginSrc.includes('../../harness/')) {
  throw new Error('Failed to rewrite all ../../harness/ imports in bundled v2 plugin');
}
fs.mkdirSync(path.join(PLUGIN_V2_DIR, 'plugins'), { recursive: true });
fs.writeFileSync(path.join(PLUGIN_V2_DIR, 'plugins', 'foss-guardrail.ts'), bundledPluginSrc, 'utf8');

// 4. OpenCode v1.19.x Plugin (packages/opencode-v1-foss-guardrail/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_V1_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_V1_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_V1_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_V1_DIR, 'agents'));

// 5. VS Code GitHub Copilot Package (packages/vscode-copilot-foss-remediator/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(COPILOT_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(COPILOT_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });

console.log(
  JSON.stringify(
    {
      built: true,
      pureMarkdownSkills: [SKILL_DIR, path.join(EXTRA_SKILLS_DIR, 'secret-hygiene-skill')],
      coreHarnessPackage: CORE_HARNESS_DIR,
      skillPackage: SKILL_DIR,
      pluginV2Package: PLUGIN_V2_DIR,
      pluginV1Package: PLUGIN_V1_DIR,
      vscodeCopilotPackage: COPILOT_DIR
    },
    null,
    2
  )
);
