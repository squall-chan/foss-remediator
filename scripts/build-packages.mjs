#!/usr/bin/env node
/**
 * Builds all distribution packages with STRICT SEPARATION between:
 *
 *  [EXTERNAL / SHAREABLE — ZERO PROPRIETARY JS CODE / ZERO PRIVATE CORE IP]
 *   1. packages/foss-remediator-skill/              (Dual-Mode Pure-Markdown agentskills.io Skill: SKILL.md + references/*.md ONLY)
 *   2. packages/foss-remediator-opencode-kit/       (Standalone Zero-Harness OpenCode Multi-Agent + Skill Kit: .opencode/ Markdown + opencode.json ONLY)
 *   3. packages/skills/secret-hygiene-skill/        (Pure-Markdown second Cyber Skill demonstrating multi-task core versatility)
 *
 *  [PRIVATE / INTERNAL CORE HARNESS & PLATFORM ADAPTERS]
 *   4. packages/cyber-core-harness/                 (Private Cyber Core Harness: CLI + MCP Server + Pluggable Skill Engine + SQLite WAL Ledger)
 *   5. packages/opencode-foss-guardrail/            (OpenCode v2.5+ Plugin — @opencode/plugin)
 *   6. packages/opencode-v1-foss-guardrail/         (OpenCode v1.19.x Plugin — @opencode-ai/plugin)
 *   7. packages/vscode-copilot-foss-remediator/     (VS Code GitHub Copilot — MCP Server + Pre/Post Hooks + Agents + Prompts)
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertCoreIntelligencePresent,
  assertNoProprietaryCoreLeakage,
  assertPureMarkdownDir,
  assertStandaloneOpenCodeKitSafe,
  REQUIRED_CORE_INTELLIGENCE_FILES
} from './ip-boundary-check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

// Cross-process lock so parallel test workers invoking build-packages.mjs never race on fs.rmSync/cpSync
const LOCK_PATH = path.join(os.tmpdir(), 'foss-remediator-build-packages.lock');
function acquireBuildLock(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
  while (Date.now() < deadline) {
    try {
      const fd = fs.openSync(LOCK_PATH, 'wx');
      fs.writeFileSync(fd, `${process.pid}:${Date.now()}`, 'utf8');
      fs.closeSync(fd);
      return true;
    } catch {
      try {
        const st = fs.statSync(LOCK_PATH);
        if (Date.now() - st.mtimeMs > 30000) {
          fs.unlinkSync(LOCK_PATH);
          continue;
        }
      } catch {
        // already released
      }
      Atomics.wait(sleepBuf, 0, 0, 40);
    }
  }
  return false;
}
function releaseBuildLock() {
  try {
    fs.unlinkSync(LOCK_PATH);
  } catch {
    // ignore
  }
}
acquireBuildLock();
process.on('exit', releaseBuildLock);

const SKILL_DIR = path.join(ROOT, 'packages', 'foss-remediator-skill');
const OPENCODE_KIT_DIR = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit');
const EXTRA_SKILLS_DIR = path.join(ROOT, 'packages', 'skills');
const CORE_HARNESS_DIR = path.join(ROOT, 'packages', 'cyber-core-harness');
const PLUGIN_V2_DIR = path.join(ROOT, 'packages', 'opencode-foss-guardrail');
const PLUGIN_V1_DIR = path.join(ROOT, 'packages', 'opencode-v1-foss-guardrail');
const COPILOT_DIR = path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator');

const COPY_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
function copyFileSafe(s, d) {
  try {
    if (fs.existsSync(d)) {
      const sBuf = fs.readFileSync(s);
      const dBuf = fs.readFileSync(d);
      if (sBuf.equals(dBuf)) return;
    }
  } catch {
    // fall through to copy
  }
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      fs.copyFileSync(s, d);
      return;
    } catch (err) {
      if (attempt === 4) throw err;
      Atomics.wait(COPY_SLEEP_BUF, 0, 0, 50 * (attempt + 1));
    }
  }
}

function copyCleanDir(src, dst, { exclude = new Set() } = {}) {
  // Sync in-place (overwrite only changed files + prune removed entries) so concurrent test readers on Windows
  // never hit ENOENT, EPERM, or transient UNKNOWN copyfile races!
  fs.mkdirSync(dst, { recursive: true });
  const srcEntries = fs.readdirSync(src, { withFileTypes: true });
  const keepNames = new Set();
  for (const entry of srcEntries) {
    if (exclude.has(entry.name)) continue;
    keepNames.add(entry.name);
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyCleanDir(s, d, { exclude });
    } else if (entry.isFile()) {
      copyFileSafe(s, d);
    }
  }
  for (const existing of fs.readdirSync(dst, { withFileTypes: true })) {
    if (!keepNames.has(existing.name)) {
      fs.rmSync(path.join(dst, existing.name), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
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

// 1B. Sync dual-mode skill verbatim into the Shareable Standalone OpenCode Multi-Agent Kit & verify zero harness coupling / zero IP leakage
if (fs.existsSync(OPENCODE_KIT_DIR)) {
  copyCleanDir(SKILL_DIR, path.join(OPENCODE_KIT_DIR, '.opencode', 'skills', 'foss-remediator'));
  assertStandaloneOpenCodeKitSafe(OPENCODE_KIT_DIR);
}

// 2. Private Core Cyber Harness Package (packages/cyber-core-harness/)
fs.mkdirSync(CORE_HARNESS_DIR, { recursive: true });
copyCleanDir(path.join(ROOT, 'harness'), path.join(CORE_HARNESS_DIR, 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(CORE_HARNESS_DIR, 'adapters'), { exclude: ADAPTER_EXCLUDES });
if (fs.existsSync(path.join(ROOT, 'evals'))) {
  copyCleanDir(path.join(ROOT, 'evals'), path.join(CORE_HARNESS_DIR, 'evals'), { exclude: ADAPTER_EXCLUDES });
}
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
      },
      shareableStandaloneKits: {
        zeroHarnessCode: true,
        proprietaryCoreLeakageChecked: true,
        packages: ['packages/foss-remediator-opencode-kit']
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
// Strictly marked private:true because it vendors proprietary harness/core/intelligence/
copyCleanDir(path.join(ROOT, 'harness'), path.join(COPILOT_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(COPILOT_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
fs.writeFileSync(
  path.join(COPILOT_DIR, 'package.json'),
  JSON.stringify(
    {
      name: '@hkbank/vscode-copilot-foss-remediator',
      version: '4.1.0',
      private: true,
      license: 'UNLICENSED',
      type: 'module',
      description:
        'Private VS Code GitHub Copilot integration (MCP Server + Pre/Post Hooks + Agents + Prompts) bundling the proprietary Cyber Core Harness.'
    },
    null,
    2
  ) + '\n',
  'utf8'
);

// Auto-sync canonical OpenCode specialist agents into Copilot .github/agents/*.agent.md so
// VS Code Copilot never lags behind OpenCode's 5-agent roster!
function syncCopilotSpecialistAgents() {
  const copilotAgentsDir = path.join(COPILOT_DIR, '.github', 'agents');
  fs.mkdirSync(copilotAgentsDir, { recursive: true });
  const specialistNames = [
    'foss-remediation-architect',
    'foss-test-architect',
    'foss-remediator'
  ];
  const synced = [];
  for (const agentName of specialistNames) {
    const srcPath = path.join(ROOT, '.opencode', 'agents', `${agentName}.md`);
    if (!fs.existsSync(srcPath)) continue;
    const raw = fs.readFileSync(srcPath, 'utf8');
    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/);
    let description = `FOSS Remediator specialist agent (${agentName}).`;
    let body = raw;
    if (fmMatch) {
      const descLine = fmMatch[1].match(/^description:\s*(.+)$/m);
      if (descLine) description = descLine[1].trim().replace(/^["']|["']$/g, '');
      body = fmMatch[2].trim();
    }
    const safeDesc = description.replace(/"/g, '\\"');
    const copilotMd = [
      '---',
      `name: ${agentName}`,
      `description: "${safeDesc}"`,
      '---',
      '',
      `<!-- Auto-generated from .opencode/agents/${agentName}.md by scripts/build-packages.mjs -->`,
      '',
      body,
      ''
    ].join('\n');
    const dstPath = path.join(copilotAgentsDir, `${agentName}.agent.md`);
    fs.writeFileSync(dstPath, copilotMd, 'utf8');
    synced.push(`${agentName}.agent.md`);
  }
  return synced;
}
const syncedCopilotAgents = syncCopilotSpecialistAgents();

console.log(
  JSON.stringify(
    {
      built: true,
      pureMarkdownSkills: [SKILL_DIR, path.join(EXTRA_SKILLS_DIR, 'secret-hygiene-skill')],
      standaloneOpenCodeKit: OPENCODE_KIT_DIR,
      coreHarnessPackage: CORE_HARNESS_DIR,
      skillPackage: SKILL_DIR,
      pluginV2Package: PLUGIN_V2_DIR,
      pluginV1Package: PLUGIN_V1_DIR,
      vscodeCopilotPackage: COPILOT_DIR,
      syncedCopilotAgents
    },
    null,
    2
  )
);
