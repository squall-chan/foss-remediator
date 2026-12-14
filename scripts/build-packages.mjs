#!/usr/bin/env node
/**
 * Builds all 4 distribution packages from the single source of truth (harness/, adapters/, .opencode/):
 *   1. packages/foss-remediator-skill/              (Portable agentskills.io Skill + standalone zero-dep Node ESM CLI)
 *   2. packages/opencode-foss-guardrail/            (OpenCode v2.5+ Plugin — @opencode/plugin)
 *   3. packages/opencode-v1-foss-guardrail/         (OpenCode v1.19.x Plugin — @opencode-ai/plugin)
 *   4. packages/vscode-copilot-foss-remediator/     (VS Code GitHub Copilot — MCP Server + Pre/Post Hooks + Agents + Prompts + Skill)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SKILL_DIR = path.join(ROOT, 'packages', 'foss-remediator-skill');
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

// 1. Portable Agent Skill (packages/foss-remediator-skill/scripts/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(SKILL_DIR, 'scripts', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(SKILL_DIR, 'scripts', 'adapters'), { exclude: ADAPTER_EXCLUDES });

// 2. OpenCode v2.5+ Plugin (packages/opencode-foss-guardrail/)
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

// 3. OpenCode v1.19.x Plugin (packages/opencode-v1-foss-guardrail/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_V1_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_V1_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_V1_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_V1_DIR, 'agents'));

// 4. VS Code GitHub Copilot Package (packages/vscode-copilot-foss-remediator/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(COPILOT_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(COPILOT_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });

console.log(
  JSON.stringify(
    {
      built: true,
      skillPackage: SKILL_DIR,
      pluginV2Package: PLUGIN_V2_DIR,
      pluginV1Package: PLUGIN_V1_DIR,
      vscodeCopilotPackage: COPILOT_DIR
    },
    null,
    2
  )
);
