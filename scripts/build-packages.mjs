#!/usr/bin/env node
/**
 * Builds both distribution packages from the single source of truth (harness/, adapters/, .opencode/):
 *   1. packages/foss-remediator-skill/       (Portable agentskills.io Skill + standalone zero-dep Node ESM CLI)
 *   2. packages/opencode-foss-guardrail/     (Global OpenCode v2 deterministic guardrail plugin + 8 pinned tools)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SKILL_DIR = path.join(ROOT, 'packages', 'foss-remediator-skill');
const PLUGIN_PKG_DIR = path.join(ROOT, 'packages', 'opencode-foss-guardrail');

function copyCleanDir(src, dst, { exclude = new Set() } = {}) {
  fs.rmSync(dst, { recursive: true, force: true });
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

// 1. Sync standalone zero-dependency engine into Portable Agent Skill (packages/foss-remediator-skill/scripts/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(SKILL_DIR, 'scripts', 'harness'), {
  exclude: HARNESS_EXCLUDES
});
copyCleanDir(path.join(ROOT, 'adapters'), path.join(SKILL_DIR, 'scripts', 'adapters'), {
  exclude: ADAPTER_EXCLUDES
});

// 2. Sync vendored engine + plugin + commands + agents into Global OpenCode v2 Plugin package
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_PKG_DIR, 'vendor', 'harness'), {
  exclude: HARNESS_EXCLUDES
});
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_PKG_DIR, 'vendor', 'adapters'), {
  exclude: ADAPTER_EXCLUDES
});
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_PKG_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_PKG_DIR, 'agents'));

// Generate global plugin entry rewriting ../../harness/ -> ../vendor/harness/
const pluginSrc = fs.readFileSync(path.join(ROOT, '.opencode', 'plugins', 'foss-guardrail.ts'), 'utf8');
const bundledPluginSrc = pluginSrc.replace(/\.\.\/\.\.\/harness\//g, '../vendor/harness/');
if (bundledPluginSrc.includes('../../harness/')) {
  throw new Error('Failed to rewrite all ../../harness/ imports in bundled plugin');
}
const pluginOutDir = path.join(PLUGIN_PKG_DIR, 'plugins');
fs.mkdirSync(pluginOutDir, { recursive: true });
fs.writeFileSync(path.join(pluginOutDir, 'foss-guardrail.ts'), bundledPluginSrc, 'utf8');

console.log(
  JSON.stringify(
    {
      built: true,
      skillPackage: SKILL_DIR,
      pluginPackage: PLUGIN_PKG_DIR
    },
    null,
    2
  )
);
