#!/usr/bin/env node
/**
 * Workspace-Safe Thin Installer (`install-to-target.mjs`)
 *
 * Installs ONLY non-proprietary workspace configuration (opencode.json, operating card,
 * agents, commands, and thin Markdown skills) into a target application repository.
 *
 * STRICT IP BOUNDARY (Wave 3 B-OPT):
 *   NEVER copies proprietary `harness/` or `harness/core/intelligence/` into target
 *   application repos! Pair with the globally installed `@hkbank/cyber-core-harness`
 *   via `node scripts/install-global.mjs` so proprietary intelligence stays isolated.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const EXCLUDED_NAMES = new Set([
  'node_modules',
  '.git',
  'workspaces',
  'logs',
  'portfolio',
  'tests',
  'plugins',
  'intelligence',
  'run-java-demo.mjs'
]);

function copySafeDir(src, dst) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (EXCLUDED_NAMES.has(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) copySafeDir(s, d);
    else if (entry.isFile()) fs.copyFileSync(s, d);
  }
}

const targetArg = process.argv[2];
if (!targetArg) {
  console.error('Usage: node scripts/install-to-target.mjs <target-repo-dir>');
  process.exit(1);
}

const targetDir = path.resolve(targetArg);
if (!fs.existsSync(targetDir)) {
  console.error(`Target directory does not exist: ${targetDir}`);
  process.exit(1);
}

// Install ONLY non-proprietary OpenCode config, operating card, agents, commands, and thin skills
fs.copyFileSync(path.join(ROOT, 'opencode.json'), path.join(targetDir, 'opencode.json'));
copySafeDir(path.join(ROOT, '.opencode'), path.join(targetDir, '.opencode'));

// Defensive guard: ensure proprietary harness/core/intelligence was NEVER copied into target repo
const leakedIntelDir = path.join(targetDir, 'harness', 'core', 'intelligence');
if (fs.existsSync(leakedIntelDir)) {
  fs.rmSync(leakedIntelDir, { recursive: true, force: true });
}

console.log(
  `Installed thin FOSS Remediator workspace config (opencode.json, operating card, agents, commands, pure-Markdown skills — ZERO proprietary harness/core/intelligence copied) into:\n  ${targetDir}\nPair with global Cyber Core Harness via: node scripts/install-global.mjs`
);
