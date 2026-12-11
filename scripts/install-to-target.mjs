#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (['node_modules', '.git', 'workspaces', 'logs', 'portfolio', 'tests', 'run-java-demo.mjs'].includes(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) copyDir(s, d);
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

// Install OpenCode v2 config, plugins, skills, agents, commands, plus polyglot harness & adapters
fs.copyFileSync(path.join(ROOT, 'opencode.json'), path.join(targetDir, 'opencode.json'));
copyDir(path.join(ROOT, '.opencode'), path.join(targetDir, '.opencode'));
copyDir(path.join(ROOT, 'harness'), path.join(targetDir, 'harness'));
copyDir(path.join(ROOT, 'adapters'), path.join(targetDir, 'adapters'));

console.log(`Installed FOSS Remediator (OpenCode v2 plugin, 7 tools, 5 skills, 5 agents, 6 commands, harness & adapters) into:\n  ${targetDir}`);
