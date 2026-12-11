#!/usr/bin/env node
/**
 * Global Installer for the 2-Part Enterprise FOSS Remediator Distribution:
 *   1. Portable Agent Skill (agentskills.io) -> <configHome>/opencode/skills/foss-remediator/ (+ optional ~/.agents/skills)
 *   2. Global OpenCode v2 Guardrail Plugin   -> <configHome>/opencode/extensions/opencode-foss-guardrail/
 *      wired into <configHome>/opencode/opencode.json ("plugins": [...]) + global commands/agents.
 *
 * Installs ONCE globally on a developer workstation or CI runner — ZERO files are added to target app repos.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const k = tok.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) opts[k] = true;
      else {
        opts[k] = next;
        i++;
      }
    }
  }
  return opts;
}

function copyDir(src, dst) {
  fs.rmSync(dst, { recursive: true, force: true });
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (['node_modules', '.git'].includes(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) copyDir(s, d);
    else if (entry.isFile()) fs.copyFileSync(s, d);
  }
}

const opts = parseArgs(process.argv.slice(2));
const configHome = path.resolve(opts['config-home'] || process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'));
const opencodeConfigDir = path.join(configHome, 'opencode');
const skillSrc = path.join(ROOT, 'packages', 'foss-remediator-skill');
const pluginSrc = path.join(ROOT, 'packages', 'opencode-foss-guardrail');

if (!fs.existsSync(path.join(skillSrc, 'scripts', 'harness', 'cli.mjs')) || !fs.existsSync(path.join(pluginSrc, 'plugins', 'foss-guardrail.ts'))) {
  console.error('Packages not built yet. Run `node scripts/build-packages.mjs` first.');
  process.exit(1);
}

fs.mkdirSync(opencodeConfigDir, { recursive: true });

// 1. Install Portable Agent Skill into <configHome>/opencode/skills/foss-remediator/
const installedSkillDir = path.join(opencodeConfigDir, 'skills', 'foss-remediator');
copyDir(skillSrc, installedSkillDir);

let agentsSkillDir = null;
if (opts['agents-skills-dir']) {
  agentsSkillDir = path.join(path.resolve(opts['agents-skills-dir']), 'foss-remediator');
  copyDir(skillSrc, agentsSkillDir);
}

const result = {
  configHome,
  opencodeConfigDir,
  installedSkillDir,
  agentsSkillDir,
  pluginInstalled: false,
  pluginDir: null,
  opencodeJsonPath: path.join(opencodeConfigDir, 'opencode.json')
};

// 2. Unless --skill-only, install global OpenCode v2 guardrail plugin, commands, and agents
if (!opts['skill-only']) {
  const extDir = path.join(opencodeConfigDir, 'extensions', 'opencode-foss-guardrail');
  copyDir(pluginSrc, extDir);
  const pluginDir = path.join(opencodeConfigDir, 'plugins');
  fs.mkdirSync(pluginDir, { recursive: true });

  // OpenCode v2 auto-discovers global plugins placed under <configHome>/opencode/plugins/*.ts
  const globalEntryPath = path.join(pluginDir, 'foss-guardrail.ts');
  fs.writeFileSync(
    globalEntryPath,
    `export { default } from "../extensions/opencode-foss-guardrail/plugins/foss-guardrail.ts";\n`,
    'utf8'
  );

  // Install global slash commands and agents
  const cmdDst = path.join(opencodeConfigDir, 'commands');
  const agentDst = path.join(opencodeConfigDir, 'agents');
  fs.mkdirSync(cmdDst, { recursive: true });
  fs.mkdirSync(agentDst, { recursive: true });
  for (const f of fs.readdirSync(path.join(extDir, 'commands'))) {
    fs.copyFileSync(path.join(extDir, 'commands', f), path.join(cmdDst, f));
  }
  for (const f of fs.readdirSync(path.join(extDir, 'agents'))) {
    fs.copyFileSync(path.join(extDir, 'agents', f), path.join(agentDst, f));
  }

  // Merge safely into <configHome>/opencode/opencode.json (preserving existing models/keys/plugins)
  const cfgPath = result.opencodeJsonPath;
  const cfg = fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, 'utf8')) : { $schema: 'https://opencode.ai/config.json' };
  const existingPerms = Array.isArray(cfg.permissions) ? cfg.permissions : [];
  const requiredDeny = [
    { action: 'shell', resource: '* -DskipTests*', effect: 'deny' },
    { action: 'shell', resource: '* -Dmaven.test.skip*', effect: 'deny' },
    { action: 'shell', resource: '* --no-verify*', effect: 'deny' },
    { action: 'shell', resource: '*git push --force*', effect: 'deny' }
  ];
  for (const rule of requiredDeny) {
    if (!existingPerms.some((p) => p.action === rule.action && p.resource === rule.resource && p.effect === rule.effect)) {
      existingPerms.push(rule);
    }
  }
  cfg.permissions = existingPerms;

  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
  result.pluginInstalled = true;
  result.pluginDir = pluginDir;
  result.globalEntryPath = globalEntryPath;
}

console.log(JSON.stringify(result, null, 2));
