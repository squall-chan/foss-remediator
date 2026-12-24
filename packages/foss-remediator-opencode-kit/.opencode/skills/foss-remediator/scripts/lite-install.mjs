#!/usr/bin/env node
/**
 * Cross-Version OpenCode Installer (OpenCode v1 Singular vs. OpenCode v2 Plural Layout, Zero-Dependency)
 *
 * Installs the FOSS Remediator agents, commands, skill, CLI helpers, and safety denies cleanly:
 *   - Auto-detects `opencode --version` (or accepts `--opencode-version v1|v2`):
 *       * OpenCode v1 (`v1.x`): copies agents -> `agent/` and commands -> `command/` (singular), plus `skills/`
 *       * OpenCode v2 (`v2.x+`): copies agents -> `agents/` and commands -> `commands/` (plural), plus `skills/`
 *   - Non-destructively merges `opencode.json` safety denies & helper allow-rules without clobbering user config.
 *   - Supports `--mode global` (zero files added to target app repos) and `--mode project` (appends local excludes
 *     to `.git/info/exclude` idempotently).
 *   - Installs ZERO plugins (safe across every OpenCode version without plugin API incompatibilities).
 *
 * Usage:
 *   node lite-install.mjs --mode global [--opencode-version auto|v1|v2] [--config-home <dir>] [--dry-run]
 *   node lite-install.mjs --mode project --target-repo <dir> [--opencode-version auto|v1|v2] [--dry-run]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCliArgs, runProcess } from './lite-utils.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = path.resolve(__dirname, '../../../..');

export function detectOpenCodeVersion({ forced = 'auto' } = {}) {
  const f = String(forced || 'auto').toLowerCase();
  if (f === 'v1' || f === '1') return { version: 'v1', raw: 'forced-v1', source: 'flag' };
  if (f === 'v2' || f === '2') return { version: 'v2', raw: 'forced-v2', source: 'flag' };

  const probe = runProcess('opencode', ['--version'], { timeoutMs: 8_000 });
  const text = `${probe.stdout} ${probe.stderr}`.trim();
  const m = text.match(/\b(\d+)\.(\d+)(?:\.(\d+))?/);
  if (m) {
    const major = Number(m[1]);
    return {
      version: major <= 1 ? 'v1' : 'v2',
      raw: m[0],
      source: 'cli-probe'
    };
  }
  return { version: 'v2', raw: 'unknown', source: 'default' };
}

function mergeOpenCodeConfig(existingCfg, kitCfg, instructionPath) {
  const merged = { ...(existingCfg || {}) };
  if (!merged.$schema && kitCfg.$schema) merged.$schema = kitCfg.$schema;
  if (!merged.default_agent && kitCfg.default_agent) merged.default_agent = kitCfg.default_agent;

  const instrSet = new Set(Array.isArray(merged.instructions) ? merged.instructions : []);
  instrSet.add(instructionPath);
  merged.instructions = [...instrSet];

  const existingPerms = Array.isArray(merged.permissions) ? [...merged.permissions] : [];
  const keyOf = (p) => `${p.action}|${p.resource}|${p.effect}`;
  const seen = new Set(existingPerms.map(keyOf));
  for (const p of Array.isArray(kitCfg.permissions) ? kitCfg.permissions : []) {
    // Do not duplicate wildcard ask if user already configured one
    if (p.resource === '*' && existingPerms.some((e) => e.action === p.action && e.resource === '*')) continue;
    if (!seen.has(keyOf(p))) {
      existingPerms.push(p);
      seen.add(keyOf(p));
    }
  }
  merged.permissions = existingPerms;
  return merged;
}

function copyDir(src, dst, dryRun) {
  if (dryRun) return;
  fs.mkdirSync(dst, { recursive: true });
  fs.cpSync(src, dst, { recursive: true, force: true });
}

export function installOpenCodeKitLite({
  kitRoot = KIT_ROOT,
  mode = 'global',
  opencodeVersion = 'auto',
  configHome = null,
  targetRepo = null,
  dryRun = false
} = {}) {
  const absKit = path.resolve(kitRoot);
  const srcOpencode = path.join(absKit, '.opencode');
  const srcConfigPath = path.join(absKit, 'opencode.json');
  if (!fs.existsSync(srcOpencode) || !fs.existsSync(srcConfigPath)) {
    return { ok: false, error: `Kit assets not found under ${absKit}` };
  }

  const detected = detectOpenCodeVersion({ forced: opencodeVersion });
  const isV1 = detected.version === 'v1';
  const agentsDirName = isV1 ? 'agent' : 'agents';
  const commandsDirName = isV1 ? 'command' : 'commands';
  const kitCfg = JSON.parse(fs.readFileSync(srcConfigPath, 'utf8'));

  if (mode === 'project') {
    if (!targetRepo) {
      return { ok: false, error: '--target-repo <dir> is required when --mode project is used.' };
    }
    const absTarget = path.resolve(targetRepo);
    if (!fs.existsSync(absTarget)) {
      return { ok: false, error: `Target repository directory not found: ${absTarget}` };
    }
    const dstOpencode = path.join(absTarget, '.opencode');
    const dstAgents = path.join(dstOpencode, agentsDirName);
    const dstCommands = path.join(dstOpencode, commandsDirName);
    const dstSkills = path.join(dstOpencode, 'skills', 'foss-remediator');
    const dstInstr = path.join(dstOpencode, 'OPENCODE_INSTRUCTIONS.md');
    const dstCfgPath = path.join(absTarget, 'opencode.json');

    copyDir(path.join(srcOpencode, 'agents'), dstAgents, dryRun);
    copyDir(path.join(srcOpencode, 'commands'), dstCommands, dryRun);
    copyDir(path.join(srcOpencode, 'skills', 'foss-remediator'), dstSkills, dryRun);
    if (!dryRun) {
      fs.mkdirSync(dstOpencode, { recursive: true });
      fs.copyFileSync(path.join(srcOpencode, 'OPENCODE_INSTRUCTIONS.md'), dstInstr);
      const existingCfg = fs.existsSync(dstCfgPath) ? JSON.parse(fs.readFileSync(dstCfgPath, 'utf8')) : {};
      const mergedCfg = mergeOpenCodeConfig(existingCfg, kitCfg, '.opencode/OPENCODE_INSTRUCTIONS.md');
      fs.writeFileSync(dstCfgPath, JSON.stringify(mergedCfg, null, 2) + '\n', 'utf8');

      // Append local excludes idempotently when target is a git repo
      const excludePath = path.join(absTarget, '.git', 'info', 'exclude');
      if (fs.existsSync(path.join(absTarget, '.git'))) {
        fs.mkdirSync(path.dirname(excludePath), { recursive: true });
        const curExclude = fs.existsSync(excludePath) ? fs.readFileSync(excludePath, 'utf8') : '';
        if (!curExclude.includes('# FOSS Remediator for OpenCode')) {
          fs.appendFileSync(
            excludePath,
            '\n# FOSS Remediator for OpenCode (local-only, never commit)\nopencode.json\n.opencode/\n.foss-remediator/\n',
            'utf8'
          );
        }
      }
    }

    return {
      ok: true,
      mode: 'project',
      dryRun: Boolean(dryRun),
      opencodeVersion: detected.version,
      opencodeLayout: isV1 ? 'v1-singular' : 'v2-plural',
      pluginsInstalled: 0,
      targetRoot: absTarget,
      installedPaths: [dstAgents, dstCommands, dstSkills, dstInstr, dstCfgPath]
    };
  }

  // Default: Global user install (zero files added to target repos!)
  const resolvedHome = path.resolve(
    configHome ||
      (process.env.XDG_CONFIG_HOME
        ? path.join(process.env.XDG_CONFIG_HOME, 'opencode')
        : path.join(os.homedir(), '.config', 'opencode'))
  );
  const dstAgents = path.join(resolvedHome, agentsDirName);
  const dstCommands = path.join(resolvedHome, commandsDirName);
  const dstSkills = path.join(resolvedHome, 'skills', 'foss-remediator');
  const dstInstr = path.join(resolvedHome, 'OPENCODE_INSTRUCTIONS.md');
  const dstCfgPath = path.join(resolvedHome, 'opencode.json');

  copyDir(path.join(srcOpencode, 'agents'), dstAgents, dryRun);
  copyDir(path.join(srcOpencode, 'commands'), dstCommands, dryRun);
  copyDir(path.join(srcOpencode, 'skills', 'foss-remediator'), dstSkills, dryRun);
  if (!dryRun) {
    fs.mkdirSync(resolvedHome, { recursive: true });
    fs.copyFileSync(path.join(srcOpencode, 'OPENCODE_INSTRUCTIONS.md'), dstInstr);
    const existingCfg = fs.existsSync(dstCfgPath) ? JSON.parse(fs.readFileSync(dstCfgPath, 'utf8')) : {};
    const mergedCfg = mergeOpenCodeConfig(existingCfg, kitCfg, 'OPENCODE_INSTRUCTIONS.md');
    fs.writeFileSync(dstCfgPath, JSON.stringify(mergedCfg, null, 2) + '\n', 'utf8');
  }

  return {
    ok: true,
    mode: 'global',
    dryRun: Boolean(dryRun),
    opencodeVersion: detected.version,
    opencodeLayout: isV1 ? 'v1-singular' : 'v2-plural',
    pluginsInstalled: 0,
    configHome: resolvedHome,
    installedPaths: [dstAgents, dstCommands, dstSkills, dstInstr, dstCfgPath]
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  const res = installOpenCodeKitLite({
    mode: flags.mode || 'global',
    opencodeVersion: flags['opencode-version'] || 'auto',
    configHome: flags['config-home'] || null,
    targetRepo: flags['target-repo'] || null,
    dryRun: Boolean(flags['dry-run'])
  });
  process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  if (!res.ok) process.exit(2);
}
