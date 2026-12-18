#!/usr/bin/env node
/**
 * Universal Global Installer for the Polyglot FOSS Remediator:
 *   --target opencode-v2 (default) : Portable Skill + OpenCode v2.5+ deterministic guardrail plugin
 *   --target opencode-v1           : Portable Skill + OpenCode v1.19.x (@opencode-ai/plugin) guardrail plugin + MCP
 *   --target vscode-copilot        : Global Copilot Skill, Hooks (GR-001..GR-009), Agents, Prompts, + VS Code User mcp.json
 *   --target all                   : Installs OpenCode v2 + VS Code GitHub Copilot globally
 *   --skill-only                   : Installs only the portable agentskills.io Skill
 *   --copilot-workspace <repoDir>  : Optional team-shared workspace install (.vscode/mcp.json + .github/*)
 *
 * Installs ONCE globally on a developer workstation or CI runner — ZERO files added to target app repos.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

function defaultVsCodeUserDir() {
  if (process.platform === 'win32') {
    return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Code', 'User');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'Code', 'User');
  }
  return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'Code', 'User');
}

function writeCopilotHooksFile(hooksFilePath, hookScriptPath) {
  const escapedScript = hookScriptPath.replace(/\\/g, '/');
  const hooksJson = {
    version: 1,
    hooks: {
      PreToolUse: [
        {
          type: 'command',
          command: `node "${escapedScript}" pre`,
          timeout: 15
        }
      ],
      PostToolUse: [
        {
          type: 'command',
          command: `node "${escapedScript}" post`,
          timeout: 15
        }
      ],
      Stop: [
        {
          type: 'command',
          command: `node "${escapedScript}" stop`,
          timeout: 15
        }
      ]
    }
  };
  fs.mkdirSync(path.dirname(hooksFilePath), { recursive: true });
  fs.writeFileSync(hooksFilePath, JSON.stringify(hooksJson, null, 2) + '\n', 'utf8');
}

function upsertVsCodeMcpJson(mcpJsonPath, mcpServerScriptPath) {
  fs.mkdirSync(path.dirname(mcpJsonPath), { recursive: true });
  const cfg = fs.existsSync(mcpJsonPath) ? JSON.parse(fs.readFileSync(mcpJsonPath, 'utf8')) : {};
  cfg.servers = cfg.servers || {};
  cfg.servers['foss-remediator'] = {
    type: 'stdio',
    command: 'node',
    args: [mcpServerScriptPath],
    env: {
      FOSS_WORKSPACE_DIR: '${workspaceFolder}'
    }
  };
  fs.writeFileSync(mcpJsonPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
}

const opts = parseArgs(process.argv.slice(2));
const target = String(opts.target || 'opencode-v2').toLowerCase();
const configHome = path.resolve(opts['config-home'] || process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'));
const opencodeConfigDir = path.join(configHome, 'opencode');
const copilotHome = path.resolve(opts['copilot-home'] || path.join(os.homedir(), '.copilot'));
const vscodeUserDir = path.resolve(opts['vscode-user-dir'] || defaultVsCodeUserDir());

const skillSrc = path.join(ROOT, 'packages', 'foss-remediator-skill');
const extraSkillsSrc = path.join(ROOT, 'packages', 'skills');
const coreHarnessSrc = path.join(ROOT, 'packages', 'cyber-core-harness');
const pluginV2Src = path.join(ROOT, 'packages', 'opencode-foss-guardrail');
const pluginV1Src = path.join(ROOT, 'packages', 'opencode-v1-foss-guardrail');
const copilotSrc = path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator');

if (!fs.existsSync(path.join(coreHarnessSrc, 'cli.mjs'))) {
  console.error('Packages not built yet. Run `npm run build:packages` first.');
  process.exit(1);
}

const result = {
  target,
  configHome,
  opencodeConfigDir,
  installedSkillDir: null,
  agentsSkillDir: null,
  pluginInstalled: false,
  pluginVersion: null,
  pluginDir: null,
  globalEntryPath: null,
  opencodeJsonPath: path.join(opencodeConfigDir, 'opencode.json'),
  copilotInstalled: false,
  copilotHome: null,
  vscodeMcpJsonPath: null,
  copilotWorkspaceInstalled: null
};

const installOpenCode = ['opencode-v2', 'opencode-v1', 'all'].includes(target) || Boolean(opts['skill-only']);
const installCopilot = ['vscode-copilot', 'all'].includes(target) || Boolean(opts['copilot-workspace']);

// 1. Install Pure-Markdown External Skills + Private Cyber Core Harness
if (installOpenCode) {
  fs.mkdirSync(opencodeConfigDir, { recursive: true });
  result.installedSkillDir = path.join(opencodeConfigDir, 'skills', 'foss-remediator');
  copyDir(skillSrc, result.installedSkillDir);
  if (!opts['skill-only']) {
    result.installedCoreHarnessDir = path.join(opencodeConfigDir, 'cyber-core-harness');
    copyDir(coreHarnessSrc, result.installedCoreHarnessDir);
  }
  if (fs.existsSync(extraSkillsSrc)) {
    for (const entry of fs.readdirSync(extraSkillsSrc, { withFileTypes: true })) {
      if (entry.isDirectory() && fs.existsSync(path.join(extraSkillsSrc, entry.name, 'SKILL.md'))) {
        copyDir(path.join(extraSkillsSrc, entry.name), path.join(opencodeConfigDir, 'skills', entry.name));
      }
    }
  }
}

if (opts['agents-skills-dir']) {
  result.agentsSkillDir = path.join(path.resolve(opts['agents-skills-dir']), 'foss-remediator');
  copyDir(skillSrc, result.agentsSkillDir);
}

// 2. OpenCode v2.5+ Global Plugin
if (!opts['skill-only'] && (target === 'opencode-v2' || target === 'all')) {
  const extDir = path.join(opencodeConfigDir, 'extensions', 'opencode-foss-guardrail');
  copyDir(pluginV2Src, extDir);
  const pluginDir = path.join(opencodeConfigDir, 'plugins');
  fs.mkdirSync(pluginDir, { recursive: true });

  const globalEntryPath = path.join(pluginDir, 'foss-guardrail.ts');
  fs.writeFileSync(
    globalEntryPath,
    `export { default } from "../extensions/opencode-foss-guardrail/plugins/foss-guardrail.ts";\n`,
    'utf8'
  );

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
  result.pluginVersion = 'v2';
  result.pluginDir = pluginDir;
  result.globalEntryPath = globalEntryPath;
}

// 3. OpenCode v1.19.x Global Plugin (@opencode-ai/plugin + MCP server + plugin[] registration)
if (!opts['skill-only'] && target === 'opencode-v1') {
  const extDir = path.join(opencodeConfigDir, 'extensions', 'opencode-v1-foss-guardrail');
  copyDir(pluginV1Src, extDir);
  const pluginDir = path.join(opencodeConfigDir, 'plugin');
  fs.mkdirSync(pluginDir, { recursive: true });

  const globalEntryPath = path.join(pluginDir, 'foss-guardrail.ts');
  fs.writeFileSync(
    globalEntryPath,
    `export { FossGuardrailPlugin, default } from "../extensions/opencode-v1-foss-guardrail/plugin/foss-guardrail.ts";\n`,
    'utf8'
  );

  const cmdDst = path.join(opencodeConfigDir, 'command');
  const agentDst = path.join(opencodeConfigDir, 'agent');
  fs.mkdirSync(cmdDst, { recursive: true });
  fs.mkdirSync(agentDst, { recursive: true });
  for (const f of fs.readdirSync(path.join(extDir, 'commands'))) {
    fs.copyFileSync(path.join(extDir, 'commands', f), path.join(cmdDst, f));
  }
  for (const f of fs.readdirSync(path.join(extDir, 'agents'))) {
    fs.copyFileSync(path.join(extDir, 'agents', f), path.join(agentDst, f));
  }

  const cfgPath = result.opencodeJsonPath;
  const cfg = fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, 'utf8')) : { $schema: 'https://opencode.ai/config.json' };
  const pluginUri = pathToFileURL(globalEntryPath).href;
  const pluginArr = Array.isArray(cfg.plugin) ? cfg.plugin : [];
  if (!pluginArr.includes(pluginUri)) pluginArr.push(pluginUri);
  cfg.plugin = pluginArr;

  // Register ONLY native v1 plugin tools by default (eliminates 18-tool double registration / ~2,327 tok/turn savings!).
  // Pass `--use-mcp` to also register the stdio MCP server transport if your environment runs without plugin tools.
  if (opts['use-mcp']) {
    const mcpServerPath = path.join(extDir, 'vendor', 'harness', 'mcp-server.mjs');
    cfg.mcp = cfg.mcp || {};
    cfg.mcp['foss-remediator'] = {
      type: 'local',
      command: ['node', mcpServerPath],
      enabled: true
    };
  } else if (cfg.mcp?.['foss-remediator']) {
    delete cfg.mcp['foss-remediator'];
  }

  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
  result.pluginInstalled = true;
  result.pluginVersion = 'v1.19.x';
  result.pluginDir = pluginDir;
  result.globalEntryPath = globalEntryPath;
}

// 4. VS Code GitHub Copilot Global Install (Skill + Pre/Post Hooks + Agents + Prompts + User mcp.json)
if (!opts['skill-only'] && installCopilot) {
  const runtimeDir = path.join(copilotHome, 'extensions', 'foss-remediator');
  copyDir(copilotSrc, runtimeDir);

  const copilotSkillDir = path.join(copilotHome, 'skills', 'foss-remediator');
  copyDir(skillSrc, copilotSkillDir);

  const agentsDst = path.join(copilotHome, 'agents');
  const promptsDst = path.join(copilotHome, 'prompts');
  fs.mkdirSync(agentsDst, { recursive: true });
  fs.mkdirSync(promptsDst, { recursive: true });
  for (const f of fs.readdirSync(path.join(runtimeDir, '.github', 'agents'))) {
    fs.copyFileSync(path.join(runtimeDir, '.github', 'agents', f), path.join(agentsDst, f));
  }
  for (const f of fs.readdirSync(path.join(runtimeDir, '.github', 'prompts'))) {
    fs.copyFileSync(path.join(runtimeDir, '.github', 'prompts', f), path.join(promptsDst, f));
  }

  const hookScriptPath = path.join(runtimeDir, 'vendor', 'harness', 'copilot-hook.mjs');
  const mcpServerPath = path.join(runtimeDir, 'vendor', 'harness', 'mcp-server.mjs');
  writeCopilotHooksFile(path.join(copilotHome, 'hooks', 'foss-guardrails.json'), hookScriptPath);

  const vscodeMcpJson = path.join(vscodeUserDir, 'mcp.json');
  upsertVsCodeMcpJson(vscodeMcpJson, mcpServerPath);

  result.copilotInstalled = true;
  result.copilotHome = copilotHome;
  result.vscodeMcpJsonPath = vscodeMcpJson;

  // Optional team-shared workspace install (.vscode/mcp.json + .github/*)
  if (opts['copilot-workspace']) {
    const ws = path.resolve(opts['copilot-workspace']);
    fs.mkdirSync(path.join(ws, '.github', 'agents'), { recursive: true });
    fs.mkdirSync(path.join(ws, '.github', 'prompts'), { recursive: true });
    fs.copyFileSync(
      path.join(runtimeDir, '.github', 'copilot-instructions.md'),
      path.join(ws, '.github', 'copilot-instructions.md')
    );
    for (const f of fs.readdirSync(path.join(runtimeDir, '.github', 'agents'))) {
      fs.copyFileSync(path.join(runtimeDir, '.github', 'agents', f), path.join(ws, '.github', 'agents', f));
    }
    for (const f of fs.readdirSync(path.join(runtimeDir, '.github', 'prompts'))) {
      fs.copyFileSync(path.join(runtimeDir, '.github', 'prompts', f), path.join(ws, '.github', 'prompts', f));
    }
    copyDir(skillSrc, path.join(ws, '.github', 'skills', 'foss-remediator'));
    writeCopilotHooksFile(path.join(ws, '.github', 'hooks', 'foss-guardrails.json'), hookScriptPath);
    upsertVsCodeMcpJson(path.join(ws, '.vscode', 'mcp.json'), mcpServerPath);
    result.copilotWorkspaceInstalled = ws;
  }
}

console.log(JSON.stringify(result, null, 2));
