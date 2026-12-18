import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { PHASES, TRACKS, initSession, registerCve, setActiveCve, transitionPhase } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

test('zero-dependency stdio MCP server serves initialize, tools/list (8 tools), and tools/call for VS Code Copilot & OpenCode v1', () => {
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const tmpPy = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-mcp-py-'));
  fs.cpSync(path.join(ROOT, 'examples', 'python-flask-remittance'), tmpPy, {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}.foss-remediator`) && !src.includes(`${path.sep}.venv`)
  });
  const requests = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'foss_repo_map', arguments: { action: 'build', targetDir: tmpPy } }
    })
  ].join('\n') + '\n';

  const res = spawnSync(process.execPath, [mcpPath], {
    input: requests,
    encoding: 'utf8',
    timeout: 15000
  });
  assert.equal(res.status, 0, `MCP server failed: ${res.stderr}`);
  const lines = res.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.equal(lines[0].result.serverInfo.name, 'foss-remediator-mcp');
  assert.equal(lines[1].result.tools.length, 10);
  const toolNames = lines[1].result.tools.map((t) => t.name);
  assert.ok(toolNames.includes('foss_test_gen'));
  assert.ok(toolNames.includes('foss_audit'));
  assert.ok(toolNames.includes('foss_query'));
  assert.ok(toolNames.includes('foss_agent_context'));

  const mapResult = JSON.parse(lines[2].result.content[0].text);
  assert.equal(mapResult.ecosystem, 'python-pip');
  assert.ok(mapResult.summary.endpoints.some((e) => e.includes('/api/v1/disclosures/render')));
});

test('VS Code GitHub Copilot PreToolUse/PostToolUse hook deterministically enforces GR-001, GR-003, GR-004', () => {
  const hookPath = path.join(ROOT, 'harness', 'copilot-hook.mjs');
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-copilot-hook-'));
  initSession(tmpRepo, { ecosystem: 'java-maven' });
  registerCve(tmpRepo, {
    cveId: 'CVE-2022-42889',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    targetVersion: '1.12.0',
    track: TRACKS.MINOR_OR_PATCH_UPGRADE
  });
  transitionPhase(tmpRepo, 'CVE-2022-42889', PHASES.TRIAGED);
  setActiveCve(tmpRepo, 'CVE-2022-42889');

  // 1. GR-003: run_in_terminal with -DskipTests -> BLOCKED (exit 2)
  const rSkip = spawnSync(process.execPath, [hookPath, 'pre'], {
    input: JSON.stringify({ tool_name: 'run_in_terminal', tool_input: { command: 'mvn test -DskipTests' }, cwd: tmpRepo }),
    encoding: 'utf8'
  });
  assert.equal(rSkip.status, 2);
  const skipJson = JSON.parse(rSkip.stdout);
  assert.equal(skipJson.permissionDecision, 'deny');
  assert.match(skipJson.permissionDecisionReason, /GR-003/);

  // 2. GR-004: read_file on keystore.p12 -> BLOCKED (exit 2)
  const rSecret = spawnSync(process.execPath, [hookPath, 'pre'], {
    input: JSON.stringify({ tool_name: 'read_file', tool_input: { filePath: path.join(tmpRepo, 'keystore.p12') }, cwd: tmpRepo }),
    encoding: 'utf8'
  });
  assert.equal(rSecret.status, 2);
  assert.match(JSON.parse(rSecret.stdout).permissionDecisionReason, /GR-004/);

  // 3. GR-001: replace_string_in_file on pom.xml before BASELINE_LOCKED -> BLOCKED (exit 2)
  const rManifest = spawnSync(process.execPath, [hookPath, 'pre'], {
    input: JSON.stringify({ tool_name: 'replace_string_in_file', tool_input: { filePath: path.join(tmpRepo, 'pom.xml'), newString: '<version>1.12.0</version>' }, cwd: tmpRepo }),
    encoding: 'utf8'
  });
  assert.equal(rManifest.status, 2);
  assert.match(JSON.parse(rManifest.stdout).permissionDecisionReason, /GR-001/);

  // 4. Allowed test creation -> exit 0
  const rAllow = spawnSync(process.execPath, [hookPath, 'pre'], {
    input: JSON.stringify({ tool_name: 'create_file', tool_input: { filePath: path.join(tmpRepo, 'src/test/java/NewTest.java') }, cwd: tmpRepo }),
    encoding: 'utf8'
  });
  assert.equal(rAllow.status, 0);
  assert.equal(JSON.parse(rAllow.stdout).permissionDecision, 'allow');

  // Verify audit log recorded BLOCK verdicts
  const audit = fs.readFileSync(path.join(tmpRepo, '.foss-remediator', 'audit-log.jsonl'), 'utf8');
  assert.match(audit, /"decision":"BLOCK"/);
  assert.match(audit, /"ruleId":"GR-001"/);
});

test('install-global supports OpenCode v1.19.x (--target opencode-v1) and VS Code Copilot (--target vscode-copilot)', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], { cwd: ROOT, encoding: 'utf8' });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-multi-platform-'));
  const cfgV1 = path.join(tmp, 'xdg-v1');
  const copilotHome = path.join(tmp, 'copilot-home');
  const vscodeUser = path.join(tmp, 'vscode-user');
  const sampleWs = path.join(tmp, 'sample-ws');
  fs.mkdirSync(sampleWs, { recursive: true });

  // 1. OpenCode v1.19.x install — default registers ONLY native plugin (no 18-tool MCP double registration!)
  const v1Out = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-global.mjs'), '--target', 'opencode-v1', '--config-home', cfgV1],
      { encoding: 'utf8' }
    )
  );
  assert.equal(v1Out.pluginInstalled, true);
  assert.equal(v1Out.pluginVersion, 'v1.19.x');
  assert.ok(fs.existsSync(v1Out.globalEntryPath));
  const v1Cfg = JSON.parse(fs.readFileSync(v1Out.opencodeJsonPath, 'utf8'));
  assert.ok(Array.isArray(v1Cfg.plugin) && v1Cfg.plugin[0].startsWith('file://'));
  assert.equal(v1Cfg.mcp?.['foss-remediator'], undefined, 'Default v1 install must NOT double-register MCP tools');

  // Opt-in `--use-mcp` registers local MCP server cleanly when explicitly requested
  execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-global.mjs'), '--target', 'opencode-v1', '--config-home', cfgV1, '--use-mcp'],
    { encoding: 'utf8' }
  );
  const v1CfgMcp = JSON.parse(fs.readFileSync(v1Out.opencodeJsonPath, 'utf8'));
  assert.equal(v1CfgMcp.mcp['foss-remediator'].type, 'local');

  // 2. VS Code GitHub Copilot global + optional workspace install
  const copOut = JSON.parse(
    execFileSync(
      process.execPath,
      [
        path.join(ROOT, 'scripts', 'install-global.mjs'),
        '--target',
        'vscode-copilot',
        '--copilot-home',
        copilotHome,
        '--vscode-user-dir',
        vscodeUser,
        '--copilot-workspace',
        sampleWs
      ],
      { encoding: 'utf8' }
    )
  );
  assert.equal(copOut.copilotInstalled, true);
  assert.ok(fs.existsSync(path.join(copilotHome, 'skills', 'foss-remediator', 'SKILL.md')));
  assert.ok(fs.existsSync(path.join(copilotHome, 'hooks', 'foss-guardrails.json')));
  assert.ok(fs.existsSync(path.join(copilotHome, 'agents', 'foss-orchestrator.agent.md')));
  assert.ok(fs.existsSync(path.join(copilotHome, 'prompts', 'foss-run.prompt.md')));
  const userMcp = JSON.parse(fs.readFileSync(copOut.vscodeMcpJsonPath, 'utf8'));
  assert.equal(userMcp.servers['foss-remediator'].type, 'stdio');

  // Verify optional team workspace files
  assert.ok(fs.existsSync(path.join(sampleWs, '.vscode', 'mcp.json')));
  assert.ok(fs.existsSync(path.join(sampleWs, '.github', 'copilot-instructions.md')));
  assert.ok(fs.existsSync(path.join(sampleWs, '.github', 'hooks', 'foss-guardrails.json')));
  assert.ok(fs.existsSync(path.join(sampleWs, '.github', 'skills', 'foss-remediator', 'SKILL.md')));
});
