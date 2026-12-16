import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { PROPRIETARY_CORE_INTELLIGENCE } from '../core/intelligence/index.mjs';
import { FOSS_TOOL_SCHEMAS, filterToolsForRole, PROPRIETARY_CORE_ONLY_ACTIONS } from '../lib/tool-dispatcher.mjs';
import {
  assertCoreIntelligencePresent,
  assertNoProprietaryCoreLeakage,
  assertPureMarkdownDir,
  scanDirectoryForProprietaryLeakage
} from '../../scripts/ip-boundary-check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

test('ip-1: Proprietary Graph + Ontology engine lives exclusively inside harness/core/intelligence and private packages', () => {
  assert.equal(PROPRIETARY_CORE_INTELLIGENCE.classification, 'PROPRIETARY_CORE_ONLY');
  assert.equal(PROPRIETARY_CORE_INTELLIGENCE.shareableInExternalSkills, false);

  // Confirm source core intelligence location
  assertCoreIntelligencePresent(ROOT);

  // Confirm no duplicate legacy flat copies remain under harness/lib or harness/data
  const removedLegacyPaths = [
    'harness/lib/cyber-ontology.mjs',
    'harness/lib/graph-advisor.mjs',
    'harness/lib/ontology-bootstrap.mjs',
    'harness/data/ontology-core.json',
    'harness/data/regulatory-packs.json'
  ];
  for (const rel of removedLegacyPaths) {
    assert.equal(fs.existsSync(path.join(ROOT, rel)), false, `Legacy flat file must not remain outside harness/core/intelligence: ${rel}`);
  }

  // Confirm built private Core Harness contains proprietary core intelligence + manifest
  const corePkgDir = path.join(ROOT, 'packages', 'cyber-core-harness');
  assertCoreIntelligencePresent(corePkgDir);
  const manifestPath = path.join(corePkgDir, 'CORE_BOUNDARY_MANIFEST.json');
  assert.ok(fs.existsSync(manifestPath), 'CORE_BOUNDARY_MANIFEST.json must be emitted in private core harness');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.equal(manifest.classification, 'PROPRIETARY_CORE_ONLY');
  assert.equal(manifest.proprietaryCore.private, true);

  // Confirm all private internal packages enforce private: true and license: UNLICENSED
  for (const pkgRel of [
    'packages/cyber-core-harness/package.json',
    'packages/opencode-foss-guardrail/package.json',
    'packages/opencode-v1-foss-guardrail/package.json'
  ]) {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, pkgRel), 'utf8'));
    assert.equal(pkg.private, true, `${pkgRel} must enforce private: true`);
    assert.equal(pkg.license, 'UNLICENSED', `${pkgRel} must enforce license: UNLICENSED`);
  }
});

test('ip-2: External thin skills contain ZERO code and ZERO proprietary Graph/Ontology leakage, and build guard blocks leaks', () => {
  const skillDirs = [
    path.join(ROOT, 'packages', 'foss-remediator-skill'),
    path.join(ROOT, 'packages', 'skills')
  ];
  for (const dir of skillDirs) {
    assert.doesNotThrow(() => assertPureMarkdownDir(dir), `Thin skill ${dir} must be pure Markdown`);
    assert.doesNotThrow(() => assertNoProprietaryCoreLeakage(dir), `Thin skill ${dir} must have 0 proprietary leaks`);
  }

  // Active negative verification: leakage detector must catch every class of proprietary leak!
  const tmpLeakDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-ip-leak-test-'));
  try {
    fs.writeFileSync(
      path.join(tmpLeakDir, 'SKILL.md'),
      '# Bad Skill\nRun `cli.mjs ontology bootstrap` and query `bom-leverage` from `graph_nodes` via `cyber-ontology`.\n',
      'utf8'
    );
    const hits = scanDirectoryForProprietaryLeakage(tmpLeakDir);
    assert.ok(hits.length >= 4, `Expected >=4 proprietary leak hits, got ${hits.length}`);
    assert.throws(() => assertNoProprietaryCoreLeakage(tmpLeakDir), /PROPRIETARY CORE IP LEAK BLOCKED/);

    fs.writeFileSync(path.join(tmpLeakDir, 'sneaky.mjs'), 'export const x = 1;\n', 'utf8');
    assert.throws(() => assertPureMarkdownDir(tmpLeakDir), /ZERO code\/data files/);
  } finally {
    fs.rmSync(tmpLeakDir, { recursive: true, force: true });
  }
});

test('ip-3: Runtime MCP CYBER_CORE_EXPOSURE=thin-skill hides and blocks proprietary Graph/Ontology actions while keeping thin queries live', () => {
  const thinTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'all', { exposure: 'thin-skill' });
  const thinAudit = thinTools.find((t) => t.name === 'foss_audit');
  const thinQuery = thinTools.find((t) => t.name === 'foss_query');
  assert.ok(thinAudit && thinQuery);

  for (const blocked of PROPRIETARY_CORE_ONLY_ACTIONS.foss_audit) {
    assert.equal(thinAudit.inputSchema.properties.action.enum.includes(blocked), false, `thin-skill must hide foss_audit:${blocked}`);
  }
  for (const blocked of PROPRIETARY_CORE_ONLY_ACTIONS.foss_query) {
    assert.equal(thinQuery.inputSchema.properties.action.enum.includes(blocked), false, `thin-skill must hide foss_query:${blocked}`);
  }
  assert.equal('ontologyDir' in thinQuery.inputSchema.properties, false, 'thin-skill must hide ontologyDir parameter');
  assert.ok(thinQuery.inputSchema.properties.action.enum.includes('app-breakdown'));
  assert.ok(thinQuery.inputSchema.properties.action.enum.includes('repo-bundles'));

  // Live stdio MCP verification under FOSS_MCP_ROLE=thin-reader & CYBER_CORE_EXPOSURE=thin-skill
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const reqs =
    [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'foss_query', arguments: { action: 'bom-leverage' } }
      }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'foss_query', arguments: { action: 'list-tasks' } }
      })
    ].join('\n') + '\n';

  const res = spawnSync(process.execPath, [mcpPath], {
    input: reqs,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'thin-reader', CYBER_CORE_EXPOSURE: 'thin-skill' },
    timeout: 15000
  });
  assert.equal(res.status, 0, res.stderr);
  const msgs = res.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));

  // tools/list returns ONLY thin foss_query with 0 proprietary actions
  const listed = msgs[1].result.tools;
  assert.equal(listed.length, 1);
  assert.equal(listed[0].name, 'foss_query');
  assert.equal(listed[0].inputSchema.properties.action.enum.includes('bom-leverage'), false);
  assert.equal(listed[0].inputSchema.properties.action.enum.includes('ontology-schema'), false);

  // Attempting to call a proprietary action directly is hard-blocked at runtime!
  assert.equal(msgs[2].result.isError, true);
  assert.match(msgs[2].result.content[0].text, /Proprietary Core Intelligence action 'bom-leverage' .* is restricted/i);

  // Standard thin query (`list-tasks`) still works cleanly!
  assert.equal(msgs[3].result.isError, false);
  const tasksOut = JSON.parse(msgs[3].result.content[0].text);
  assert.ok(Array.isArray(tasksOut.tasks) && tasksOut.tasks.length >= 2);
});
