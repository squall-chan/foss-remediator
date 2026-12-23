import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  assertNoProprietaryCoreLeakage,
  assertPureMarkdownDir,
  assertStandaloneOpenCodeKitSafe,
  scanStandaloneOpenCodeKit
} from '../../scripts/ip-boundary-check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('carveout-1: Dual-Mode packages/foss-remediator-skill/ works cleanly when copied standalone without harness', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], {
    cwd: ROOT,
    encoding: 'utf8'
  });

  const tmpBase = mkTmp('foss-carveout-skill-');
  try {
    const isolatedSkillDir = path.join(tmpBase, 'skills', 'foss-remediator');
    fs.cpSync(path.join(ROOT, 'packages', 'foss-remediator-skill'), isolatedSkillDir, { recursive: true });

    // Pure Markdown + 0 proprietary core IP leaks
    assert.doesNotThrow(() => assertPureMarkdownDir(isolatedSkillDir));
    assert.doesNotThrow(() => assertNoProprietaryCoreLeakage(isolatedSkillDir));

    // Size cap + Dual-Mode markers + zero internal @hkbank org branding
    const skillMdPath = path.join(isolatedSkillDir, 'SKILL.md');
    const skillBytes = fs.statSync(skillMdPath).size;
    assert.ok(skillBytes <= 4000, `SKILL.md must remain <= 4000B (got ${skillBytes}B)`);

    const skillMd = fs.readFileSync(skillMdPath, 'utf8');
    assert.match(skillMd, /^---\r?\nname:\s*foss-remediator\r?\ndescription:/);
    assert.match(skillMd, /Standalone Mode/i);
    assert.match(skillMd, /Optional Harness Mode/i);
    assert.match(skillMd, /references\/standalone-manual-workflow\.md/);
    assert.match(skillMd, /references\/cli-and-portfolio-guide\.md/);

    // Zero internal org scope leaks across the entire carved-out skill folder
    for (const entry of fs.readdirSync(isolatedSkillDir, { recursive: true })) {
      const full = path.join(isolatedSkillDir, String(entry));
      if (!fs.statSync(full).isFile()) continue;
      const body = fs.readFileSync(full, 'utf8');
      assert.ok(!/@hkbank\//i.test(body), `External skill file must not expose @hkbank/ scope: ${entry}`);
    }

    // Every relative markdown reference link in SKILL.md resolves inside the isolated carved-out folder
    const linkMatches = [...skillMd.matchAll(/\]\((references\/[^)]+\.md)\)/g)].map((m) => m[1]);
    assert.ok(linkMatches.length >= 5, `Expected >=5 reference links in SKILL.md, got ${linkMatches.length}`);
    for (const rel of linkMatches) {
      assert.ok(fs.existsSync(path.join(isolatedSkillDir, rel)), `Broken reference link in carved-out skill: ${rel}`);
    }
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-2: Standalone packages/foss-remediator-opencode-kit/ is plug-and-play without harness, plugins, or IP leaks', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], {
    cwd: ROOT,
    encoding: 'utf8'
  });

  const tmpBase = mkTmp('foss-carveout-kit-');
  try {
    const isolatedKitDir = path.join(tmpBase, 'target-app-with-kit');
    fs.cpSync(path.join(ROOT, 'packages', 'foss-remediator-opencode-kit'), isolatedKitDir, { recursive: true });

    // Confirm ZERO harness/ or plugins/ exist in isolated dir
    assert.equal(fs.existsSync(path.join(isolatedKitDir, 'harness')), false);
    assert.equal(fs.existsSync(path.join(isolatedKitDir, '.opencode', 'plugins')), false);
    assert.equal(
      fs.existsSync(path.join(isolatedKitDir, '.opencode', 'commands', 'foss-bootstrap-ontology.md')),
      false,
      'Proprietary ontology bootstrap command must NEVER be included in external standalone kit'
    );

    // Run full standalone kit safety & IP audit
    assert.doesNotThrow(() => assertStandaloneOpenCodeKitSafe(isolatedKitDir));

    // Verify opencode.json resolves default_agent & instructions inside isolated folder and forbids harness CLI rules
    const ocCfg = JSON.parse(fs.readFileSync(path.join(isolatedKitDir, 'opencode.json'), 'utf8'));
    assert.equal(ocCfg.default_agent, 'foss-orchestrator');
    assert.ok(
      fs.existsSync(path.join(isolatedKitDir, '.opencode', 'agents', `${ocCfg.default_agent}.md`)),
      'default_agent must resolve to an existing agent inside the kit'
    );
    const hasHarnessRule = (ocCfg.permissions || []).some((p) => String(p.resource || '').includes('harness'));
    assert.equal(hasHarnessRule, false, 'Standalone opencode.json must not reference node harness/*');

    // Verify lean OPENCODE_INSTRUCTIONS.md <= 1800B
    const instrPath = path.join(isolatedKitDir, '.opencode', 'OPENCODE_INSTRUCTIONS.md');
    assert.ok(fs.statSync(instrPath).size <= 1800, 'Standalone OPENCODE_INSTRUCTIONS.md must remain <= 1800B');

    // Verify exact 5-agent roster & anti-deadlock permissions
    const expectedAgents = [
      'foss-orchestrator',
      'foss-remediation-architect',
      'foss-test-architect',
      'foss-remediator',
      'foss-review-summarizer'
    ];
    const actualAgents = fs
      .readdirSync(path.join(isolatedKitDir, '.opencode', 'agents'))
      .filter((f) => f.endsWith('.md'))
      .map((f) => f.replace(/\.md$/, ''))
      .sort();
    assert.deepEqual(actualAgents, [...expectedAgents].sort());

    const archMd = fs.readFileSync(
      path.join(isolatedKitDir, '.opencode', 'agents', 'foss-remediation-architect.md'),
      'utf8'
    );
    assert.match(archMd, /edit:\s*deny/);
    assert.match(archMd, /write:\s*deny/);
    assert.match(archMd, /"rg \*":\s*allow/, 'Read-only architect must be able to run rg without harness');
    assert.match(archMd, /"git diff\*":\s*allow/);

    // Verify every command's declared agent exists in the kit
    const cmdDir = path.join(isolatedKitDir, '.opencode', 'commands');
    const cmdFiles = fs.readdirSync(cmdDir).filter((f) => f.endsWith('.md'));
    assert.ok(cmdFiles.length >= 7, `Expected >=7 standalone commands, got ${cmdFiles.length}`);
    for (const cmdFile of cmdFiles) {
      const raw = fs.readFileSync(path.join(cmdDir, cmdFile), 'utf8');
      const m = raw.match(/^agent:\s*(\S+)/m);
      assert.ok(m, `Command ${cmdFile} must declare an agent`);
      assert.ok(
        expectedAgents.includes(m[1]),
        `Command ${cmdFile} references unknown agent ${m[1]}`
      );
    }

    // Verify zero Core Harness CLI guide or references exist anywhere inside the external OpenCode kit!
    const kitSkillDir = path.join(isolatedKitDir, '.opencode', 'skills', 'foss-remediator');
    assert.equal(
      fs.existsSync(path.join(kitSkillDir, 'references', 'cli-and-portfolio-guide.md')),
      false,
      'cli-and-portfolio-guide.md MUST NOT be bundled inside packages/foss-remediator-opencode-kit/'
    );
    const kitSkill = fs.readFileSync(path.join(kitSkillDir, 'SKILL.md'), 'utf8');
    assert.ok(Buffer.byteLength(kitSkill, 'utf8') <= 4000, 'Kit SKILL.md must remain <= 4000B');
    assert.ok(!/cli-and-portfolio-guide|cyber-core-harness|cli\.mjs/i.test(kitSkill), 'Kit SKILL.md must contain zero Core Harness CLI references');
    const kitLinks = Array.from(new Set([...kitSkill.matchAll(/\]\((references\/[^)]+\.md)\)/g)].map((m) => m[1])));
    assert.equal(kitLinks.length, 4, 'Kit SKILL.md must link exclusively to the 4 standalone reference docs');
    for (const rel of kitLinks) {
      assert.ok(fs.existsSync(path.join(kitSkillDir, rel)), `Broken reference link in kit skill: ${rel}`);
    }
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-3: Negative verification proves scanStandaloneOpenCodeKit catches plugins, deadlocks, harness imports, and IP leaks', () => {
  const tmpBase = mkTmp('foss-carveout-neg-');
  try {
    const mutatedKit = path.join(tmpBase, 'mutated-kit');
    fs.cpSync(path.join(ROOT, 'packages', 'foss-remediator-opencode-kit'), mutatedKit, { recursive: true });

    // Inject every failure mode we identified during the design validation run
    fs.mkdirSync(path.join(mutatedKit, '.opencode', 'plugins'), { recursive: true });
    fs.writeFileSync(
      path.join(mutatedKit, '.opencode', 'plugins', 'foss-guardrail.ts'),
      'import { x } from "../../harness/lib/policy-engine.mjs";\n',
      'utf8'
    );
    fs.appendFileSync(
      path.join(mutatedKit, '.opencode', 'agents', 'foss-remediation-architect.md'),
      '\nCall foss_sca and query v_agent_architect_context with @hkbank/cyber-core-harness.\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(mutatedKit, '.opencode', 'skills', 'foss-remediator', 'references', 'cli-and-portfolio-guide.md'),
      'Run `node <cyber-core-harness>/cli.mjs daily-run`.\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(mutatedKit, 'opencode.json'),
      JSON.stringify({ default_agent: 'foss-orchestrator', instructions: ['.opencode/MISSING.md'], permissions: [] }),
      'utf8'
    );

    const issues = scanStandaloneOpenCodeKit(mutatedKit);
    const ruleIds = new Set(issues.map((i) => i.ruleId));

    assert.ok(ruleIds.has('KIT-PLUGIN-FORBIDDEN'), 'Must catch .opencode/plugins/');
    assert.ok(ruleIds.has('KIT-CODE-FORBIDDEN'), 'Must catch .ts/.mjs code files');
    assert.ok(ruleIds.has('KIT-CORE-CLI-FILE'), 'Must catch cli-and-portfolio-guide.md leakage');
    assert.ok(ruleIds.has('KIT-HARNESS-MCP-TOOL'), 'Must catch nonexistent foss_* MCP tool calls');
    assert.ok(ruleIds.has('KIT-ORG-SCOPE'), 'Must catch @hkbank/ org scope');
    assert.ok(ruleIds.has('PROP-SCHEMA-TABLE'), 'Must catch proprietary SQLite view leaks');
    assert.ok(ruleIds.has('KIT-MISSING-SAFETY-DENY'), 'Must catch missing -DskipTests/--no-verify safety denies');
    assert.ok(ruleIds.has('KIT-BROKEN-INSTRUCTION-PATH'), 'Must catch broken opencode.json instruction paths');
    assert.throws(() => assertStandaloneOpenCodeKitSafe(mutatedKit), /STANDALONE OPENCODE KIT VALIDATION FAILED/);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-4: Internal full-harness .opencode/ remains intact with plugin, ontology command, and core tools', () => {
  assert.ok(fs.existsSync(path.join(ROOT, '.opencode', 'plugins', 'foss-guardrail.ts')));
  assert.ok(fs.existsSync(path.join(ROOT, '.opencode', 'commands', 'foss-bootstrap-ontology.md')));
  assert.ok(fs.existsSync(path.join(ROOT, '.opencode', 'agents', 'foss-orchestrator.md')));
  assert.ok(fs.existsSync(path.join(ROOT, '.opencode', 'agents', 'foss-remediation-architect.md')));
});
