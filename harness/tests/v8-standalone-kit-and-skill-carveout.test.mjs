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
      path.join(mutatedKit, '.opencode', 'skills', 'foss-remediator', 'scripts', 'lite-bad-leak.mjs'),
      "import { DatabaseSync } from 'node:sqlite';\nimport axios from 'axios';\n// portfolio-scheduler leak\nexport const x = DatabaseSync || axios;\n",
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
    assert.ok(ruleIds.has('KIT-CODE-FORBIDDEN'), 'Must catch .ts/.mjs code files outside scripts/lite-*.mjs');
    assert.ok(ruleIds.has('KIT-CORE-CLI-FILE'), 'Must catch cli-and-portfolio-guide.md leakage');
    assert.ok(ruleIds.has('KIT-HARNESS-MCP-TOOL'), 'Must catch nonexistent foss_* MCP tool calls');
    assert.ok(ruleIds.has('KIT-ORG-SCOPE'), 'Must catch @hkbank/ org scope');
    assert.ok(ruleIds.has('PROP-SCHEMA-TABLE'), 'Must catch proprietary SQLite view leaks');
    assert.ok(ruleIds.has('KIT-LITE-NO-SQLITE'), 'Must block SQLite inside degraded lite scripts');
    assert.ok(ruleIds.has('KIT-LITE-NO-PRIVATE-ENGINE'), 'Must block private fleet engine refs inside degraded lite scripts');
    assert.ok(ruleIds.has('KIT-LITE-FORBIDDEN-IMPORT'), 'Must block third-party npm imports inside degraded lite scripts');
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

test('carveout-5: Standalone OpenCode kit workflow & alignment docs cover all 15 Architecture Principles with zero harness leakage', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], {
    cwd: ROOT,
    encoding: 'utf8'
  });

  const kitRoot = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit');
  assert.doesNotThrow(() => assertStandaloneOpenCodeKitSafe(kitRoot));

  const workflowGuidePath = path.join(kitRoot, 'WORKFLOW_GUIDE.md');
  const alignMatrixPath = path.join(kitRoot, 'ARCHITECTURE_ALIGNMENT.md');
  const installGuidePath = path.join(kitRoot, 'INSTALLATION.md');
  const execHighlightsPath = path.join(kitRoot, 'EXECUTIVE_HIGHLIGHTS.md');
  const readmePath = path.join(kitRoot, 'README.md');
  const manualRefPath = path.join(
    kitRoot,
    '.opencode',
    'skills',
    'foss-remediator',
    'references',
    'standalone-manual-workflow.md'
  );
  const archAgentPath = path.join(kitRoot, '.opencode', 'agents', 'foss-remediation-architect.md');
  const remAgentPath = path.join(kitRoot, '.opencode', 'agents', 'foss-remediator.md');
  const revAgentPath = path.join(kitRoot, '.opencode', 'agents', 'foss-review-summarizer.md');

  for (const p of [workflowGuidePath, alignMatrixPath, installGuidePath, execHighlightsPath, readmePath, manualRefPath]) {
    assert.ok(fs.existsSync(p), `Missing standalone kit guidance file: ${p}`);
  }

  const installGuide = fs.readFileSync(installGuidePath, 'utf8');
  const execHighlights = fs.readFileSync(execHighlightsPath, 'utf8');
  const readmeContent = fs.readFileSync(readmePath, 'utf8');
  assert.ok(fs.existsSync(path.join(kitRoot, '.gitignore')), 'Standalone GitHub kit should include .gitignore');
  assert.match(readmeContent, /git clone https:\/\/github\.com/i);
  assert.match(installGuide, /git clone https:\/\/github\.com/i);
  assert.match(installGuide, /Global User Install/i);
  assert.match(installGuide, /Project-Level Install/i);
  assert.match(installGuide, /\.git\/info\/exclude/i);
  assert.match(installGuide, /Smoke Verification/i);
  assert.match(installGuide, /Uninstallation/i);
  assert.match(execHighlights, /1-Page Leadership Brief/i);
  assert.match(execHighlights, /GR-005/);
  assert.match(execHighlights, /STOP-003/);
  assert.match(execHighlights, /GR-010v2/);

  // Ensure the kit reads 100% natively as its own standalone GitHub repository (zero monorepo/carve-out/degraded wording!)
  const nonStandaloneJargonRe = /\b(?:carved-out|degraded|full[- ]platform|full enterprise fleet platform|Standalone Mode|when attached)\b|~50%/i;
  const walkFiles = (d) => {
    const acc = [];
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) acc.push(...walkFiles(full));
      else acc.push(full);
    }
    return acc;
  };
  for (const f of walkFiles(kitRoot)) {
    const body = fs.readFileSync(f, 'utf8');
    const hit = body.match(nonStandaloneJargonRe);
    assert.equal(hit, null, `Standalone repo file ${path.relative(kitRoot, f)} must not contain monorepo/degraded phrasing: "${hit?.[0]}"`);
  }

  const workflowGuide = fs.readFileSync(workflowGuidePath, 'utf8');
  const alignMatrix = fs.readFileSync(alignMatrixPath, 'utf8');
  const manualRef = fs.readFileSync(manualRefPath, 'utf8');
  const archAgent = fs.readFileSync(archAgentPath, 'utf8');
  const remAgent = fs.readFileSync(remAgentPath, 'utf8');
  const revAgent = fs.readFileSync(revAgentPath, 'utf8');

  // Verify all 15 principles are explicitly mapped in ARCHITECTURE_ALIGNMENT.md
  for (let i = 1; i <= 15; i++) {
    assert.match(alignMatrix, new RegExp(`\\|\\s*\\*\\*${i}\\*\\*\\s*\\|`), `ARCHITECTURE_ALIGNMENT.md must map Principle #${i}`);
  }

  // Verify key upgraded principles across workflow guide, synced manual ref, and specialist agents
  const combined = [workflowGuide, alignMatrix, manualRef, archAgent, remAgent, revAgent].join('\n');
  for (const requiredPattern of [
    /clm-maven-plugin:evaluate/i,
    /help:effective-pom/i,
    /Rank-1/i,
    /External Fix Version \(Record-Only/i,
    /NEVER apply an external-only fix/i,
    /testsExecuted\s*>=\s*1/i,
    /CI-GATE-09/i,
    /npm install --ignore-scripts/i,
    /72-hour|72h/i,
    /CISA SSVC/i,
    /foss-tier3/i,
    /strictly EXCLUD/i,
    /lite-scan\.mjs/i,
    /lite-triage\.mjs/i,
    /lite-gate\.mjs/i,
    /lite-package\.mjs/i
  ]) {
    assert.match(combined, requiredPattern, `Standalone kit missing required architecture guidance: ${requiredPattern}`);
  }
});

test('carveout-6: Degraded lite scripts (lite-scan, lite-triage, lite-gate, lite-package) work end-to-end completely standalone without harness', async () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], {
    cwd: ROOT,
    encoding: 'utf8'
  });

  const tmpBase = mkTmp('foss-lite-e2e-');
  const repoDir = path.join(tmpBase, 'sample-bank-svc');
  const outRoot = path.join(tmpBase, 'workspace', 'sample-bank-svc');
  const scriptsDir = path.join(tmpBase, 'standalone-scripts');
  try {
    fs.cpSync(
      path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts'),
      scriptsDir,
      { recursive: true }
    );
    fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'src', 'test', 'java', 'com', 'bank'), { recursive: true });

    const initialPom = `<project><modelVersion>4.0.0</modelVersion>
  <parent><groupId>com.corp</groupId><artifactId>bank-parent</artifactId><version>3.1.0</version><relativePath/></parent>
  <artifactId>sample-bank-svc</artifactId>
  <dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
    <dependency><groupId>com.vendor</groupId><artifactId>ext-only-lib</artifactId><version>1.4.2</version></dependency>
  </dependencies>
</project>\n`;
    fs.writeFileSync(path.join(repoDir, 'pom.xml'), initialPom, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'PolicyLoader.java'),
      'package com.bank;\nimport org.yaml.snakeyaml.Yaml;\npublic class PolicyLoader {\n  public Object load(String s) {\n    return new Yaml().load(s);\n  }\n}\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'test', 'java', 'com', 'bank', 'ExistingTest.java'),
      'package com.bank;\nclass ExistingTest {}\n',
      'utf8'
    );

    // Initialize isolated Git repo on main
    const git = (args) => execFileSync('git', args, { cwd: repoDir, encoding: 'utf8' });
    git(['init', '-b', 'main']);
    git(['config', 'user.email', 'dev@example.com']);
    git(['config', 'user.name', 'Dev']);
    git(['add', '-A']);
    git(['commit', '-m', 'init']);

    // 1. lite-scan.mjs CLI: detects Maven, external corporate parent, ±12-line snippet & test exemplar
    const scanOut = JSON.parse(
      execFileSync(
        process.execPath,
        [path.join(scriptsDir, 'lite-scan.mjs'), '--repo', repoDir, '--package', 'org.yaml:snakeyaml', '--symbols', 'Yaml,load'],
        { encoding: 'utf8' }
      )
    );
    assert.equal(scanOut.inventory.ecosystem, 'java-maven');
    assert.equal(scanOut.inventory.parentInfo.hasExternalParent, true);
    assert.equal(scanOut.inventory.parentInfo.needsEffectivePom, true);
    assert.equal(scanOut.reachability.reachabilityVerdict, 'REACHABLE_DIRECT');
    assert.ok(scanOut.reachability.codeMatches.length >= 1);
    assert.ok(
      scanOut.reachability.codeMatches.some((m) => />>>\s+\d+\s+\|\s+.*new Yaml\(\)\.load/.test(m.snippet)),
      'lite-scan must extract ±12-line snippet with >>> marker on the actual call-site line'
    );
    assert.equal(scanOut.reachability.testExemplar, 'src/test/java/com/bank/ExistingTest.java');

    // 2. lite-triage.mjs: internal Tier 1 minor vs. strict Record-Only external fix vs. unpatched no-fabrication
    const { runLiteTriage } = await import(`file:///${path.join(scriptsDir, 'lite-triage.mjs').replace(/\\/g, '/')}`);
    const triage = await runLiteTriage({
      ecosystem: 'java-maven',
      nexusUrl: 'https://nexus.internal/repository/maven-public',
      offline: false,
      rows: [
        { cveId: 'CVE-2024-1111', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', internalFixedVersions: ['1.35'], severity: 'HIGH' },
        { cveId: 'CVE-2025-2222', packageKey: 'com.vendor:ext-only-lib', installedVersion: '1.4.2', internalFixedVersions: [], severity: 'CRITICAL', kev: true },
        { cveId: 'CVE-2025-3333', packageKey: 'com.vendor:unpatched-eol', installedVersion: '1.0.0', internalFixedVersions: [], severity: 'HIGH' }
      ],
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes('snakeyaml/maven-metadata.xml')) {
          return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>1.33</version><version>1.35</version></versions></versioning></metadata>' };
        }
        if (u.includes('ext-only-lib/maven-metadata.xml')) {
          return { ok: false, status: 404, text: async () => '' };
        }
        if (u.includes('unpatched-eol/maven-metadata.xml')) {
          return { ok: false, status: 404, text: async () => '' };
        }
        if (u.includes('api.osv.dev/v1/vulns/CVE-2025-2222')) {
          return { ok: true, status: 200, json: async () => ({ affected: [{ package: { ecosystem: 'Maven', name: 'com.vendor:ext-only-lib' }, ranges: [{ events: [{ fixed: '1.4.5' }] }] }] }) };
        }
        if (u.includes('api.osv.dev/v1/vulns/CVE-2025-3333')) {
          return { ok: true, status: 200, json: async () => ({ affected: [{ package: { ecosystem: 'Maven', name: 'com.vendor:unpatched-eol' }, ranges: [{ events: [{ introduced: '0' }] }] }] }) };
        }
        return { ok: false, status: 404, text: async () => '', json: async () => ({}) };
      }
    });
    const f1 = triage.findings.find((f) => f.cveId === 'CVE-2024-1111');
    const f2 = triage.findings.find((f) => f.cveId === 'CVE-2025-2222');
    const f3 = triage.findings.find((f) => f.cveId === 'CVE-2025-3333');
    assert.equal(f1.tier, 'TIER_1');
    assert.equal(f1.selectedVersion, '1.35');
    assert.equal(f1.externalFixRecordOnly, false);
    assert.equal(f2.tier, 'TIER_3');
    assert.equal(f2.selectedVersion, null, 'External-only fix MUST NOT set selectedVersion');
    assert.equal(f2.externalFixRecordOnly, true);
    assert.equal(f2.externalFixVersion, '1.4.5');
    assert.match(f2.externalFixUrl, /central\.sonatype\.com\/artifact\/com\.vendor\/ext-only-lib\/1\.4\.5/);
    assert.equal(f2.ssvc, 'Act');
    assert.equal(f3.externalFixVersion, null, 'Unpatched CVE MUST NOT fabricate external fix');
    assert.equal(f3.externalFixRecordOnly, false);

    const triagePath = path.join(repoDir, '.foss-remediator', 'triage.json');
    fs.mkdirSync(path.dirname(triagePath), { recursive: true });
    fs.writeFileSync(triagePath, JSON.stringify(triage, null, 2), 'utf8');

    // 3. lite-gate.mjs: audit-tests (reject bad -> pass good), seal, verify-seal, verify-build, check-blast
    const { auditTestsLite, checkBlastRadiusLite, sealBaselineTests, verifyBaselineSeal, verifyBuildLite } = await import(
      `file:///${path.join(scriptsDir, 'lite-gate.mjs').replace(/\\/g, '/')}`
    );
    const badTestRel = 'src/test/java/com/bank/BadTest.java';
    fs.writeFileSync(path.join(repoDir, badTestRel), '@Mock Yaml snakeyaml; @Test void t() { assertTrue(true); }\n', 'utf8');
    const badAudit = auditTestsLite(repoDir, [badTestRel], { forbiddenMocks: ['snakeyaml'] });
    assert.equal(badAudit.ok, false);
    assert.ok(badAudit.violations.some((v) => v.code === 'TAUTOLOGICAL_ASSERTION'));
    assert.ok(badAudit.violations.some((v) => v.code === 'MISSING_6_TAG_COMMENTS'));
    assert.ok(badAudit.violations.some((v) => v.code === 'TARGET_LIBRARY_MOCKED'));
    fs.rmSync(path.join(repoDir, badTestRel));

    const goodTestRel = 'src/test/java/com/bank/PolicyLoaderCveTest.java';
    fs.writeFileSync(
      path.join(repoDir, goodTestRel),
      `/**
 * CVE: CVE-2024-1111 (org.yaml:snakeyaml 1.33 -> 1.35)
 * Call-Site: src/main/java/com/bank/PolicyLoader.java:5 -> PolicyLoader.load -> new Yaml().load(s)
 * Return-Contract: Returns parsed Map payload consumed by policy engine
 * Failure-Mode: Unsafe YAML deserialization & strict parsing drift
 * Principles: P1, P2, P3, P4, P6, P10
 * Rationale: Guarantees real SnakeYAML parsing matches baseline contract after upgrade
 */
package com.bank;
class PolicyLoaderCveTest {
  void parsesValidPolicyMap() { Object res = new PolicyLoader().load("limit: 10"); if (res == null) throw new AssertionError(); }
}\n`,
      'utf8'
    );
    assert.equal(auditTestsLite(repoDir, [goodTestRel], { forbiddenMocks: ['snakeyaml'] }).ok, true);
    assert.equal(sealBaselineTests(repoDir, [goodTestRel]).ok, true);
    assert.equal(verifyBaselineSeal(repoDir).ok, true);

    // Commit baseline checkpoint branch
    git(['checkout', '-b', 'foss-baseline']);
    git(['add', goodTestRel]);
    git(['commit', '-m', 'sealed baseline tests']);

    // Test verify-build guards: skip flag blocked, compileall blocked, 0-test blocked, real test count passes
    assert.equal(verifyBuildLite(repoDir, { cmd: 'mvn test -DskipTests', tier: '1' }).ruleId, 'GR-003');
    assert.equal(verifyBuildLite(repoDir, { cmd: 'python -m compileall .', tier: '1' }).ruleId, 'STOP-003');
    const zeroTestRes = verifyBuildLite(repoDir, { cmd: 'node -e "console.log(\'compiled ok\')"', tier: '1' });
    assert.equal(zeroTestRes.ok, false);
    assert.equal(zeroTestRes.status, 'STOP_003_ZERO_TESTS_EXECUTED');
    const logPath = path.join(repoDir, '.foss-remediator', 'tier-1-build.log');
    const passBuildRes = verifyBuildLite(repoDir, {
      cmd: 'node -e "console.log(\'Tests run: 3, Failures: 0, Errors: 0\')"',
      tier: '1',
      logPath
    });
    assert.equal(passBuildRes.ok, true);
    assert.equal(passBuildRes.testsExecuted, 3);
    assert.ok(fs.existsSync(logPath));

    // Branch Tier 1 from foss-baseline, apply internal fix 1.33 -> 1.35
    git(['checkout', '-b', 'foss-tier1']);
    fs.writeFileSync(path.join(repoDir, 'pom.xml'), initialPom.replace('<version>1.33</version>', '<version>1.35</version>'), 'utf8');
    assert.equal(checkBlastRadiusLite(repoDir, { baseRef: 'foss-baseline', cveCount: 1, triageJsonPath: triagePath }).ok, true);

    // Negative check: leaking external-only fix version 1.4.5 into pom.xml MUST fail check-blast!
    fs.writeFileSync(
      path.join(repoDir, 'pom.xml'),
      initialPom.replace('<version>1.33</version>', '<version>1.35</version>').replace('<version>1.4.2</version>', '<version>1.4.5</version>'),
      'utf8'
    );
    const extLeakCheck = checkBlastRadiusLite(repoDir, { baseRef: 'foss-baseline', cveCount: 1, triageJsonPath: triagePath });
    assert.equal(extLeakCheck.ok, false);
    assert.ok(extLeakCheck.violations.some((v) => v.ruleId === 'EXTERNAL-RECORD-ONLY'));

    // Restore clean Tier 1 fix & commit
    fs.writeFileSync(path.join(repoDir, 'pom.xml'), initialPom.replace('<version>1.33</version>', '<version>1.35</version>'), 'utf8');
    git(['add', 'pom.xml']);
    git(['commit', '-m', 'tier 1 quick win']);

    // 4. lite-package.mjs: export Tier 1, create Tier 2, verify Tier 3 rejects Tier 2 ancestry & passes from Tier 1
    const { exportTierLite } = await import(`file:///${path.join(scriptsDir, 'lite-package.mjs').replace(/\\/g, '/')}`);
    const t1Exp = exportTierLite({
      repoDir,
      tier: '1',
      baseRef: 'foss-baseline',
      outRoot,
      triageJsonPath: triagePath,
      buildLogPath: logPath
    });
    assert.equal(t1Exp.ok, true);
    assert.ok(fs.existsSync(path.join(outRoot, 'tier-1-quick-wins', 'pr-package', 'changes.patch')));
    assert.ok(fs.existsSync(path.join(outRoot, 'tier-1-quick-wins', 'tier-1-build.log')));
    assert.match(fs.readFileSync(t1Exp.reportPath, 'utf8'), /org\.yaml:snakeyaml.*1\.33 -> 1\.35/);

    // Branch Tier 2 from Tier 1
    git(['checkout', '-b', 'foss-tier2']);
    fs.appendFileSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'PolicyLoader.java'), '// tier2 adaptation\n', 'utf8');
    git(['add', 'src/main/java/com/bank/PolicyLoader.java']);
    git(['commit', '-m', 'tier 2 major']);

    // Attempting Tier 3 while still on Tier 2 MUST be rejected!
    const badT3 = exportTierLite({
      repoDir,
      tier: '3',
      baseRef: 'foss-baseline',
      outRoot,
      triageJsonPath: triagePath,
      tier2Ref: 'foss-tier2'
    });
    assert.equal(badT3.ok, false);
    assert.match(badT3.error, /Tier 3 isolation violation/i);

    // Branch Tier 3 cleanly from Tier 1 -> succeeds and emits Record-Only External URL!
    git(['checkout', '-b', 'foss-tier3', 'foss-tier1']);
    const goodT3 = exportTierLite({
      repoDir,
      tier: '3',
      baseRef: 'foss-baseline',
      outRoot,
      triageJsonPath: triagePath,
      tier2Ref: 'foss-tier2'
    });
    assert.equal(goodT3.ok, true);
    const t3Report = fs.readFileSync(goodT3.reportPath, 'utf8');
    assert.match(t3Report, /1\.4\.5/);
    assert.match(t3Report, /central\.sonatype\.com\/artifact\/com\.vendor\/ext-only-lib\/1\.4\.5/);
    const csvContent = fs.readFileSync(goodT3.csvPath, 'utf8');
    assert.match(csvContent, /CVE-2024-1111,org\.yaml:snakeyaml,1\.33,TIER_1,MINOR_OR_PATCH_UPGRADE,Track\*,1\.35,,/);
    assert.match(csvContent, /CVE-2025-2222,com\.vendor:ext-only-lib,1\.4\.2,TIER_3,NO_FIX_REMEDIATION_PLAN,Act,,1\.4\.5,https:\/\/central\.sonatype\.com/);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-7: Distilled lite-scan.mjs supports 1-pass batch mode, N-level Maven parents, 9 ecosystems, call-site anatomy, failure hints & scan cache', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const { runLiteScan, inventoryRepoLite } = await import(`file:///${path.join(scriptsDir, 'lite-scan.mjs').replace(/\\/g, '/')}`);

  const tmpBase = mkTmp('foss-lite-scan-distilled-');
  try {
    // 1. Multi-level Maven chain (grandparent -> parent -> leaf) with Spring Boot 2.7 / Java 11 guard
    const grandDir = path.join(tmpBase, 'corp-grandparent');
    const midDir = path.join(tmpBase, 'lob-parent');
    const appDir = path.join(tmpBase, 'payment-api');
    fs.mkdirSync(grandDir, { recursive: true });
    fs.mkdirSync(midDir, { recursive: true });
    fs.mkdirSync(path.join(appDir, 'src', 'main', 'java', 'com', 'pay'), { recursive: true });

    fs.writeFileSync(
      path.join(grandDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.7.18</version><relativePath/></parent>
  <groupId>com.corp</groupId><artifactId>corp-grandparent</artifactId><version>1.0.0</version>
  <properties><java.version>11</java.version><snakeyaml.version>1.33</snakeyaml.version></properties>
</project>\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(midDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion>
  <parent><groupId>com.corp</groupId><artifactId>corp-grandparent</artifactId><version>1.0.0</version><relativePath>../corp-grandparent/pom.xml</relativePath></parent>
  <groupId>com.corp</groupId><artifactId>lob-parent</artifactId><version>2.0.0</version>
</project>\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(appDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion>
  <parent><groupId>com.corp</groupId><artifactId>lob-parent</artifactId><version>2.0.0</version><relativePath>../lob-parent/pom.xml</relativePath></parent>
  <artifactId>payment-api</artifactId>
  <dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>\${snakeyaml.version}</version></dependency>
  </dependencies>
</project>\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(appDir, 'src', 'main', 'java', 'com', 'pay', 'PolicyController.java'),
      `package com.pay;
import org.yaml.snakeyaml.Yaml;
public class PolicyController {
  @PostMapping("/api/v1/policy")
  public Object parsePolicy(String rawYaml) {
    try {
      Object parsed = new Yaml().load(rawYaml);
      return parsed.toString();
    } catch (IllegalArgumentException ex) {
      throw ex;
    }
  }
}\n`,
      'utf8'
    );

    // 1-pass multi-CVE batch mode with scan-cache.json
    const triagePath = path.join(appDir, '.foss-remediator', 'triage.json');
    fs.mkdirSync(path.dirname(triagePath), { recursive: true });
    fs.writeFileSync(
      triagePath,
      JSON.stringify({ findings: [{ cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml' }] }),
      'utf8'
    );

    const scan1 = runLiteScan({ repoDir: appDir, triageJsonPath: triagePath });
    assert.equal(scan1.inventory.ecosystem, 'java-maven');
    assert.ok(scan1.inventory.parentInfo.parentChainLocal.length >= 3, 'Must resolve N-level Maven parent chain');
    assert.equal(scan1.inventory.parentInfo.legacyBoot2Guard, true, 'Must activate Spring Boot 2.x / JDK < 17 compatibility guard');
    assert.ok(scan1.batchReachability.byPackage['org.yaml:snakeyaml'], 'Batch mode must populate per-package reachability');

    const r = scan1.batchReachability.byPackage['org.yaml:snakeyaml'];
    assert.equal(r.reachabilityVerdict, 'REACHABLE_DIRECT');
    assert.ok(r.reachingEndpoints.some((ep) => ep.includes('/api/v1/policy')), 'Must extract reaching REST endpoint');
    assert.ok(r.majorUpgradeFailureHints.some((h) => /SafeConstructor|LoaderOptions/i.test(h)), 'Must include curated SnakeYAML Track D failure hints');
    assert.ok(r.blastScore > 0, 'Must compute structural blast score');
    const callHit = r.codeMatches.find((m) => m.returnBinding === 'parsed');
    assert.ok(callHit, 'Must extract return-value binding variable');
    assert.ok(callHit.enclosingMethod && /parsePolicy/.test(callHit.enclosingMethod), 'Must capture enclosing method');
    assert.ok(callHit.downstreamReturnUsage.some((u) => u.includes('parsed.toString()')), 'Must capture downstream return usage');
    assert.ok(fs.existsSync(path.join(appDir, '.foss-remediator', 'scan-cache.json')), 'Must persist local scan-cache.json');

    // Second run hits scan cache cleanly
    const scan2 = runLiteScan({ repoDir: appDir, triageJsonPath: triagePath });
    assert.ok(scan2.cacheStats.cacheHits >= 1, 'Repeated scan must reuse scan-cache.json hits');

    // 2. Verify non-Maven ecosystems (Gradle, Ruby, PHP, Python pyproject.toml)
    const gradleDir = path.join(tmpBase, 'gradle-app');
    fs.mkdirSync(gradleDir, { recursive: true });
    fs.writeFileSync(path.join(gradleDir, 'build.gradle'), "dependencies { implementation 'com.fasterxml.jackson.core:jackson-databind:2.15.2' }\n", 'utf8');
    const gInv = inventoryRepoLite(gradleDir);
    assert.equal(gInv.ecosystem, 'java-gradle');
    assert.ok(gInv.components.some((c) => c.packageKey === 'com.fasterxml.jackson.core:jackson-databind' && c.installedVersion === '2.15.2'));

    const rubyDir = path.join(tmpBase, 'ruby-app');
    fs.mkdirSync(rubyDir, { recursive: true });
    fs.writeFileSync(path.join(rubyDir, 'Gemfile'), "gem 'rails', '7.1.3'\n", 'utf8');
    const rbInv = inventoryRepoLite(rubyDir);
    assert.equal(rbInv.ecosystem, 'ruby-bundler');
    assert.ok(rbInv.components.some((c) => c.packageKey === 'rails' && c.installedVersion === '7.1.3'));

    const phpDir = path.join(tmpBase, 'php-app');
    fs.mkdirSync(phpDir, { recursive: true });
    fs.writeFileSync(path.join(phpDir, 'composer.json'), JSON.stringify({ require: { 'laravel/framework': '^10.48.0' } }), 'utf8');
    const phpInv = inventoryRepoLite(phpDir);
    assert.equal(phpInv.ecosystem, 'php-composer');
    assert.ok(phpInv.components.some((c) => c.packageKey === 'laravel/framework'));
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('carveout-8: Distilled lite-triage.mjs supports Trivy/CycloneDX/SARIF, parallel multi-Nexus, >=90d EOL rejection & 72h cooldown with KEV bypass', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const { runLiteTriage, extractScaRowsFromJson, collectInternalNexusUrls } = await import(
    `file:///${path.join(scriptsDir, 'lite-triage.mjs').replace(/\\/g, '/')}`
  );

  const tmpBase = mkTmp('foss-lite-triage-distilled-');
  try {
    // 1. Multi-format SCA JSON parsers (Trivy, CycloneDX, SARIF)
    const trivyRows = extractScaRowsFromJson({
      Results: [{ Vulnerabilities: [{ VulnerabilityID: 'CVE-2024-9001', PkgName: 'django', InstalledVersion: '4.2.1', FixedVersion: '4.2.10', Severity: 'HIGH' }] }]
    });
    assert.equal(trivyRows.length, 1);
    assert.equal(trivyRows[0].cveId, 'CVE-2024-9001');
    assert.equal(trivyRows[0].internalFixedVersions[0], '4.2.10');

    const cdxRows = extractScaRowsFromJson({
      bomFormat: 'CycloneDX',
      components: [{ 'bom-ref': 'pkg:npm/axios@0.27.2', name: 'axios', version: '0.27.2' }],
      vulnerabilities: [{ id: 'CVE-2023-45857', affects: [{ ref: 'pkg:npm/axios@0.27.2' }] }]
    });
    assert.equal(cdxRows.length, 1);
    assert.equal(cdxRows[0].packageKey, 'axios');

    const sarifRows = extractScaRowsFromJson({
      runs: [{ results: [{ ruleId: 'CVE-2024-9002', message: { text: 'lodash@4.17.20 vulnerable' } }] }]
    });
    assert.equal(sarifRows.length, 1);
    assert.equal(sarifRows[0].cveId, 'CVE-2024-9002');

    // 2. Auto-discover internal URLs from .npmrc (excluding public registry.npmjs.org)
    fs.writeFileSync(
      path.join(tmpBase, '.npmrc'),
      'registry=https://nexus.corp.local/repository/npm-group/\n@public:registry=https://registry.npmjs.org/\n',
      'utf8'
    );
    const urls = collectInternalNexusUrls({ repoDir: tmpBase, env: {} });
    assert.ok(urls.includes('https://nexus.corp.local/repository/npm-group'));
    assert.equal(urls.some((u) => u.includes('npmjs.org')), false);

    // 3. Enforce >=90d EOL rejection AND 72h release-age cooldown (with KEV auto-bypass)
    const nowIso = new Date().toISOString();
    const oldIso = new Date(Date.now() - 10 * 86_400_000).toISOString();
    const soonEolDate = new Date(Date.now() + 20 * 86_400_000).toISOString().slice(0, 10);
    const safeEolDate = new Date(Date.now() + 365 * 86_400_000).toISOString().slice(0, 10);

    const res = await runLiteTriage({
      repoDir: tmpBase,
      ecosystem: 'node-npm',
      nexusUrls: ['https://nexus.corp.local/repository/npm-group'],
      concurrency: 4,
      rows: [
        // Non-KEV candidate published 0h ago -> blocked by 72h cooldown; falls back to 10d-old candidate
        { cveId: 'CVE-2025-4001', packageKey: 'fresh-lib', installedVersion: '1.0.0', internalFixedVersions: ['1.0.1'], severity: 'HIGH' },
        // Active KEV candidate published 0h ago -> bypasses 72h cooldown!
        { cveId: 'CVE-2025-4002', packageKey: 'kev-lib', installedVersion: '1.0.0', internalFixedVersions: ['1.0.2'], severity: 'CRITICAL', kev: true },
        // Imminent EOL (<90d) 2.x rejected -> picks safe 3.x!
        { cveId: 'CVE-2025-4003', packageKey: 'django', installedVersion: '2.2.1', internalFixedVersions: ['2.2.28'], severity: 'HIGH' }
      ],
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes('endoflife.date/api/django.json')) {
          return { ok: true, status: 200, json: async () => [{ cycle: '2.2', eol: soonEolDate }, { cycle: '4.2', eol: safeEolDate }] };
        }
        if (u.includes('/fresh-lib')) {
          return { ok: true, status: 200, json: async () => ({ versions: { '1.0.1': {}, '1.0.2': {} }, time: { '1.0.1': oldIso, '1.0.2': nowIso } }) };
        }
        if (u.includes('/kev-lib')) {
          return { ok: true, status: 200, json: async () => ({ versions: { '1.0.2': {} }, time: { '1.0.2': nowIso } }) };
        }
        if (u.includes('/django')) {
          return { ok: true, status: 200, json: async () => ({ versions: { '2.2.28': {}, '4.2.10': {} }, time: { '2.2.28': oldIso, '4.2.10': oldIso } }) };
        }
        return { ok: false, status: 404, text: async () => '', json: async () => ({}) };
      }
    });

    const fFresh = res.findings.find((f) => f.cveId === 'CVE-2025-4001');
    const fKev = res.findings.find((f) => f.cveId === 'CVE-2025-4002');
    const fEol = res.findings.find((f) => f.cveId === 'CVE-2025-4003');
    assert.equal(fFresh.selectedVersion, '1.0.1', 'Must skip <72h version 1.0.2 and select mature 1.0.1');
    assert.ok(fFresh.cooldownBlocked.some((c) => c.version === '1.0.2'), 'Must record cooldown-blocked candidate');
    assert.equal(fKev.selectedVersion, '1.0.2', 'Active KEV must bypass 72h release cooldown');
    assert.equal(fEol.selectedVersion, '4.2.10', 'Must reject <90d EOL 2.2.28 and select EOL-safe 4.2.10');
    assert.ok(fEol.rejectedImminentEol.some((e) => e.version === '2.2.28'), 'Must record rejected imminent-EOL version');
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-9: Distilled lite-remediate.mjs enforces baseline seal, applies Tier-1 bumps at 0 tokens, and refuses external-only & <parent> edits', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const { applyTier1RemediationsLite } = await import(`file:///${path.join(scriptsDir, 'lite-remediate.mjs').replace(/\\/g, '/')}`);
  const { sealBaselineTests } = await import(`file:///${path.join(scriptsDir, 'lite-gate.mjs').replace(/\\/g, '/')}`);

  const tmpBase = mkTmp('foss-lite-remediate-');
  try {
    fs.mkdirSync(path.join(tmpBase, 'src', 'test'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpBase, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion>
  <parent><groupId>com.corp</groupId><artifactId>bank-parent</artifactId><version>3.0.0</version></parent>
  <artifactId>demo</artifactId>
  <dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
    <dependency><groupId>commons-collections</groupId><artifactId>commons-collections</artifactId><version>3.2.1</version></dependency>
  </dependencies>
</project>\n`,
      'utf8'
    );
    const testRel = 'src/test/BaseTest.java';
    fs.writeFileSync(path.join(tmpBase, testRel), 'class BaseTest {}\n', 'utf8');

    const findings = [
      { cveId: 'CVE-1', ecosystem: 'java-maven', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', selectedVersion: '1.35', tier: 'TIER_1', track: 'MINOR_OR_PATCH_UPGRADE', externalFixRecordOnly: false },
      { cveId: 'CVE-2', ecosystem: 'java-maven', packageKey: 'commons-collections:commons-collections', installedVersion: '3.2.1', selectedVersion: null, tier: 'TIER_1', track: 'DEAD_DEPENDENCY_REMOVAL', externalFixRecordOnly: false },
      { cveId: 'CVE-3', ecosystem: 'java-maven', packageKey: 'com.corp:bank-parent', installedVersion: '3.0.0', selectedVersion: '3.0.5', tier: 'TIER_1', track: 'MINOR_OR_PATCH_UPGRADE', externalFixRecordOnly: false },
      { cveId: 'CVE-4', ecosystem: 'java-maven', packageKey: 'com.ext:only', installedVersion: '1.0.0', selectedVersion: null, externalFixVersion: '1.0.9', tier: 'TIER_3', track: 'NO_FIX_REMEDIATION_PLAN', externalFixRecordOnly: true }
    ];

    // 1. Unsealed repo MUST be refused (GR-001)
    const unsealedRes = applyTier1RemediationsLite({ repoDir: tmpBase, findings });
    assert.equal(unsealedRes.ok, false);
    assert.equal(unsealedRes.ruleId, 'GR-001');

    // 2. Seal baseline test -> Tier-1 quick wins apply cleanly; <parent> & external-only refused
    assert.equal(sealBaselineTests(tmpBase, [testRel]).ok, true);
    const okRes = applyTier1RemediationsLite({ repoDir: tmpBase, findings });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.appliedCount, 2);
    assert.equal(okRes.syntaxChecked, true);
    assert.ok(okRes.skipped.some((s) => s.reason === 'PARENT_EDIT_REQUIRES_EXPLICIT_PLAN'));
    assert.ok(okRes.skipped.some((s) => s.reason === 'EXTERNAL_RECORD_ONLY_FORBIDDEN'));

    const updatedPom = fs.readFileSync(path.join(tmpBase, 'pom.xml'), 'utf8');
    assert.match(updatedPom, /<version>1\.35<\/version>/);
    assert.doesNotMatch(updatedPom, /commons-collections/);
    assert.match(updatedPom, /<version>3\.0\.0<\/version>/, '<parent> must remain untouched');
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-10: Distilled lite-gate.mjs supports streaming 403 early-abort, env sanitization, syntax-check, P12 mutate-check, untracked GR-005 & verify-all', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const {
    auditTestsLite,
    checkBlastRadiusLite,
    mutateCheckLite,
    sealBaselineTests,
    syntaxCheckLite,
    verifyAllLite,
    verifyBuildLiteAsync
  } = await import(`file:///${path.join(scriptsDir, 'lite-gate.mjs').replace(/\\/g, '/')}`);

  const tmpBase = mkTmp('foss-lite-gate-distilled-');
  try {
    fs.mkdirSync(path.join(tmpBase, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpBase, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(tmpBase, 'src', 'calc.mjs'), 'export function doubleVal(x) {\n  return x * 2;\n}\n', 'utf8');
    const testRel = 'tests/calc.test.mjs';
    fs.writeFileSync(
      path.join(tmpBase, testRel),
      `/*
 * CVE: CVE-2025-0001 (calc 1.0 -> 1.1)
 * Call-Site: src/calc.mjs:2 -> doubleVal -> x * 2
 * Return-Contract: Returns numeric doubled value
 * Failure-Mode: Arithmetic drift
 * Principles: P1, P2, P3, P12
 * Rationale: Guarantees calculation contract holds after upgrade
 */
import assert from 'node:assert/strict';
import { doubleVal } from '../src/calc.mjs';
assert.equal(doubleVal(4), 8);
console.log('ℹ tests 1');
`,
      'utf8'
    );

    const git = (args) => execFileSync('git', args, { cwd: tmpBase, encoding: 'utf8' });
    git(['init', '-b', 'main']);
    git(['config', 'user.email', 'dev@example.com']);
    git(['config', 'user.name', 'Dev']);
    git(['add', '-A']);
    git(['commit', '-m', 'init']);

    // 1. Streaming early-abort on Nexus 403 quarantine (must abort well under 4s even if cmd would sleep 30s!)
    const t0 = Date.now();
    const qRes = await verifyBuildLiteAsync(tmpBase, {
      cmd: `node -e "console.error('HTTP 403 Forbidden: quarantined by policy'); setTimeout(() => {}, 30000)"`,
      tier: '1'
    });
    const elapsed = Date.now() - t0;
    assert.equal(qRes.ok, false);
    assert.equal(qRes.status, 'QUARANTINE_BLOCKED');
    assert.equal(qRes.abortedEarly, true);
    assert.ok(elapsed < 5000, `Streaming 403 early-abort must finish quickly (took ${elapsed}ms)`);

    // 2. Sanitized env strips secrets (GR-004)
    process.env.TEST_DUMMY_API_TOKEN = 'super-secret-value-123';
    try {
      const envRes = await verifyBuildLiteAsync(tmpBase, {
        cmd: `node -e "console.log('Tests run: 1'); console.log('LEAK=' + (process.env.TEST_DUMMY_API_TOKEN || 'CLEAN'))"`,
        tier: '1'
      });
      assert.equal(envRes.ok, true);
      assert.match(envRes.tailExcerpt, /LEAK=CLEAN/, 'GR-004 build env sanitization must strip *_TOKEN variables');
    } finally {
      delete process.env.TEST_DUMMY_API_TOKEN;
    }

    // 3. Sub-second syntax-check detects broken XML
    fs.writeFileSync(path.join(tmpBase, 'broken.xml'), '<project><dependencies></project>', 'utf8');
    assert.equal(syntaxCheckLite(tmpBase, ['broken.xml']).ok, false);
    fs.rmSync(path.join(tmpBase, 'broken.xml'));

    // 4. Expanded audit-tests: exempt Spring Boot contextLoads() and catch PHP createMock
    const sbTest = 'tests/ContextTest.java';
    fs.writeFileSync(
      path.join(tmpBase, sbTest),
      `// CVE: CVE-1\n// Call-Site: App\n// Return-Contract: ctx\n// Failure-Mode: boot\n// Principles: P1\n// Rationale: ok\n@Test void contextLoads() {}\n`,
      'utf8'
    );
    assert.equal(auditTestsLite(tmpBase, [sbTest]).ok, true, 'Spring Boot contextLoads() must be exempted from EMPTY_TEST_BODY');
    fs.rmSync(path.join(tmpBase, sbTest));

    const phpBad = 'tests/PhpMockTest.php';
    fs.writeFileSync(
      path.join(tmpBase, phpBad),
      `// CVE: CVE-1\n// Call-Site: App\n// Return-Contract: r\n// Failure-Mode: f\n// Principles: P2\n// Rationale: r\n$m = $this->createMock(GuzzleClient::class);\n`,
      'utf8'
    );
    assert.equal(auditTestsLite(tmpBase, [phpBad], { forbiddenMocks: ['GuzzleClient'] }).ok, false, 'Must detect PHP createMock target library mock');
    fs.rmSync(path.join(tmpBase, phpBad));

    // 5. Automated P12 mutate-check kills mutant and restores byte-exact original file
    const origBytes = fs.readFileSync(path.join(tmpBase, 'src', 'calc.mjs'));
    const mutRes = await mutateCheckLite(tmpBase, {
      file: 'src/calc.mjs',
      line: 2,
      cmd: `node "${path.join(tmpBase, testRel)}"`
    });
    assert.equal(mutRes.ok, true);
    assert.equal(mutRes.killed, true);
    assert.equal(mutRes.byteExactRestored, true);
    assert.deepEqual(fs.readFileSync(path.join(tmpBase, 'src', 'calc.mjs')), origBytes);

    // 6. Untracked non-test files count toward GR-005 blast radius
    for (let i = 1; i <= 6; i++) {
      fs.writeFileSync(path.join(tmpBase, 'src', `extra${i}.mjs`), 'export const v = 1;\n', 'utf8');
    }
    const untrackedBlast = checkBlastRadiusLite(tmpBase, { baseRef: 'HEAD', cveCount: 1 });
    assert.equal(untrackedBlast.ok, false, '6 untracked non-test files must trigger GR-005');
    for (let i = 1; i <= 6; i++) fs.rmSync(path.join(tmpBase, 'src', `extra${i}.mjs`));

    // 7. 1-command verify-all writes ci-gate-tier1.{json,md}
    assert.equal(sealBaselineTests(tmpBase, [testRel]).ok, true);
    const allRes = await verifyAllLite(tmpBase, {
      tier: '1',
      baseRef: 'HEAD',
      cmd: `node "${path.join(tmpBase, testRel)}"`,
      testFiles: [testRel],
      mutateFile: 'src/calc.mjs',
      mutateLine: 2
    });
    assert.equal(allRes.ok, true);
    assert.ok(fs.existsSync(allRes.jsonPath));
    assert.ok(fs.existsSync(allRes.mdPath));
    assert.ok(fs.existsSync(path.join(tmpBase, '.foss-remediator', 'local-memory.json')));
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('carveout-11: Distilled lite-package.mjs emits cumulative Tier 2 PR_DESCRIPTION with gate-json, guide, manifest.sha256, OpenVEX v0.2.0 & pure-Node tar.gz', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const { exportTierLite, emitOpenVexLite, archiveWorkspaceLite } = await import(
    `file:///${path.join(scriptsDir, 'lite-package.mjs').replace(/\\/g, '/')}`
  );

  const tmpBase = mkTmp('foss-lite-pkg-distilled-');
  const repoDir = path.join(tmpBase, 'svc-a');
  const outRoot = path.join(tmpBase, 'workspace', 'svc-a');
  try {
    fs.mkdirSync(repoDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'pom.xml'), '<project><version>1.0.0</version></project>\n', 'utf8');
    const git = (args) => execFileSync('git', args, { cwd: repoDir, encoding: 'utf8' });
    git(['init', '-b', 'main']);
    git(['config', 'user.email', 'dev@example.com']);
    git(['config', 'user.name', 'Dev']);
    git(['add', '-A']);
    git(['commit', '-m', 'base']);

    fs.writeFileSync(path.join(repoDir, 'pom.xml'), '<project><version>2.0.0</version></project>\n', 'utf8');
    git(['add', 'pom.xml']);
    git(['commit', '-m', 't2']);

    const triagePath = path.join(repoDir, '.foss-remediator', 'triage.json');
    const gatePath = path.join(repoDir, '.foss-remediator', 'ci-gate-tier2.json');
    fs.mkdirSync(path.dirname(triagePath), { recursive: true });
    fs.writeFileSync(
      triagePath,
      JSON.stringify({
        findings: [
          { cveId: 'CVE-2024-1', packageKey: 'org.a:minor-lib', ecosystem: 'java-maven', installedVersion: '1.0.0', selectedVersion: '1.0.5', tier: 'TIER_1', track: 'MINOR_OR_PATCH_UPGRADE', ssvc: 'Attend' },
          { cveId: 'CVE-2024-2', packageKey: 'org.b:major-lib', ecosystem: 'java-maven', installedVersion: '1.0.0', selectedVersion: '2.0.0', tier: 'TIER_2', track: 'MAJOR_UPGRADE', ssvc: 'Act' }
        ]
      }),
      'utf8'
    );
    fs.writeFileSync(
      gatePath,
      JSON.stringify({
        ok: true,
        gates: [{ id: 'CI-GATE-02', name: 'Real Native Build', status: 'PASS', detail: 'VERIFIED (testsExecuted=9)' }]
      }),
      'utf8'
    );

    // 1. Export Tier 2 with --gate-json -> cumulative Tier 1 + Tier 2 rows + guide + manifest.sha256
    const exp = exportTierLite({ repoDir, tier: '2', baseRef: 'HEAD~1', outRoot, triageJsonPath: triagePath, gateJsonPath: gatePath });
    assert.equal(exp.ok, true);
    assert.equal(exp.gateAttached, true);
    const prDesc = fs.readFileSync(exp.prDescriptionPath, 'utf8');
    assert.match(prDesc, /TIER_1 \(Included\)/);
    assert.match(prDesc, /TIER_2 \(Track D\)/);
    assert.match(prDesc, /VERIFIED \(testsExecuted=9\)/);
    assert.ok(fs.existsSync(exp.guidePath));
    assert.ok(fs.existsSync(exp.manifestPath));

    // 2. emit-vex produces valid OpenVEX v0.2.0 JSON
    const vexPath = path.join(outRoot, 'tier-2-track-d-major', 'openvex.json');
    const vex = emitOpenVexLite({ cveId: 'CVE-2024-99', packageKey: 'org.unused:lib', outPath: vexPath });
    assert.equal(vex.ok, true);
    assert.equal(vex.openvex['@context'], 'https://openvex.dev/ns/v0.2.0');
    assert.equal(vex.openvex.statements[0].status, 'not_affected');
    assert.ok(fs.existsSync(vexPath));

    // 3. Pure-Node POSIX USTAR .tar.gz fallback works cleanly and removes original folder (NO archive.sha256 sidecar!)
    const t2Rep = fs.readFileSync(exp.reportPath, 'utf8');
    assert.match(t2Rep, /## 0\. Report Metadata Summary/);
    assert.match(t2Rep, /Structured Change Explanation & Rationale/);
    const arch = archiveWorkspaceLite({ workspaceDir: outRoot, forcePureNode: true });
    assert.equal(arch.ok, true);
    assert.equal(arch.method, 'pure-node-ustar-gzip-level9');
    assert.ok(fs.existsSync(arch.archivePath));
    assert.equal(arch.sha256Path, null);
    assert.equal(fs.existsSync(`${arch.archivePath}.sha256`), false);
    assert.match(arch.sha256, /^[a-f0-9]{64}$/);
    assert.equal(fs.existsSync(outRoot), false);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-12: Distilled lite-install.mjs handles OpenCode v1 singular vs. v2 plural layouts and preserves user opencode.json', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const { installOpenCodeKitLite } = await import(`file:///${path.join(scriptsDir, 'lite-install.mjs').replace(/\\/g, '/')}`);

  const tmpBase = mkTmp('foss-lite-install-');
  try {
    // 1. Global OpenCode v1 install -> singular agent/ & command/, preserves custom key, 0 plugins
    const v1Home = path.join(tmpBase, 'oc-v1-home');
    fs.mkdirSync(v1Home, { recursive: true });
    fs.writeFileSync(path.join(v1Home, 'opencode.json'), JSON.stringify({ theme: 'nord', permissions: [] }), 'utf8');

    const v1Res = installOpenCodeKitLite({ mode: 'global', opencodeVersion: 'v1', configHome: v1Home });
    assert.equal(v1Res.ok, true);
    assert.equal(v1Res.opencodeLayout, 'v1-singular');
    assert.equal(v1Res.pluginsInstalled, 0);
    assert.ok(fs.existsSync(path.join(v1Home, 'agent', 'foss-orchestrator.md')));
    assert.ok(fs.existsSync(path.join(v1Home, 'command', 'foss-run.md')));
    assert.ok(fs.existsSync(path.join(v1Home, 'skills', 'foss-remediator', 'scripts', 'lite-remediate.mjs')));
    const mergedV1 = JSON.parse(fs.readFileSync(path.join(v1Home, 'opencode.json'), 'utf8'));
    assert.equal(mergedV1.theme, 'nord', 'Must preserve existing user opencode.json keys');
    assert.ok(mergedV1.permissions.some((p) => p.effect === 'deny' && String(p.resource).includes('-DskipTests')));

    // 2. Project OpenCode v2 install -> plural agents/ & commands/ + .git/info/exclude
    const projDir = path.join(tmpBase, 'target-proj');
    fs.mkdirSync(path.join(projDir, '.git', 'info'), { recursive: true });
    const v2Res = installOpenCodeKitLite({ mode: 'project', opencodeVersion: 'v2', targetRepo: projDir });
    assert.equal(v2Res.ok, true);
    assert.equal(v2Res.opencodeLayout, 'v2-plural');
    assert.equal(v2Res.pluginsInstalled, 0);
    assert.ok(fs.existsSync(path.join(projDir, '.opencode', 'agents', 'foss-orchestrator.md')));
    assert.ok(fs.existsSync(path.join(projDir, '.opencode', 'commands', 'foss-run.md')));
    const excl = fs.readFileSync(path.join(projDir, '.git', 'info', 'exclude'), 'utf8');
    assert.match(excl, /\.foss-remediator\//);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('carveout-13: 70%-distilled opencode-kit supports polyglot runtime auto-switch, cohesive Maven pinning, public Track D codemods, 0-token Tier-1 bisect/ladder recovery & Parent-First local batch waves', async () => {
  const scriptsDir = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts');
  const { clearLiteRuntimeCache, discoverInstalledRuntimesLite, resolveToolchainLite, recommendFastBuildCommandLite } = await import(
    `file:///${path.join(scriptsDir, 'lite-runtime.mjs').replace(/\\/g, '/')}`
  );
  const { verifyBuildLiteAsync } = await import(`file:///${path.join(scriptsDir, 'lite-gate.mjs').replace(/\\/g, '/')}`);
  const { applyTier1RemediationsLite, applyPublicCodemodsLite, recoverTier1BatchLite } = await import(
    `file:///${path.join(scriptsDir, 'lite-remediate.mjs').replace(/\\/g, '/')}`
  );
  const { buildParentFirstWavesLite, runLocalBatchLite } = await import(
    `file:///${path.join(scriptsDir, 'lite-batch.mjs').replace(/\\/g, '/')}`
  );

  const tmpBase = mkTmp('foss-kit-70pct-');
  try {
    // 1. lite-runtime.mjs: cached discovery, 4-tier precedence (User > Repo > Agent.md > Host), zero process.env mutation & fast build flags
    const nodesRoot = path.join(tmpBase, 'nodes');
    const node18 = path.join(nodesRoot, 'v18.20.4');
    const node22 = path.join(nodesRoot, 'v22.12.0');
    for (const nh of [node18, node22]) {
      const binDir = process.platform === 'win32' ? nh : path.join(nh, 'bin');
      fs.mkdirSync(binDir, { recursive: true });
      fs.writeFileSync(path.join(binDir, process.platform === 'win32' ? 'node.exe' : 'node'), 'stub', 'utf8');
    }
    clearLiteRuntimeCache();
    const list1 = discoverInstalledRuntimesLite({ runtimeKind: 'node', scanDirs: [nodesRoot], env: {} });
    const list2 = discoverInstalledRuntimesLite({ runtimeKind: 'node', scanDirs: [nodesRoot], env: {} });
    assert.equal(list1, list2, 'Runtime discovery cache should memoize repeated lookups');
    assert.deepEqual(list1.map((r) => r.major), [18, 22]);

    const webRepo = path.join(tmpBase, 'web-app');
    fs.mkdirSync(webRepo, { recursive: true });
    fs.writeFileSync(path.join(webRepo, 'package.json'), JSON.stringify({ name: 'web-app', engines: { node: '>=22.0.0' } }), 'utf8');
    const prevNodeHome = process.env.NODE_HOME;
    const tcRepo = resolveToolchainLite({ repoDir: webRepo, ecosystem: 'node-npm', installedRuntimesByKind: { node: list1 }, env: { PATH: '/usr/bin' } });
    assert.equal(tcRepo.precedenceSource, 'REPO_CONFIG');
    assert.equal(tcRepo.scopedEnv.NODE_HOME, node22);
    assert.equal(process.env.NODE_HOME, prevNodeHome);
    const tcUser = resolveToolchainLite({ repoDir: webRepo, ecosystem: 'node-npm', userInstructions: 'Use Node 18', installedRuntimesByKind: { node: list1 }, env: { PATH: '/usr/bin' } });
    assert.equal(tcUser.precedenceSource, 'USER_INSTRUCTION');
    assert.equal(tcUser.scopedEnv.NODE_HOME, node18);
    assert.match(recommendFastBuildCommandLite({ repoDir: webRepo, ecosystem: 'java-maven', offline: true }).command, /-T 1C.*-o/);

    // 2. lite-gate.mjs: automatic 0-token polyglot runtime auto-switch on Node EBADENGINE mismatch + 2-stage fastCmd fail-fast
    let calls = 0;
    const rtSwitchRes = await verifyBuildLiteAsync(webRepo, {
      cmd: 'npm test',
      ecosystem: 'node-npm',
      nodeHome: node18,
      installedRuntimesByKind: { node: list1 },
      processRunner: async (_c, _a, opts) => {
        calls += 1;
        if (calls === 1) {
          assert.equal(opts.env.NODE_HOME, node18);
          return { status: 1, stdout: '', stderr: 'The engine "node" is incompatible with this module. Expected version ">=22.0.0".', durationMs: 25, timedOut: false };
        }
        assert.equal(opts.env.NODE_HOME, node22);
        return { status: 0, stdout: 'Tests: 11 passed, 11 total', stderr: '', durationMs: 30, timedOut: false };
      }
    });
    assert.equal(rtSwitchRes.ok, true);
    assert.equal(rtSwitchRes.status, 'VERIFIED_AFTER_RUNTIME_SWITCH');
    assert.equal(rtSwitchRes.runtimeSwitched?.runtimeKind, 'node');
    assert.equal(rtSwitchRes.runtimeSwitched?.toVersion, '22');

    // 2-stage fastCmd fail-fast prevents running slow full cmd when targeted check fails
    let fullCalled = false;
    const fastFail = await verifyBuildLiteAsync(webRepo, {
      fastCmd: 'npm test -- fast',
      cmd: 'npm test -- full',
      processRunner: async (c) => {
        if (String(c).includes('full')) fullCalled = true;
        return { status: 1, stdout: '', stderr: 'AssertionError: fast test failed', durationMs: 10, timedOut: false };
      }
    });
    assert.equal(fastFail.ok, false);
    assert.equal(fastFail.failedAtFastStage, true);
    assert.equal(fullCalled, false);

    // 3. lite-remediate.mjs: cohesive Maven family sibling sync, public Track D codemod & 0-token Tier-1 batch bisect recovery
    const javaRepo = path.join(tmpBase, 'java-svc');
    fs.mkdirSync(path.join(javaRepo, 'src', 'main', 'java'), { recursive: true });
    fs.writeFileSync(
      path.join(javaRepo, 'pom.xml'),
      [
        '<project>',
        '  <dependencies>',
        '    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.14.0</version></dependency>',
        '    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-core</artifactId><version>2.14.0</version></dependency>',
        '    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>',
        '  </dependencies>',
        '</project>'
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(javaRepo, 'src', 'main', 'java', 'Loader.java'),
      'import org.yaml.snakeyaml.Yaml;\nimport org.yaml.snakeyaml.constructor.Constructor;\nclass Loader { Object load(String s) { return new Yaml(new Constructor(Map.class)).load(s); } }\n',
      'utf8'
    );

    const cohRes = applyTier1RemediationsLite({
      repoDir: javaRepo,
      allowUnsealed: true,
      findings: [
        { cveId: 'CVE-2026-1', packageKey: 'com.fasterxml.jackson.core:jackson-databind', ecosystem: 'java-maven', installedVersion: '2.14.0', selectedVersion: '2.17.2', tier: 'TIER_1', track: 'MINOR_OR_PATCH_UPGRADE' }
      ]
    });
    assert.equal(cohRes.ok, true);
    const syncedPom = fs.readFileSync(path.join(javaRepo, 'pom.xml'), 'utf8');
    assert.ok(syncedPom.includes('<artifactId>jackson-databind</artifactId><version>2.17.2</version>'));
    assert.ok(syncedPom.includes('<artifactId>jackson-core</artifactId><version>2.17.2</version>'), 'Cohesive Maven family sibling must stay synchronized');

    const codemodRes = applyPublicCodemodsLite({ repoDir: javaRepo, packageKey: 'org.yaml:snakeyaml', allowUnsealed: true });
    assert.equal(codemodRes.ok, true);
    assert.equal(codemodRes.matched, true);
    assert.ok(codemodRes.recipesApplied.includes('snakeyaml-2x-loader-options'));
    const adaptedJava = fs.readFileSync(path.join(javaRepo, 'src', 'main', 'java', 'Loader.java'), 'utf8');
    assert.ok(adaptedJava.includes('new Constructor(Map.class, new LoaderOptions())'));
    assert.ok(adaptedJava.includes('import org.yaml.snakeyaml.LoaderOptions;'));

    // Reset pom.xml and test 0-token Tier-1 Binary-Search Batch Bisect (`CVE-BAD` breaks build; `CVE-GOOD` preserved cleanly!)
    fs.writeFileSync(
      path.join(javaRepo, 'pom.xml'),
      [
        '<project><dependencies>',
        '  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>',
        '  <dependency><groupId>com.vendor</groupId><artifactId>fragile-lib</artifactId><version>1.0.0</version></dependency>',
        '</dependencies></project>'
      ].join('\n'),
      'utf8'
    );
    const bisectRes = await recoverTier1BatchLite({
      repoDir: javaRepo,
      allowUnsealed: true,
      cmd: 'mvn test',
      ecosystem: 'java-maven',
      findings: [
        { cveId: 'CVE-GOOD', packageKey: 'org.apache.commons:commons-text', ecosystem: 'java-maven', installedVersion: '1.9', selectedVersion: '1.12.0', tier: 'TIER_1', track: 'MINOR_OR_PATCH_UPGRADE' },
        { cveId: 'CVE-BAD', packageKey: 'com.vendor:fragile-lib', ecosystem: 'java-maven', installedVersion: '1.0.0', selectedVersion: '1.4.0', tier: 'TIER_1', track: 'MINOR_OR_PATCH_UPGRADE' }
      ],
      buildVerifier: async (dir) => {
        const xml = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8');
        if (xml.includes('1.4.0')) return { ok: false, status: 'BUILD_FAILED' };
        return { ok: true, status: 'VERIFIED' };
      }
    });
    assert.equal(bisectRes.ok, true);
    assert.equal(bisectRes.mode, 'PARTIAL_QUICK_WINS_PRESERVED_BY_BISECT');
    assert.deepEqual(bisectRes.preservedCleanCves, ['CVE-GOOD']);
    assert.deepEqual(bisectRes.isolatedBreakingCves, ['CVE-BAD']);
    const finalPom = fs.readFileSync(path.join(javaRepo, 'pom.xml'), 'utf8');
    assert.ok(finalPom.includes('1.12.0') && !finalPom.includes('1.4.0'));

    // 4. lite-batch.mjs: Parent-POM-first topological waves + shared cross-repo single-flight Nexus cache
    const parentDir = path.join(tmpBase, 'corp-parent');
    const childA = path.join(tmpBase, 'svc-a');
    const childB = path.join(tmpBase, 'svc-b');
    for (const d of [parentDir, childA, childB]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(parentDir, 'pom.xml'), '<project><groupId>com.corp</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version></project>', 'utf8');
    const childPom = '<project><parent><groupId>com.corp</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version></parent><artifactId>svc</artifactId></project>';
    fs.writeFileSync(path.join(childA, 'pom.xml'), childPom, 'utf8');
    fs.writeFileSync(path.join(childB, 'pom.xml'), childPom, 'utf8');

    const waves = buildParentFirstWavesLite([childA, childB, parentDir]);
    assert.equal(waves.length, 2);
    assert.equal(waves[0].length, 1);
    assert.equal(waves[0][0].repoSlug, 'corp-parent');
    assert.equal(waves[1].length, 2);

    let nexusHits = 0;
    const batchOut = await runLocalBatchLite({
      repos: [
        { repoDir: childA, rows: [{ cveId: 'CVE-2026-9001', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', internalFixedVersions: ['1.10.0'], severity: 'HIGH' }] },
        { repoDir: childB, rows: [{ cveId: 'CVE-2026-9001', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', internalFixedVersions: ['1.10.0'], severity: 'HIGH' }] },
        { repoDir: parentDir, rows: [] }
      ],
      concurrency: 2,
      nexusUrls: ['https://nexus.internal'],
      enforceEol: false,
      enforceCooldown: false,
      outDir: path.join(tmpBase, 'batch-out'),
      fetchImpl: async (url) => {
        if (String(url).includes('maven-metadata.xml')) {
          nexusHits += 1;
          return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>1.9</version><version>1.12.0</version></versions></versioning></metadata>' };
        }
        return { ok: false, status: 404, text: async () => '' };
      }
    });
    assert.equal(batchOut.ok, true);
    assert.equal(batchOut.waveCount, 2);
    assert.equal(nexusHits, 1, 'Cross-repo shared single-flight cache must query Nexus ONCE for identical package across childA and childB');
    assert.equal(batchOut.totals.tier1QuickWins, 2);
    assert.ok(fs.existsSync(batchOut.summaryPath));
    const sumMd = fs.readFileSync(batchOut.summaryPath, 'utf8');
    assert.match(sumMd, /## 2\. Per-Repository Wave & Tier Breakdown Table/);
    assert.ok(!/\b(?:RED|AMBER|GREEN)\b/.test(sumMd), 'Batch summary must never invent RAG status colors');
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});
