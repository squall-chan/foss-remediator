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

test('carveout-5: Standalone OpenCode kit workflow & alignment docs cover all 14 Architecture Principles with zero harness leakage', () => {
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

  // Verify all 14 principles are explicitly mapped in ARCHITECTURE_ALIGNMENT.md
  for (let i = 1; i <= 14; i++) {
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
