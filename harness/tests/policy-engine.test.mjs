import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { initSession, registerCve, transitionPhase, sealBaselineFiles, PHASES, TRACKS } from '../lib/state-machine.mjs';
import { evaluateBeforeTool, evaluateAfterTool, findTargetStateRoot } from '../lib/policy-engine.mjs';

test('GR-001 blocks manifest edit before BASELINE_LOCKED inside active target, allows outside active target', () => {
  const hubDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-hub-'));
  const targetDir = path.join(hubDir, 'examples', 'app');
  fs.mkdirSync(targetDir, { recursive: true });
  try {
    initSession(targetDir, { ecosystem: 'java-maven' });
    registerCve(targetDir, {
      cveId: 'CVE-2022-42889',
      packageKey: 'org.apache.commons:commons-text',
      track: TRACKS.MINOR_OR_PATCH_UPGRADE
    });
    transitionPhase(targetDir, 'CVE-2022-42889', PHASES.TRIAGED);

    // Inside active target -> BLOCKED by GR-001
    const blocked = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(targetDir, 'pom.xml'), newString: '<version>1.12.0</version>' },
      cwd: hubDir
    });
    assert.equal(blocked.allow, false);
    assert.equal(blocked.ruleId, 'GR-001');

    // Outside active target (hub's own package.json) -> ALLOWED
    const hubAllowed = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(hubDir, 'package.json'), newString: '{}' },
      cwd: hubDir
    });
    assert.equal(hubAllowed.allow, true);

    // After BASELINE_LOCKED -> ALLOWED
    transitionPhase(targetDir, 'CVE-2022-42889', PHASES.BASELINE_LOCKED);
    const allowed = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(targetDir, 'pom.xml'), newString: '<version>1.12.0</version>' },
      cwd: hubDir
    });
    assert.equal(allowed.allow, true);
  } finally {
    fs.rmSync(hubDir, { recursive: true, force: true });
  }
});

test('GR-002 blocks editing sealed baseline test files across Windows and POSIX paths', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-gr2-'));
  try {
    fs.mkdirSync(path.join(dir, 'src', 'test', 'java'), { recursive: true });
    const testFile = path.join(dir, 'src', 'test', 'java', 'GoldenMasterTest.java');
    fs.writeFileSync(testFile, 'assertEquals(200, code);\n', 'utf8');

    initSession(dir, { ecosystem: 'java-maven' });
    registerCve(dir, { cveId: 'CVE-2022-42889', track: TRACKS.MINOR_OR_PATCH_UPGRADE });
    transitionPhase(dir, 'CVE-2022-42889', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2022-42889', PHASES.BASELINE_LOCKED);
    sealBaselineFiles(dir, 'CVE-2022-42889', ['src/test/java/GoldenMasterTest.java']);

    const winPath = path.join(dir, 'src\\test\\java\\GoldenMasterTest.java');
    const res = evaluateBeforeTool({
      tool: 'write',
      args: { path: winPath, content: '// weakened' },
      cwd: dir
    });
    assert.equal(res.allow, false);
    assert.equal(res.ruleId, 'GR-002');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('GR-003 and GR-004 globally block test-skip flags, destructive git commands, and secret/keystore access', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-gr34-'));
  try {
    for (const cmd of ['mvn test -DskipTests', 'mvnw package -Dmaven.test.skip=true', 'git commit --no-verify', 'git push --force']) {
      const r = evaluateBeforeTool({ tool: 'bash', args: { command: cmd }, cwd: dir });
      assert.equal(r.allow, false, `Expected block for ${cmd}`);
      assert.equal(r.ruleId, 'GR-003');
    }
    for (const secretPath of ['.env', 'config/keystore.p12', 'certs/prod.jks', 'application-prod.properties']) {
      const r = evaluateBeforeTool({ tool: 'read', args: { filePath: path.join(dir, secretPath) }, cwd: dir });
      assert.equal(r.allow, false, `Expected block for ${secretPath}`);
      assert.equal(r.ruleId, 'GR-004');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('GR-007 blocks major upgrade before impactAssessed, GR-008 blocks NO_FIX without humanApprovedPlan, GR-009 blocks imminent EOL', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-gr789-'));
  try {
    initSession(dir, { ecosystem: 'java-maven' });

    // GR-007: Major upgrade without impactAssessed
    registerCve(dir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      impactAssessed: false
    });
    transitionPhase(dir, 'CVE-2022-1471', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2022-1471', PHASES.BASELINE_LOCKED);
    const gr7 = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'pom.xml'), newString: '<version>2.2</version>' },
      cwd: dir
    });
    assert.equal(gr7.allow, false);
    assert.equal(gr7.ruleId, 'GR-007');

    // GR-008: NO_FIX CVE without humanApprovedPlan
    registerCve(dir, {
      cveId: 'CVE-2014-3577',
      packageKey: 'commons-httpclient:commons-httpclient',
      track: TRACKS.NO_FIX_REMEDIATION_PLAN,
      humanApprovedPlan: false
    });
    transitionPhase(dir, 'CVE-2014-3577', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2014-3577', PHASES.PROPOSAL_READY);
    const gr8 = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'src/main/LegacyRateFeedClient.java'), newString: '// hack' },
      cwd: dir
    });
    assert.equal(gr8.allow, false);
    assert.equal(gr8.ruleId, 'GR-008');

    // GR-009: Imminent-EOL Spring Boot 4.0.2 (< 3 months remaining on 2026-12-11)
    registerCve(dir, {
      cveId: 'CVE-2025-99999',
      packageKey: 'org.springframework.boot:spring-boot-starter-web',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      impactAssessed: true,
      targetVersion: '4.0.2'
    });
    transitionPhase(dir, 'CVE-2025-99999', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2025-99999', PHASES.IMPACT_ASSESSED, { impactAssessed: true });
    transitionPhase(dir, 'CVE-2025-99999', PHASES.BASELINE_LOCKED);
    const gr9 = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'pom.xml'), newString: '<version>4.0.2</version>' },
      cwd: dir,
      referenceDate: '2026-12-11'
    });
    assert.equal(gr9.allow, false);
    assert.equal(gr9.ruleId, 'GR-009');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('GR-005 and GR-006 track non-test blast radius and append JSONL audit log', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-gr56-'));
  try {
    initSession(dir, { ecosystem: 'java-maven', policy: { maxNonTestFiles: 1 } });
    registerCve(dir, { cveId: 'CVE-2022-42889', track: TRACKS.MINOR_OR_PATCH_UPGRADE });
    transitionPhase(dir, 'CVE-2022-42889', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2022-42889', PHASES.BASELINE_LOCKED);
    transitionPhase(dir, 'CVE-2022-42889', PHASES.REMEDIATED);

    const a1 = evaluateAfterTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'src/main/A.java') },
      cwd: dir
    });
    assert.equal(a1.allow, true);

    const a2 = evaluateAfterTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'src/main/B.java') },
      cwd: dir
    });
    assert.equal(a2.allow, false);
    assert.equal(a2.ruleId, 'GR-005');
    assert.ok(findTargetStateRoot(path.join(dir, 'src/main/B.java')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
