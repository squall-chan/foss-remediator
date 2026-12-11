import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { evaluateBeforeTool } from '../lib/policy-engine.mjs';
import {
  PHASES,
  TRACKS,
  initSession,
  loadState,
  registerCve,
  sealBaselineFiles,
  setActiveCve,
  transitionPhase
} from '../lib/state-machine.mjs';
import { normalizeScaInput } from '../lib/sca-normalizer.mjs';
import { measureBlastRadius } from '../lib/blast-radius.mjs';
import { loadAdapter } from '../lib/adapter-loader.mjs';

// C1: GR-009 scoped version parsing (no false positive on project version, no bypass on property/multiedit/requirements.txt)
test('C1: GR-009 blocks imminent-EOL in Maven properties & multiedit, and does not false-positive on project version', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-c1-'));
  try {
    initSession(dir, { ecosystem: 'java-maven' });
    registerCve(dir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      impactAssessed: true,
      targetVersion: '2.2'
    });
    transitionPhase(dir, 'CVE-2022-1471', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2022-1471', PHASES.IMPACT_ASSESSED, { impactAssessed: true });
    transitionPhase(dir, 'CVE-2022-1471', PHASES.BASELINE_LOCKED);

    // Full-file pom.xml write where project version is 1.0.0-SNAPSHOT but snakeyaml is 2.2 -> MUST ALLOW!
    const validFullPom = `<project>
      <version>1.0.0-SNAPSHOT</version>
      <properties><snakeyaml.version>2.2</snakeyaml.version></properties>
      <dependencies>
        <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>\${snakeyaml.version}</version></dependency>
      </dependencies>
    </project>`;
    const allowed = evaluateBeforeTool({
      tool: 'write',
      args: { filePath: path.join(dir, 'pom.xml'), content: validFullPom },
      cwd: dir,
      referenceDate: '2026-12-11'
    });
    assert.equal(allowed.allow, true, `Should not false-positive on project version: ${allowed.reason}`);

    // Property-based imminent-EOL write (Spring Boot 4.0.2 in <spring-boot.version>) via multiedit -> MUST BLOCK!
    registerCve(dir, {
      cveId: 'CVE-2025-99999',
      packageKey: 'org.springframework.boot:spring-boot-starter-web',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      impactAssessed: true,
      targetVersion: '4.1.1'
    });
    transitionPhase(dir, 'CVE-2025-99999', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2025-99999', PHASES.IMPACT_ASSESSED, { impactAssessed: true });
    transitionPhase(dir, 'CVE-2025-99999', PHASES.BASELINE_LOCKED);

    const blockedProp = evaluateBeforeTool({
      tool: 'multiedit',
      args: {
        filePath: path.join(dir, 'pom.xml'),
        edits: [{ newString: '<spring-boot.version>4.0.2</spring-boot.version>' }]
      },
      cwd: dir,
      referenceDate: '2026-12-11'
    });
    assert.equal(blockedProp.allow, false);
    assert.equal(blockedProp.ruleId, 'GR-009');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// C2: GR-004 blocks secret file access inside shell commands with quotes, backslashes, or pipes
test('C2: GR-004 blocks shell commands referencing secrets with pipes, quotes, or Windows backslashes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-c2-'));
  try {
    const bypassCommands = [
      'cat .env',
      'Get-Content .\\.env',
      'cat /repo/.env | head',
      'type "keystore.p12"',
      'cat certs/prod.jks | base64',
      'cat application-prod.yml > out.txt'
    ];
    for (const command of bypassCommands) {
      const res = evaluateBeforeTool({ tool: 'bash', args: { command }, cwd: dir });
      assert.equal(res.allow, false, `Expected GR-004 block for command: ${command}`);
      assert.equal(res.ruleId, 'GR-004');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// I1: State machine enforces maxRepairAttempts = 3 and blast-radius supports git diff fallback
test('I1: transitionPhase enforces maxRepairAttempts ceiling and measureBlastRadius supports git diff fallback', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-i1-'));
  try {
    initSession(dir, { ecosystem: 'java-maven', policy: { maxRepairAttempts: 3, maxNonTestFiles: 5, maxNetLines: 150 } });
    registerCve(dir, { cveId: 'CVE-2022-42889', track: TRACKS.MINOR_OR_PATCH_UPGRADE });
    transitionPhase(dir, 'CVE-2022-42889', PHASES.TRIAGED);
    transitionPhase(dir, 'CVE-2022-42889', PHASES.BASELINE_LOCKED);
    transitionPhase(dir, 'CVE-2022-42889', PHASES.REMEDIATED); // attempt 1
    transitionPhase(dir, 'CVE-2022-42889', PHASES.REMEDIATED); // attempt 2
    transitionPhase(dir, 'CVE-2022-42889', PHASES.REMEDIATED); // attempt 3
    assert.equal(loadState(dir).cves['CVE-2022-42889'].repairAttempts, 3);
    assert.throws(
      () => transitionPhase(dir, 'CVE-2022-42889', PHASES.REMEDIATED),
      /maxRepairAttempts/i
    );

    // Git diff fallback when baselineSnapshot is omitted
    const gitDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-gitbr-'));
    try {
      fs.writeFileSync(path.join(gitDir, 'pom.xml'), '<v>1.9</v>\n', 'utf8');
      execFileSync('git', ['init', '-b', 'main'], { cwd: gitDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: gitDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.email', 't@t.local'], { cwd: gitDir, stdio: 'pipe' });
      execFileSync('git', ['add', '.'], { cwd: gitDir, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'init'], { cwd: gitDir, stdio: 'pipe' });

      fs.writeFileSync(path.join(gitDir, 'pom.xml'), '<v>1.12.0</v>\n', 'utf8');
      const br = measureBlastRadius(gitDir, { policy: { maxNonTestFiles: 5, maxNetLines: 150 }, sealedBaselineFiles: [] });
      assert.equal(br.passed, true);
      assert.deepEqual(br.nonTestFiles, ['pom.xml']);
      assert.ok(br.netChangedLines >= 2);
    } finally {
      fs.rmSync(gitDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// I2: Block premature production-source edits on Tracks A/B/C and preserve GR-002 lock across CVE switches
test('I2: blocks production source edits before BASELINE_LOCKED / on Track A, and keeps GR-002 locked across CVEs', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-i2-'));
  try {
    fs.mkdirSync(path.join(dir, 'src/main'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src/test/SealedTest.java'), 'assertOk();\n', 'utf8');

    initSession(dir, { ecosystem: 'java-maven' });
    registerCve(dir, { cveId: 'CVE-2022-42889', track: TRACKS.MINOR_OR_PATCH_UPGRADE });
    transitionPhase(dir, 'CVE-2022-42889', PHASES.TRIAGED);

    // Production Java edit during TRIAGED must be BLOCKED (GR-001)
    const prematureSrc = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'src/main/NotificationService.java'), newString: '// edit' },
      cwd: dir
    });
    assert.equal(prematureSrc.allow, false);
    assert.equal(prematureSrc.ruleId, 'GR-001');

    // Seal baseline file on CVE #1, then switch active CVE to CVE #2 in TRIAGED -> sealed file MUST STILL BE LOCKED!
    transitionPhase(dir, 'CVE-2022-42889', PHASES.BASELINE_LOCKED);
    sealBaselineFiles(dir, 'CVE-2022-42889', ['src/test/SealedTest.java']);

    registerCve(dir, { cveId: 'CVE-2021-29425', track: TRACKS.OPENVEX_NOT_AFFECTED });
    transitionPhase(dir, 'CVE-2021-29425', PHASES.TRIAGED);
    setActiveCve(dir, 'CVE-2021-29425');

    const crossCveTamper = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(dir, 'src/test/SealedTest.java'), newString: '// tamper' },
      cwd: dir
    });
    assert.equal(crossCveTamper.allow, false);
    assert.equal(crossCveTamper.ruleId, 'GR-002');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// I4: OSV JSON normalization, conservative transitive reachability, and blueprint reflection sinks
test('I4: normalizeScaInput handles OSV JSON, java-maven flags transitive dependents conservatively, blueprints check reflection', async () => {
  const osvInput = {
    results: [
      {
        packages: [
          {
            package: { name: 'org.yaml:snakeyaml', ecosystem: 'Maven', version: '1.33' },
            vulnerabilities: [{ id: 'GHSA-xxxx', aliases: ['CVE-2022-1471'] }]
          }
        ]
      }
    ]
  };
  const findings = normalizeScaInput(osvInput);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].cveId, 'CVE-2022-1471');
  assert.equal(findings[0].installedVersion, '1.33');

  // Transitive dependency with 0 direct src/main references must be POTENTIALLY_REACHABLE (not false UNREACHABLE)
  const jDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-tr-'));
  const pyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-pyref-'));
  try {
    fs.mkdirSync(path.join(jDir, 'src/main/java'), { recursive: true });
    const javaMod = await loadAdapter('java-maven');
    const rTrans = await javaMod.adapter.reachability(
      jDir,
      {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        importPrefixes: ['org.yaml.snakeyaml'],
        vulnerableSymbols: ['new\\s+Yaml']
      },
      { coConsumers: { 'org.yaml:snakeyaml': ['org.springframework.boot:spring-boot-starter:3.2.5'] } }
    );
    assert.equal(rTrans.status, 'POTENTIALLY_REACHABLE');

    // Python blueprint adapter detects reflection sink (importlib)
    fs.writeFileSync(path.join(pyDir, 'app.py'), 'import importlib\nm = importlib.import_module("requests")\n', 'utf8');
    const pyMod = await loadAdapter('python-pip');
    const rPy = await pyMod.adapter.reachability(pyDir, {
      cveId: 'CVE-2023-32681',
      packageKey: 'requests',
      importPrefixes: ['requests'],
      vulnerableSymbols: ['requests\\.get'],
      reflectionSinks: ['importlib']
    });
    assert.equal(rPy.status, 'POTENTIALLY_REACHABLE');
    assert.ok(rPy.reflectionHitCount >= 1);
  } finally {
    fs.rmSync(jDir, { recursive: true, force: true });
    fs.rmSync(pyDir, { recursive: true, force: true });
  }
});

// I5: pom.xml XML comments ignored and inherited properties overridden cleanly instead of silent no-op
test('I5: java-maven ignores XML comments in pom.xml and inserts property override when inherited from parent POM', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-pom-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'pom.xml'),
      `<project>
  <properties>
    <java.version>17</java.version>
  </properties>
  <dependencies>
    <!-- <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.6</version></dependency> -->
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <scope>compile</scope>
      <version>\${snakeyaml.version}</version>
    </dependency>
  </dependencies>
</project>`,
      'utf8'
    );
    const javaMod = await loadAdapter('java-maven');
    const inv = await javaMod.adapter.inventory(dir, { skipMavenExec: true });
    assert.equal(inv.components.find((c) => c.name === 'commons-io'), undefined, 'Commented dependency must be ignored');

    const rem = await javaMod.adapter.remediate(dir, {
      action: 'UPDATE_VERSION',
      packageKey: 'org.yaml:snakeyaml',
      targetVersion: '2.2'
    });
    assert.equal(rem.applied, true);
    const updatedPom = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8');
    assert.match(updatedPom, /<snakeyaml\.version>2\.2<\/snakeyaml\.version>/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// C3 & I3: CLI triage filters multi-repo CSV by repoUrl, preserves existing state.json, and CLI impact updates state
test('C3 & I3: cli triage filters multi-repo CSV by repoUrl, preserves sealed state, and cli impact sets IMPACT_ASSESSED', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-c3-'));
  try {
    fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/test/java/com/hkbank'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'pom.xml'),
      `<project><dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies></project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src/main/java/com/hkbank/Svc.java'),
      'import org.yaml.snakeyaml.Yaml;\nclass Svc { Object f(String s){ return new Yaml().load(s); } }\n',
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'src/test/java/com/hkbank/KeepTest.java'), '// sealed\n', 'utf8');

    const csvPath = path.join(dir, 'batch.csv');
    fs.writeFileSync(
      csvPath,
      'github_url,cve_id\nhttps://github.hkbank.internal/a/repo1,CVE-2022-1471\nhttps://github.hkbank.internal/b/other-repo,CVE-2024-29041\n',
      'utf8'
    );

    initSession(dir, { ecosystem: 'java-maven', repoUrl: 'https://github.hkbank.internal/a/repo1', branch: 'foss-remediate/test' });
    sealBaselineFiles(dir, null, ['src/test/java/com/hkbank/KeepTest.java']);

    execFileSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'triage', '--target', dir, '--csv', csvPath, '--skip-maven'],
      { encoding: 'utf8' }
    );
    const st = loadState(dir);
    assert.ok(st.cves['CVE-2022-1471'], 'Target repo CVE must be triaged');
    assert.equal(st.cves['CVE-2024-29041'], undefined, 'Other repo CVE must be filtered out');
    assert.equal(st.branch, 'foss-remediate/test', 'Existing session metadata must be preserved');
    assert.ok(st.sealedBaselineFiles.includes('src/test/java/com/hkbank/KeepTest.java'), 'Sealed baseline must be preserved');

    execFileSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'impact', '--target', dir, '--cve', 'CVE-2022-1471', '--skip-maven'],
      { encoding: 'utf8' }
    );
    const stAfter = loadState(dir);
    assert.equal(stAfter.cves['CVE-2022-1471'].phase, PHASES.IMPACT_ASSESSED);
    assert.equal(stAfter.cves['CVE-2022-1471'].impactAssessed, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
