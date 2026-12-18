import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateCiBehavioralGate } from '../lib/ci-gate.mjs';
import { buildCodeGraphSqlite } from '../lib/code-graph-sqlite.mjs';
import {
  inspectCallSiteCoverage,
  parseCoberturaXml,
  parseCoveragePyJson,
  parseIstanbulJson,
  parseJacocoXml,
  parseLcovInfo
} from '../lib/coverage-parser.mjs';
import { writeEvidenceBundle, writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import { captureGoldenMaster } from '../lib/golden-master.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import {
  PHASES,
  TRACKS,
  initSession,
  recordBuildVerification,
  registerCve,
  saveState,
  loadState,
  sealBaselineFiles
} from '../lib/state-machine.mjs';
import {
  auditStructuredTestComments,
  auditTestSuiteQuality,
  evaluateTestConfidence,
  generateTestPlan,
  runAgenticTestSynthesis,
  runCallSiteMutationCheck
} from '../lib/test-generator.mjs';
import { STRUCTURED_TEST_COMMENT_CONTRACT } from '../lib/test-principles.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createGroundedJavaFixture(repoDir) {
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'hkbank', 'fx'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'src', 'test', 'java', 'com', 'hkbank', 'fx'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'src', 'test', 'java', 'com', 'hkbank', 'unrelated'), { recursive: true });

  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.hkbank</groupId>
  <artifactId>fx-fee-engine</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
  </dependencies>
</project>
`,
    'utf8'
  );

  // Production call site with explicit args, return-value downstream usage (feeRate -> BigDecimal), guard, and catch block
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'hkbank', 'fx', 'FeeScheduleService.java'),
    `package com.hkbank.fx;

import java.math.BigDecimal;
import java.util.Map;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.error.YAMLException;

public class FeeScheduleService {
    private final AuditGateway auditGateway;

    public FeeScheduleService(AuditGateway auditGateway) {
        this.auditGateway = auditGateway;
    }

    public BigDecimal parseFeeRate(String rawYaml, boolean strictMode) {
        if (rawYaml == null || rawYaml.isBlank()) {
            throw new IllegalArgumentException("YAML payload is required");
        }
        try {
            Yaml yaml = new Yaml(new Constructor(Map.class));
            Map<String, Object> parsed = yaml.load(rawYaml);
            if (parsed == null || !parsed.containsKey("feeRate")) {
                return BigDecimal.ZERO;
            }
            Object rawFee = parsed.get("feeRate");
            BigDecimal rate = new BigDecimal(String.valueOf(rawFee));
            if (strictMode == true && rate.compareTo(BigDecimal.ZERO) < 0) {
                throw new IllegalArgumentException("Negative feeRate rejected");
            }
            return rate;
        } catch (YAMLException ex) {
            throw new IllegalArgumentException("Malformed fee schedule YAML", ex);
        }
    }
}
`,
    'utf8'
  );

  // Unrelated pre-existing test in another module (MUST NOT inflate FeeScheduleService confidence!)
  fs.writeFileSync(
    path.join(repoDir, 'src', 'test', 'java', 'com', 'hkbank', 'unrelated', 'HealthCheckTest.java'),
    `package com.hkbank.unrelated;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import static org.junit.jupiter.api.Assertions.assertThrows;
@SpringBootTest
class HealthCheckTest {
    @MockBean private Object dummy;
    @Test void healthNullError() {
        assertThrows(IllegalArgumentException.class, () -> { throw new IllegalArgumentException("null empty 400"); });
    }
}
`,
    'utf8'
  );
}

test('ci-gate-1: Native coverage parser extracts exact per-call-site line & branch hits across JaCoCo, LCOV, Istanbul, Coverage.py & Cobertura', () => {
  const jacoco = parseJacocoXml(
    `<report><package name="com/hkbank/fx"><sourcefile name="FeeScheduleService.java"><line nr="22" mi="0" ci="6" mb="1" cb="3"/></sourcefile></package></report>`
  );
  assert.equal(jacoco.get('com/hkbank/fx/feescheduleservice.java').lines.get(22).hits, 6);
  assert.equal(jacoco.get('com/hkbank/fx/feescheduleservice.java').lines.get(22).branchCovered, 3);

  const lcov = parseLcovInfo('SF:src/parser.js\nDA:14,5\nBRDA:14,0,0,2\nBRDA:14,0,1,0\nend_of_record\n');
  assert.equal(lcov.get('src/parser.js').lines.get(14).hits, 5);
  assert.equal(lcov.get('src/parser.js').lines.get(14).branchMissed, 1);

  const ist = parseIstanbulJson({
    'src/app.ts': {
      path: 'src/app.ts',
      statementMap: { '0': { start: { line: 9 } } },
      s: { '0': 4 },
      branchMap: { '0': { loc: { start: { line: 9 } } } },
      b: { '0': [2, 1] }
    }
  });
  assert.equal(ist.get('src/app.ts').lines.get(9).hits, 4);
  assert.equal(ist.get('src/app.ts').lines.get(9).branchCovered, 2);

  const py = parseCoveragePyJson({ files: { 'app/fee.py': { executed_lines: [10, 11], missing_lines: [12] } } });
  assert.equal(py.get('app/fee.py').lines.get(10).hits, 1);
  assert.equal(py.get('app/fee.py').lines.get(12).hits, 0);

  const cob = parseCoberturaXml(
    `<coverage><packages><package><classes><class filename="Services/Fee.cs"><lines><line number="31" hits="7" condition-coverage="50% (1/2)"/></lines></class></classes></package></packages></coverage>`
  );
  assert.equal(cob.get('services/fee.cs').lines.get(31).hits, 7);
  assert.equal(cob.get('services/fee.cs').lines.get(31).branchCovered, 1);
});

test('ci-gate-2: Call-site-scoped confidence ignores unrelated tests, scores failure modes/return consumers & enforces fail-closed P12 mutation check', async () => {
  const repoDir = mkTmp('foss-ci-conf-');
  try {
    createGroundedJavaFixture(repoDir);
    buildCodeGraphSqlite(repoDir, { ecosystem: 'java-maven' });
    const repoMap = buildRepoMap(repoDir, { ecosystem: 'java-maven' });

    const finding = {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      severity: 'CRITICAL',
      kev: true,
      cweId: 'CWE-502',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor', '\\.load\\s*\\(']
    };

    const plan = generateTestPlan({
      repoDir,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding,
      reachability: { status: 'REACHABLE' }
    });

    // Write a weak unrelated test -> confidence MUST stay low & GR-010v2 must fail traceability when scoped!
    const preConf = evaluateTestConfidence({ repoDir, repoMap, plan, threshold: 80 });
    assert.equal(preConf.ready, false, 'Unrelated HealthCheckTest must NOT satisfy Track D confidence');
    assert.equal(preConf.qualityAudit.passed, false, 'Missing parseFeeRate traceability must fail GR-010v2');

    // Write a grounded repo-specific characterization test covering parseFeeRate, feeRate/BigDecimal return usage,
    // SafeConstructor/LoaderOptions, ConstructorException/YAMLException, external AuditGateway mock, and FOSS_VERIFY_EXPLOITS!
    const groundedTestRel = 'src/test/java/com/hkbank/fx/FeeScheduleServiceBehaviorTest.java';
    fs.writeFileSync(
      path.join(repoDir, groundedTestRel),
      `package com.hkbank.fx;

import java.math.BigDecimal;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.test.context.SpringBootTest;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.ConstructorException;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
class FeeScheduleServiceBehaviorTest {
    private static final String TRACKED_CVE = "CVE-2022-1471";

    @Test
    void preservesFeeRateBigDecimalPrecisionAndSafeConstructorParity() {
        AuditGateway auditMock = Mockito.mock(AuditGateway.class);
        FeeScheduleService svc = new FeeScheduleService(auditMock);
        BigDecimal rate = svc.parseFeeRate("feeRate: 0.1250", true);
        assertEquals(new BigDecimal("0.1250"), rate);
        assertEquals(BigDecimal.ZERO, svc.parseFeeRate("other: 1", false));
        // Pin SnakeYAML 2.x LoaderOptions / SafeConstructor expectation for TRACKED_CVE
        assertEquals(true, new SafeConstructor(new LoaderOptions()) != null && !TRACKED_CVE.isEmpty());
    }

    @Test
    void pinsErrorContractAndBoundaryLimits() {
        FeeScheduleService svc = new FeeScheduleService(Mockito.mock(AuditGateway.class));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate("   ", true));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate("feeRate: -0.05", true));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate(":::bad-yaml:::[", false));
    }

    @Test
    void blocksExploitPayloadUnderDualModeSecurityProof() {
        if (Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false"))
            || "true".equalsIgnoreCase(System.getenv("FOSS_VERIFY_EXPLOITS"))) {
            FeeScheduleService svc = new FeeScheduleService(Mockito.mock(AuditGateway.class));
            assertThrows(RuntimeException.class, () -> {
                try {
                    svc.parseFeeRate("!!javax.script.ScriptEngineManager []", true);
                } catch (ConstructorException | YAMLException e) {
                    throw new IllegalArgumentException(e);
                }
            });
        }
    }
}
`,
      'utf8'
    );

    // Add JaCoCo native coverage proving line 22 (yaml.load) executed 4 times!
    fs.mkdirSync(path.join(repoDir, 'target', 'site', 'jacoco'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'target', 'site', 'jacoco', 'jacoco.xml'),
      `<report><package name="com/hkbank/fx"><sourcefile name="FeeScheduleService.java"><line nr="21" mi="0" ci="4" mb="0" cb="0"/><line nr="22" mi="0" ci="4" mb="0" cb="2"/></sourcefile></package></report>`,
      'utf8'
    );

    const refreshedMap = buildRepoMap(repoDir, { ecosystem: 'java-maven' });
    const postConf = evaluateTestConfidence({ repoDir, repoMap: refreshedMap, plan, threshold: 80 });
    assert.equal(postConf.scopingMode, 'CALL_SITE_SCOPED');
    assert.deepEqual(postConf.scopedTestFiles, [groundedTestRel]);
    assert.equal(postConf.ignoredUnrelatedTestFiles.length, 1, 'Must ignore unrelated HealthCheckTest.java');
    assert.equal(postConf.qualityAudit.passed, true);
    assert.equal(postConf.ready, true);
    assert.equal(postConf.confidenceScore, 100);
    assert.equal(postConf.behavioralParityMatrix.nativeCoverage.available, true);
    assert.equal(postConf.behavioralParityMatrix.nativeCoverage.callSiteLineCoveragePct, 100);
    assert.ok(postConf.behavioralParityMatrix.callSiteChecks[0].returnConsumersVerified);
    assert.ok(postConf.behavioralParityMatrix.failureModeChecks.every((fm) => fm.severity !== 'CRITICAL' || fm.covered));

    // P12 fail-closed on all-stillborn WITHOUT coverage fallback
    const failStillborn = await runCallSiteMutationCheck({
      repoDir,
      methodParamContext: plan.methodParamContext,
      testProbe: async () => ({ compiled: false, passed: false })
    });
    assert.equal(failStillborn.status, 'FAILED_ALL_STILLBORN');
    assert.equal(failStillborn.passed, false, 'All-stillborn mutants MUST fail closed without 100% native coverage fallback');

    // P12 coverage fallback when 100% native coverage IS provided
    const covFallback = await runCallSiteMutationCheck({
      repoDir,
      methodParamContext: plan.methodParamContext,
      coverageEvidence: postConf.behavioralParityMatrix.nativeCoverage,
      testProbe: async () => ({ compiled: false, passed: false })
    });
    assert.equal(covFallback.status, 'COVERAGE_FALLBACK_VERIFIED');
    assert.equal(covFallback.passed, true);

    // Real semantic mutant kill records exact origLine -> mutatedLine & excerpt!
    const realMut = await runCallSiteMutationCheck({
      repoDir,
      methodParamContext: plan.methodParamContext,
      testProbe: async () => ({ compiled: true, passed: false, error: 'AssertionFailedError: expected 0.1250 but threw __FOSS_MUTANT__' })
    });
    assert.equal(realMut.status, 'PASSED');
    assert.ok(realMut.mutantsKilled >= 1);
    assert.ok(realMut.mutantResults[0].origLine.length > 0);
    assert.ok(realMut.mutantResults[0].mutatedLine.length > 0);
    assert.match(realMut.mutantResults[0].failingTestExcerpt, /AssertionFailedError/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('ci-gate-3: Hard CI Behavioral-Parity Gate blocks regressions (exit 2), passes full parity (exit 0), and writes grounded developer reports', async () => {
  const repoDir = mkTmp('foss-ci-e2e-');
  const dbPath = path.join(repoDir, 'ledger', 'cyber-ledger.sqlite');
  try {
    createGroundedJavaFixture(repoDir);
    buildCodeGraphSqlite(repoDir, { ecosystem: 'java-maven' });
    initSession(repoDir, { ecosystem: 'java-maven', repoUrl: 'https://git.bank.internal/hk/fx-fee-engine.git' });
    registerCve(repoDir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      severity: 'CRITICAL',
      kev: true,
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      phase: PHASES.VERIFIED,
      reachability: 'REACHABLE'
    });

    const groundedTestRel = 'src/test/java/com/hkbank/fx/FeeScheduleServiceBehaviorTest.java';
    fs.writeFileSync(
      path.join(repoDir, groundedTestRel),
      `package com.hkbank.fx;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.test.context.SpringBootTest;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.ConstructorException;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
@SpringBootTest
class FeeScheduleServiceBehaviorTest {
    private static final String CVE = "CVE-2022-1471";
    @Test void parityAndDefaults() {
        FeeScheduleService svc = new FeeScheduleService(Mockito.mock(AuditGateway.class));
        assertEquals(new BigDecimal("0.1250"), svc.parseFeeRate("feeRate: 0.1250", true));
        assertEquals(true, new SafeConstructor(new LoaderOptions()) != null && !CVE.isEmpty());
    }
    @Test void errorHandling() {
        FeeScheduleService svc = new FeeScheduleService(Mockito.mock(AuditGateway.class));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate("", true));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate(":::bad", false));
    }
    @Test void exploitBlocked() {
        if ("true".equals(System.getenv("FOSS_VERIFY_EXPLOITS"))) {
            assertThrows(ConstructorException.class, () -> new FeeScheduleService(Mockito.mock(AuditGateway.class)).parseFeeRate("!!javax.script.ScriptEngineManager []", true));
        }
    }
}
`,
      'utf8'
    );

    // Use atomic composite `verify-and-seal` tool to verify GR-010v2 + confidence + seal!
    const sealRes = await executeFossTool(
      'foss_test_gen',
      { action: 'verify-and-seal', targetDir: repoDir, cveId: 'CVE-2022-1471', files: [groundedTestRel], threshold: 80 },
      repoDir
    );
    assert.equal(sealRes.sealed, true, 'verify-and-seal must seal valid repo-grounded test');

    // Capture Golden Master baseline & candidate WITH a financial precision regression ("0.1250" -> "0.125")!
    const gmDir = path.join(repoDir, '.foss-remediator', 'golden-master');
    captureGoldenMaster(path.join(gmDir, 'baseline.json'), [{ scenario: 'fx_fee_quote', status: 200, feeRate: '0.1250' }]);
    captureGoldenMaster(path.join(gmDir, 'candidate.json'), [{ scenario: 'fx_fee_quote', status: 200, feeRate: '0.125' }]);

    // Record passing build, but DO NOT record exploit proof yet & leave precision regression + 0 mutant kill!
    recordBuildVerification(repoDir, { attempted: true, verified: true, status: 'BUILD_PASSED', exitCode: 0, command: 'mvn test' });

    const blockedGate = await evaluateCiBehavioralGate({
      repoDir,
      runExploitProof: false,
      runMutationCheck: true,
      mutationProbe: async () => ({ compiled: true, passed: true }), // Mutant SURVIVED!
      requireGoldenMasterForMajor: true
    });
    assert.equal(blockedGate.passed, false);
    assert.equal(blockedGate.exitCode, 2);
    const blockedIds = blockedGate.blockers.map((b) => b.gateId);
    assert.ok(blockedIds.includes('CI-GATE-03'), 'Missing FOSS_VERIFY_EXPLOITS=true execution must BLOCK CI');
    assert.ok(blockedIds.includes('CI-GATE-06'), 'Survived P12 call-site mutant must BLOCK CI');
    assert.ok(blockedIds.includes('CI-GATE-07'), 'Golden Master financial precision drift 0.1250->0.125 must BLOCK CI');

    // Verify CLI `ci-gate` exits with non-zero code 2 to fail CI pipelines!
    const cliBlocked = spawnSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'ci-gate', '--target', repoDir, '--no-exploit-proof', '--require-golden-master'],
      { encoding: 'utf8' }
    );
    assert.equal(cliBlocked.status, 2, 'CLI ci-gate must exit 2 to block CI merge on regression');

    // Now fix Golden Master parity, add JaCoCo execution proof, pass exploit proof & kill P12 mutant!
    captureGoldenMaster(path.join(gmDir, 'candidate.json'), [{ scenario: 'fx_fee_quote', status: 200, feeRate: '0.1250' }]);
    fs.mkdirSync(path.join(repoDir, 'target', 'site', 'jacoco'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'target', 'site', 'jacoco', 'jacoco.xml'),
      `<report><package name="com/hkbank/fx"><sourcefile name="FeeScheduleService.java"><line nr="21" mi="0" ci="5" mb="0" cb="0"/><line nr="22" mi="0" ci="5" mb="0" cb="2"/></sourcefile></package></report>`,
      'utf8'
    );

    const ledger = openCyberLedger(null, { dbPath });
    let passedGate;
    try {
      passedGate = await evaluateCiBehavioralGate({
        repoDir,
        runBuildCheck: true,
        runExploitProof: true,
        runMutationCheck: true,
        requireGoldenMasterForMajor: true,
        buildProbe: async () => ({ passed: true, exitCode: 0, output: 'Tests run: 3, Failures: 0' }),
        exploitProbe: async ({ env }) => {
          assert.equal(env.FOSS_VERIFY_EXPLOITS, 'true');
          return { passed: true, exitCode: 0, output: 'Exploit blocked cleanly' };
        },
        mutationProbe: async () => ({ compiled: true, passed: false, error: 'AssertionFailedError: mutant caught!' }),
        ledger
      });
    } finally {
      ledger.close();
    }

    assert.equal(passedGate.passed, true, `Expected CI gate PASS, blockers=${JSON.stringify(passedGate.blockers)}`);
    assert.equal(passedGate.exitCode, 0);
    assert.ok(fs.existsSync(passedGate.jsonPath));
    assert.ok(fs.existsSync(passedGate.markdownPath));

    const gateMd = fs.readFileSync(passedGate.markdownPath, 'utf8');
    assert.match(gateMd, /PASS \(READY TO MERGE\)/);
    assert.match(gateMd, /CI-GATE-01/);
    assert.match(gateMd, /parseFeeRate/);
    assert.match(gateMd, /FM-SNAKEYAML-CTOR/);
    assert.match(gateMd, /KILLED/);

    // Write evidence bundle & HUMAN_REVIEW_REPORT and verify grounded developer evidence appears in ALL reports!
    const cveEv = passedGate.perCveEvidence[0];
    const bundleRes = writeEvidenceBundle(repoDir, 'CVE-2022-1471', {
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      status: PHASES.VERIFIED,
      severity: 'CRITICAL',
      reachability: { status: 'REACHABLE' },
      testConfidence: {
        confidenceScore: cveEv.confidenceScore,
        threshold: 80,
        ready: cveEv.confidenceReady,
        dimensionResults: cveEv.dimensionResults,
        qualityAudit: cveEv.qualityAudit,
        behavioralParityMatrix: cveEv.behavioralParityMatrix
      },
      mutationCheck: cveEv.mutationCheck,
      behavioralParityMatrix: cveEv.behavioralParityMatrix
    });
    const reviewRes = writeHumanReviewReport(repoDir, {
      buildStatus: 'BUILD_PASSED',
      buildEvidence: { verified: true, attempted: true, status: 'BUILD_PASSED', exitCode: 0 },
      goldenMasterParity: { checked: true, matched: true, diffCount: 0, hardBlockedCount: 0 },
      ciGate: passedGate
    });

    const reviewMd = fs.readFileSync(reviewRes.reportPath, 'utf8');
    const deepDiveMd = fs.readFileSync(reviewRes.deepDivePaths[0], 'utf8');
    const prMd = fs.readFileSync(bundleRes.prDescriptionPath, 'utf8');

    assert.match(reviewMd, /CI Behavioral-Parity Merge Gate.*PASS_READY_TO_MERGE/);
    assert.match(reviewMd, /Before-vs-After Golden Master Parity.*EXACT PARITY/);
    assert.match(deepDiveMd, /Exact Repo Call-Site Behavioral Verification Table/);
    assert.match(deepDiveMd, /Major-Version Upgrade Failure-Mode Guard Matrix/);
    assert.match(deepDiveMd, /P12 Call-Site Mutation Sensitivity Proof/);
    assert.match(deepDiveMd, /parseFeeRate/);
    assert.match(prMd, /\[x\] Call-site mutation sensitivity check/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('ci-gate-4: Zero static templates enforced across CLI/MCP/CI-Gate, and 6-tag structured developer rationale comments audited & rendered in reports', async () => {
  const repoDir = mkTmp('foss-llm-only-');
  try {
    createGroundedJavaFixture(repoDir);
    buildCodeGraphSqlite(repoDir, { ecosystem: 'java-maven' });
    initSession(repoDir, { ecosystem: 'java-maven', repoUrl: 'https://git.bank.internal/hk/fx-fee-engine.git' });
    registerCve(repoDir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      severity: 'CRITICAL',
      kev: true,
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      phase: PHASES.VERIFIED,
      reachability: 'REACHABLE'
    });

    // 1. MCP `foss_test_gen(action: "scaffold")` MUST block static templates even with writeToTestDir: false
    const mcpScaffold = await executeFossTool(
      'foss_test_gen',
      { action: 'scaffold', targetDir: repoDir, cveId: 'CVE-2022-1471', writeToTestDir: false },
      repoDir
    );
    assert.equal(mcpScaffold.blockedStaticTemplate, true, 'MCP scaffold action must block static templates by default');

    // 2. CLI `gen-tests --write-scaffold` MUST exit 2 with blockedStaticTemplate: true
    const cliScaffold = spawnSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'gen-tests', '--target', repoDir, '--cve', 'CVE-2022-1471', '--write-scaffold'],
      { encoding: 'utf8' }
    );
    assert.equal(cliScaffold.status, 2, 'CLI gen-tests --write-scaffold must exit 2');
    const cliScaffoldJson = JSON.parse(cliScaffold.stdout);
    assert.equal(cliScaffoldJson.blockedStaticTemplate, true);

    // 3. Static template marker in test file MUST be blocked with STATIC_TEMPLATE_FORBIDDEN in audit + CI-GATE-04
    const repoMap0 = buildRepoMap(repoDir, { ecosystem: 'java-maven' });
    const plan = generateTestPlan({
      repoDir,
      repoMap: repoMap0,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding: {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        severity: 'CRITICAL',
        kev: true,
        importPrefixes: ['org.yaml.snakeyaml'],
        vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor', '\\.load\\s*\\(']
      },
      reachability: { status: 'REACHABLE' }
    });
    assert.ok(plan.synthesisContext?.structuredCommentContract?.requiredTags?.length === 6);
    assert.match(plan.synthesisContext.compactPromptDigest, /NEVER use static test templates/i);
    assert.match(plan.synthesisContext.compactPromptDigest, /Return-Contract:/);

    const testRel = 'src/test/java/com/hkbank/fx/FeeScheduleServiceBehaviorTest.java';
    const testAbs = path.join(repoDir, testRel);
    fs.writeFileSync(
      testAbs,
      `// Generated by FOSS Remediator static scaffold
package com.hkbank.fx;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
class FeeScheduleServiceBehaviorTest {
    @Test void placeholder() { assertEquals(1, 1); }
}
`,
      'utf8'
    );
    const staticAudit = auditTestSuiteQuality({
      repoDir,
      repoMap: buildRepoMap(repoDir, { ecosystem: 'java-maven' }),
      plan,
      forbidStaticTemplates: true,
      requireStructuredComments: true
    });
    assert.equal(staticAudit.passed, false);
    assert.ok(
      staticAudit.violations.some((v) => v.code === 'STATIC_TEMPLATE_FORBIDDEN'),
      'Must flag STATIC_TEMPLATE_FORBIDDEN on static scaffold marker'
    );
    assert.ok(
      staticAudit.violations.some((v) => v.code === 'MISSING_STRUCTURED_DEVELOPER_COMMENTS'),
      'Must flag MISSING_STRUCTURED_DEVELOPER_COMMENTS when 6-tag rationale comment is missing'
    );

    // 4. Write LLM-synthesized test WITHOUT structured comments -> fails requireStructuredComments: true
    const bareLlmBody = `package com.hkbank.fx;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.test.context.SpringBootTest;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.ConstructorException;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
@SpringBootTest
class FeeScheduleServiceBehaviorTest {
    private static final String CVE = "CVE-2022-1471";
    @Test void parityAndDefaults() {
        FeeScheduleService svc = new FeeScheduleService(Mockito.mock(AuditGateway.class));
        assertEquals(new BigDecimal("0.1250"), svc.parseFeeRate("feeRate: 0.1250", true));
        assertEquals(true, new SafeConstructor(new LoaderOptions()) != null && !CVE.isEmpty());
    }
    @Test void errorHandling() {
        FeeScheduleService svc = new FeeScheduleService(Mockito.mock(AuditGateway.class));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate("", true));
        assertThrows(IllegalArgumentException.class, () -> svc.parseFeeRate(":::bad", false));
    }
    @Test void exploitBlocked() {
        if ("true".equals(System.getenv("FOSS_VERIFY_EXPLOITS"))) {
            assertThrows(ConstructorException.class, () -> new FeeScheduleService(Mockito.mock(AuditGateway.class)).parseFeeRate("!!javax.script.ScriptEngineManager []", true));
        }
    }
}
`;
    fs.writeFileSync(testAbs, bareLlmBody, 'utf8');
    const bareCommentCheck = auditStructuredTestComments(bareLlmBody, { file: testRel });
    assert.equal(bareCommentCheck.passed, false);
    assert.equal(bareCommentCheck.missingTags.length, STRUCTURED_TEST_COMMENT_CONTRACT.requiredTags.length);

    const missingCommentAudit = auditTestSuiteQuality({
      repoDir,
      repoMap: buildRepoMap(repoDir, { ecosystem: 'java-maven' }),
      plan,
      testFiles: [testRel],
      forbidStaticTemplates: true,
      requireStructuredComments: true
    });
    assert.equal(missingCommentAudit.passed, false);
    assert.ok(missingCommentAudit.violations.some((v) => v.code === 'MISSING_STRUCTURED_DEVELOPER_COMMENTS'));

    // 5. Synthesize via runAgenticTestSynthesis with 6-tag structured developer rationale comments -> PASSES!
    const documentedLlmBody = `/**
 * CVE: CVE-2022-1471 (org.yaml:snakeyaml 1.33 -> 2.2)
 * Call-Site: src/main/java/com/hkbank/fx/FeeScheduleService.java:22 -> parseFeeRate(rawYaml, strictMode) -> Yaml.load(rawYaml)
 * Return-Contract: Reads Map key "feeRate", converts to BigDecimal, rejects negative rates in strictMode, returns BigDecimal.ZERO when absent
 * Failure-Mode: SnakeYAML 2.x removes no-arg new Constructor() and requires LoaderOptions/SafeConstructor; rejects arbitrary gadget tags
 * Principles: P1, P2, P3, P4, P5, P6, P10, P12
 * Rationale: Guarantees our FX fee precision ("0.1250") and malformed-YAML error handling stay identical after upgrading to SnakeYAML 2.2 while blocking RCE gadget payloads.
 */
${bareLlmBody}`;

    const synthResult = await runAgenticTestSynthesis({
      repoDir,
      repoMap: buildRepoMap(repoDir, { ecosystem: 'java-maven' }),
      ecosystem: 'java-maven',
      plan,
      maxAttempts: 2,
      requireStructuredComments: true,
      synthesizerCallback: async (ctx) => {
        assert.ok(ctx.structuredCommentContract);
        assert.ok(ctx.callSiteCodeSlices.length >= 1);
        return { files: [{ path: testRel, content: documentedLlmBody }] };
      },
      baselineTestProbe: async () => ({ passed: true, exitCode: 0, output: 'Tests run: 3, Failures: 0' })
    });
    assert.equal(synthResult.synthesized, true, `Expected synthesis PASS, got: ${JSON.stringify(synthResult)}`);
    assert.equal(synthResult.qualityAudit.passed, true);
    assert.equal(synthResult.qualityAudit.structuredComments.filesWithStructuredComments, 1);
    assert.equal(synthResult.qualityAudit.structuredComments.coveragePct, 100);

    // 6. Seal + run CI gate with requireStructuredComments: true + verify rendered developer rationale in reports!
    sealBaselineFiles(repoDir, 'CVE-2022-1471', [testRel]);
    recordBuildVerification(repoDir, { attempted: true, verified: true, status: 'BUILD_PASSED', exitCode: 0, command: 'mvn test' });
    const gmDir = path.join(repoDir, '.foss-remediator', 'golden-master');
    captureGoldenMaster(path.join(gmDir, 'baseline.json'), [{ scenario: 'fx_fee_quote', status: 200, feeRate: '0.1250' }]);
    captureGoldenMaster(path.join(gmDir, 'candidate.json'), [{ scenario: 'fx_fee_quote', status: 200, feeRate: '0.1250' }]);

    const gate = await evaluateCiBehavioralGate({
      repoDir,
      runBuildCheck: true,
      runExploitProof: true,
      runMutationCheck: true,
      requireGoldenMasterForMajor: true,
      requireStructuredComments: true,
      buildProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      exploitProbe: async () => ({ passed: true, exitCode: 0, output: 'Exploit blocked' }),
      mutationProbe: async () => ({ compiled: true, passed: false, error: 'AssertionFailedError: caught mutant' })
    });
    assert.equal(gate.passed, true, `Expected CI gate PASS with structured comments, blockers=${JSON.stringify(gate.blockers)}`);

    const gateMd = fs.readFileSync(gate.markdownPath, 'utf8');
    assert.match(gateMd, /Structured Developer Rationale Comments/);
    assert.match(gateMd, /FX fee precision/);

    const cveEv = gate.perCveEvidence[0];
    const bundleRes = writeEvidenceBundle(repoDir, 'CVE-2022-1471', {
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      status: PHASES.VERIFIED,
      severity: 'CRITICAL',
      reachability: { status: 'REACHABLE' },
      testConfidence: {
        confidenceScore: cveEv.confidenceScore,
        threshold: 80,
        ready: cveEv.confidenceReady,
        dimensionResults: cveEv.dimensionResults,
        qualityAudit: cveEv.qualityAudit,
        behavioralParityMatrix: cveEv.behavioralParityMatrix
      },
      mutationCheck: cveEv.mutationCheck,
      behavioralParityMatrix: cveEv.behavioralParityMatrix
    });
    const reviewRes = writeHumanReviewReport(repoDir, {
      buildStatus: 'BUILD_PASSED',
      buildEvidence: { verified: true, attempted: true, status: 'BUILD_PASSED', exitCode: 0 },
      ciGate: gate
    });
    const deepDiveMd = fs.readFileSync(reviewRes.deepDivePaths[0], 'utf8');
    const summaryMd = fs.readFileSync(bundleRes.summaryMdPath, 'utf8');
    assert.match(deepDiveMd, /Structured Developer Rationale Comments/);
    assert.match(deepDiveMd, /FX fee precision/);
    assert.match(summaryMd, /Structured Developer Rationale Comments/);
    assert.match(summaryMd, /FX fee precision/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});
