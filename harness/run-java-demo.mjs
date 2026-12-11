#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { parseCiCsvFile, groupByRepo, writePortfolioReport } from './lib/csv-intake.mjs';
import { acquireRepo } from './lib/repo-manager.mjs';
import { detectAdapter } from './lib/adapter-loader.mjs';
import { buildRepoMap, queryDependencySlice } from './lib/repo-map.mjs';
import { classifyTrack, normalizeScaInput } from './lib/sca-normalizer.mjs';
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from './lib/impact-analyzer.mjs';
import { createOpenVexDocument, writeOpenVexFile } from './lib/openvex.mjs';
import { captureGoldenMaster, diffGoldenMaster } from './lib/golden-master.mjs';
import { createCheckpoint, measureBlastRadius } from './lib/blast-radius.mjs';
import { writeEvidenceBundle, writeSessionSummary } from './lib/evidence-bundler.mjs';
import { evaluateBeforeTool } from './lib/policy-engine.mjs';
import {
  PHASES,
  TRACKS,
  getStateDir,
  initSession,
  loadState,
  normalizeRelPath,
  registerCve,
  sealBaselineFiles,
  setActiveCve,
  transitionPhase
} from './lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function runMvn(repoDir, args) {
  const isWin = process.platform === 'win32';
  const exe = path.join(repoDir, isWin ? 'mvnw.cmd' : 'mvnw');
  const res = isWin
    ? spawnSync('cmd.exe', ['/d', '/c', exe, ...args], {
        cwd: repoDir,
        encoding: 'utf8',
        maxBuffer: 20 * 1024 * 1024
      })
    : spawnSync(exe, args, {
        cwd: repoDir,
        encoding: 'utf8',
        maxBuffer: 20 * 1024 * 1024
      });
  if (res.status !== 0) {
    throw new Error(`Maven failed (${args.join(' ')}):\n${res.stdout}\n${res.stderr}`);
  }
  return res.stdout;
}

async function main() {
  const referenceDate = '2026-12-11';
  const csvPath = path.join(ROOT, 'examples', 'sample-ci-scan-report.csv');
  const javaExampleDir = path.join(ROOT, 'examples', 'java-springboot-remittance');
  const tempWorkRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-java-demo-'));
  const portfolioOutDir = path.join(ROOT, '.foss-remediator', 'portfolio', 'java-demo');

  console.log('=== [Phase 0] CI SAST/SCA CSV Portfolio Intake ===');
  const { rows, warnings } = parseCiCsvFile(csvPath);
  assert.equal(rows.length, 5, 'Expected 5 CVEs in sample-ci-scan-report.csv');
  const grouped = groupByRepo(rows);
  const [repoUrl, repoRows] = Array.from(grouped.entries())[0];
  console.log(`Parsed ${rows.length} CVEs for ${repoUrl} (warnings: ${warnings.length})`);

  const acquired = acquireRepo(repoUrl, {
    workRoot: tempWorkRoot,
    repoMap: { [repoUrl]: javaExampleDir },
    runId: 'demo-2026-12-11'
  });
  const targetDir = acquired.repoDir;
  console.log(`Isolated workspace: ${targetDir} (branch: ${acquired.branch})`);

  console.log('\n=== [Phase 1] Source Map Indexing, Reachability & SemVer/EOL Track Classification ===');
  const det = await detectAdapter(targetDir);
  assert.equal(det.ecosystem, 'java-maven');
  const repoMap = buildRepoMap(targetDir, { ecosystem: det.ecosystem });

  // Verify token-bounded dependency slicing
  const snakeSlice = queryDependencySlice(repoMap, {
    repoDir: targetDir,
    importPrefixes: ['org.yaml.snakeyaml'],
    symbolPatterns: ['new\\s+Yaml', 'new\\s+Constructor'],
    maxTokens: 1500
  });
  assert.ok(snakeSlice.estimatedTokens <= 1500, 'Repo map slice must respect <= 1500 token cap');
  console.log(
    `RepoMap built (${repoMap.summary.totalFiles} files, ${repoMap.summary.endpoints.length} HTTP endpoints); SnakeYAML slice = ~${snakeSlice.estimatedTokens} tokens`
  );

  const preInventory = await det.adapter.inventory(targetDir, { skipMavenExec: true });
  initSession(targetDir, { ecosystem: det.ecosystem, repoUrl, branch: acquired.branch });

  const findings = normalizeScaInput(repoRows, { format: 'csv', repoInventory: preInventory });
  const triageByCve = {};
  for (const f of findings) {
    const reach = await det.adapter.reachability(targetDir, f, { coConsumers: preInventory.coConsumers });
    const route = classifyTrack(f, reach, { referenceDate, minEolMonths: 3 });
    registerCve(targetDir, {
      cveId: f.cveId,
      packageKey: f.packageKey,
      installedVersion: f.installedVersion,
      targetVersion: route.targetVersion,
      track: route.track,
      tier: route.tier,
      reachability: reach.status,
      rejectedImminentEol: route.rejectedImminentEol
    });
    transitionPhase(targetDir, f.cveId, PHASES.TRIAGED);
    triageByCve[f.cveId] = { finding: f, reach, route };
    console.log(
      `  - ${f.cveId} (${f.packageKey}@${f.installedVersion}) -> reachability=${reach.status}, track=${route.track}, target=${route.targetVersion || 'N/A'}`
    );
  }

  // Assert exact 5-track routing
  assert.equal(triageByCve['CVE-2021-29425'].route.track, TRACKS.OPENVEX_NOT_AFFECTED);
  assert.equal(triageByCve['CVE-2015-7501'].route.track, TRACKS.DEAD_DEPENDENCY_REMOVAL);
  assert.equal(triageByCve['CVE-2022-42889'].route.track, TRACKS.MINOR_OR_PATCH_UPGRADE);
  assert.equal(triageByCve['CVE-2022-1471'].route.track, TRACKS.MAJOR_UPGRADE_DEEP_DIVE);
  assert.equal(triageByCve['CVE-2014-3577'].route.track, TRACKS.NO_FIX_REMEDIATION_PLAN);

  console.log('\n=== [Guardrail Self-Check] Proving GR-001, GR-003, GR-004, GR-007, GR-008, GR-009 ===');
  setActiveCve(targetDir, 'CVE-2022-42889');
  assert.equal(
    evaluateBeforeTool({ tool: 'edit', args: { filePath: path.join(targetDir, 'pom.xml') }, cwd: targetDir }).ruleId,
    'GR-001'
  );
  assert.equal(
    evaluateBeforeTool({ tool: 'bash', args: { command: 'mvnw test -DskipTests' }, cwd: targetDir }).ruleId,
    'GR-003'
  );
  assert.equal(
    evaluateBeforeTool({ tool: 'read', args: { filePath: path.join(targetDir, 'keystore.p12') }, cwd: targetDir }).ruleId,
    'GR-004'
  );
  setActiveCve(targetDir, 'CVE-2022-1471');
  assert.equal(
    evaluateBeforeTool({ tool: 'edit', args: { filePath: path.join(targetDir, 'pom.xml') }, cwd: targetDir }).ruleId,
    'GR-007'
  );
  setActiveCve(targetDir, 'CVE-2014-3577');
  assert.equal(
    evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(targetDir, 'src/main/java/com/hkbank/remittance/service/LegacyRateFeedClient.java') },
      cwd: targetDir
    }).ruleId,
    'GR-008'
  );
  console.log('All guardrail negative checks BLOCKED as expected.');

  const portfolioRecords = [];

  // Track A: CVE-2021-29425 -> OpenVEX not_affected (0 code edits)
  console.log('\n=== [Track A] CVE-2021-29425 (commons-io:2.6) -> OpenVEX v0.2.0 ===');
  const ioInfo = triageByCve['CVE-2021-29425'];
  const vexDoc = createOpenVexDocument({
    productPurl: ioInfo.finding.purl,
    cveId: 'CVE-2021-29425',
    status: 'not_affected',
    justification: 'vulnerable_code_not_in_execute_path',
    impactStatement: 'AttachmentService calls FileUtils.byteCountToDisplaySize only; FilenameUtils.normalize has 0 call sites.',
    evidenceRefs: ioInfo.reach.evidence.map((e) => `${e.file}:${e.line}`)
  });
  const vexPath = path.join(getStateDir(targetDir), 'evidence', 'CVE-2021-29425', 'CVE-2021-29425.openvex.json');
  writeOpenVexFile(vexPath, vexDoc);
  transitionPhase(targetDir, 'CVE-2021-29425', PHASES.VERIFIED);
  transitionPhase(targetDir, 'CVE-2021-29425', PHASES.EVIDENCE_READY);
  const ioEvidence = writeEvidenceBundle(targetDir, 'CVE-2021-29425', {
    packageKey: ioInfo.finding.packageKey,
    installedVersion: ioInfo.finding.installedVersion,
    targetVersion: '2.6 (unchanged)',
    track: TRACKS.OPENVEX_NOT_AFFECTED,
    status: 'VEX_NOT_AFFECTED',
    reachability: ioInfo.reach,
    summary: 'Vulnerable FilenameUtils.normalize unreachable; OpenVEX v0.2.0 issued with 0 code edits.'
  });
  portfolioRecords.push({
    repoUrl,
    cveId: 'CVE-2021-29425',
    status: 'VEX_NOT_AFFECTED',
    ecosystem: det.ecosystem,
    packageKey: ioInfo.finding.packageKey,
    installedVersion: '2.6',
    targetVersion: '2.6 (VEX)',
    reachability: 'UNREACHABLE',
    track: TRACKS.OPENVEX_NOT_AFFECTED,
    branch: acquired.branch,
    prReady: true,
    evidencePath: normalizeRelPath(path.relative(targetDir, ioEvidence.summaryMdPath)),
    vexPath: normalizeRelPath(path.relative(targetDir, vexPath)),
    proposalPath: ''
  });

  // Track E: CVE-2014-3577 -> No Upstream Fix -> 5-Option Proposal, Paused at PROPOSAL_READY
  console.log('\n=== [Track E] CVE-2014-3577 (commons-httpclient:3.1 EOL) -> 5-Option Remediation Proposal ===');
  const httpInfo = triageByCve['CVE-2014-3577'];
  const noFixProp = generateNoFixProposal({
    repoDir: targetDir,
    repoMap,
    finding: httpInfo.finding,
    reachability: httpInfo.reach
  });
  transitionPhase(targetDir, 'CVE-2014-3577', PHASES.PROPOSAL_READY);
  writeEvidenceBundle(targetDir, 'CVE-2014-3577', {
    packageKey: httpInfo.finding.packageKey,
    installedVersion: '3.1',
    targetVersion: 'NO_UPSTREAM_FIX',
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    status: 'PROPOSAL_READY',
    reachability: httpInfo.reach,
    summary: `Paused at PROPOSAL_READY for Architect/AppSec decision. Recommended: ${noFixProp.recommendedOption.title}`
  });
  portfolioRecords.push({
    repoUrl,
    cveId: 'CVE-2014-3577',
    status: 'PROPOSAL_READY',
    ecosystem: det.ecosystem,
    packageKey: httpInfo.finding.packageKey,
    installedVersion: '3.1',
    targetVersion: 'NEEDS_ARCHITECT_DECISION',
    reachability: 'REACHABLE',
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    branch: acquired.branch,
    prReady: false,
    evidencePath: '.foss-remediator/evidence/CVE-2014-3577/SUMMARY.md',
    vexPath: '',
    proposalPath: normalizeRelPath(path.relative(targetDir, noFixProp.markdownPath))
  });

  // Track D Phase 1.5: Deep Coverage & Impact Analysis for SnakeYAML 1.33 -> 2.2
  console.log('\n=== [Phase 1.5 / Track D] CVE-2022-1471 (snakeyaml 1.33 -> 2.2) Coverage & Impact Deep-Dive ===');
  const snakeInfo = triageByCve['CVE-2022-1471'];
  snakeInfo.finding.targetVersion = snakeInfo.route.targetVersion;
  const snakeImpact = analyzeMajorUpgradeImpact({
    repoDir: targetDir,
    repoMap,
    finding: snakeInfo.finding,
    reachability: snakeInfo.reach,
    apiDiffReport: 'REMOVED: org.yaml.snakeyaml.constructor.Constructor(java.lang.Class) -> requires LoaderOptions'
  });
  assert.equal(snakeImpact.coverageGap.coverageRatio, 0, 'Expected 0% initial coverage on FxRuleService');
  transitionPhase(targetDir, 'CVE-2022-1471', PHASES.IMPACT_ASSESSED, { impactAssessed: true });
  console.log(`Generated Track D proposal: ${snakeImpact.markdownPath} (${snakeImpact.supplementedTestProposal.length} supplemented tests)`);

  // Phase 2: Behavior Lock (Golden Master + Exploit PoC) on Vulnerable Baseline
  console.log('\n=== [Phase 2] Behavior Lock (Golden Master + Offline Exploit PoCs on Vulnerable Baseline) ===');
  const testDestDir = path.join(targetDir, 'src', 'test', 'java', 'com', 'hkbank', 'remittance');
  const refTestsDir = path.join(javaExampleDir, 'remediation-reference', 'expected-characterization');
  fs.copyFileSync(
    path.join(refTestsDir, 'RemittanceGoldenMasterTest.java'),
    path.join(testDestDir, 'RemittanceGoldenMasterTest.java')
  );
  fs.copyFileSync(
    path.join(refTestsDir, 'CveExploitRegressionTest.java'),
    path.join(testDestDir, 'CveExploitRegressionTest.java')
  );

  const rawBasePath = path.join(getStateDir(targetDir), 'golden-master', 'raw-baseline.json');
  console.log('Running real Maven test suite against VULNERABLE baseline...');
  runMvn(targetDir, ['-B', 'test', `-Dfoss.golden.out=${rawBasePath}`]);

  const rawBaseRecords = JSON.parse(fs.readFileSync(rawBasePath, 'utf8'));
  const sealedBasePath = path.join(getStateDir(targetDir), 'golden-master', 'baseline.json');
  const baseCap = captureGoldenMaster(sealedBasePath, rawBaseRecords);
  console.log(`Captured & scrubbed ${baseCap.count} Golden Master boundary scenarios (sha256=${baseCap.hash.slice(0, 12)}...)`);

  const sealedFiles = [
    'src/test/java/com/hkbank/remittance/RemittanceGoldenMasterTest.java',
    'src/test/java/com/hkbank/remittance/CveExploitRegressionTest.java'
  ];
  for (const id of ['CVE-2015-7501', 'CVE-2022-42889', 'CVE-2022-1471']) {
    transitionPhase(targetDir, id, PHASES.BASELINE_LOCKED);
    sealBaselineFiles(targetDir, id, sealedFiles);
  }

  // Verify GR-002 Test-Integrity Lock
  setActiveCve(targetDir, 'CVE-2022-1471');
  assert.equal(
    evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(targetDir, sealedFiles[0]), newString: '// tampered' },
      cwd: targetDir
    }).ruleId,
    'GR-002'
  );
  console.log('Baseline locked and GR-002 Test-Integrity Lock verified.');

  // Phase 3: Checkpointed Minimal-Impact Remediation (Tracks B, C, D)
  console.log('\n=== [Phase 3] Checkpointed Minimal-Impact Remediation (Tracks B, C, D) ===');
  const cp = createCheckpoint(targetDir, 'batch-bcd');

  // Track B: Remove dead commons-collections
  const remB = await det.adapter.remediate(targetDir, {
    action: 'REMOVE_DEPENDENCY',
    packageKey: 'commons-collections:commons-collections'
  });
  assert.equal(remB.applied, true);
  transitionPhase(targetDir, 'CVE-2015-7501', PHASES.REMEDIATED);

  // Track C: Minor-First commons-text 1.9 -> 1.12.0 + safe map-only StringSubstitutor
  const remC = await det.adapter.remediate(targetDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'org.apache.commons:commons-text',
    targetVersion: '1.12.0'
  });
  assert.equal(remC.applied, true);
  fs.copyFileSync(
    path.join(javaExampleDir, 'remediation-reference', 'patches', 'NotificationService.remediated.java'),
    path.join(targetDir, 'src/main/java/com/hkbank/remittance/service/NotificationService.java')
  );
  transitionPhase(targetDir, 'CVE-2022-42889', PHASES.REMEDIATED);

  // Track D: Major upgrade snakeyaml 1.33 -> 2.2 + surgical 4-line LoaderOptions/TagInspector patch
  const remD = await det.adapter.remediate(targetDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'org.yaml:snakeyaml',
    targetVersion: '2.2'
  });
  assert.equal(remD.applied, true);
  fs.copyFileSync(
    path.join(javaExampleDir, 'remediation-reference', 'patches', 'FxRuleService.remediated.java'),
    path.join(targetDir, 'src/main/java/com/hkbank/remittance/service/FxRuleService.java')
  );
  transitionPhase(targetDir, 'CVE-2022-1471', PHASES.REMEDIATED);
  console.log('Applied minimal-impact patches for Tracks B, C, and D.');

  // Phase 4: Multi-Oracle Verification
  console.log('\n=== [Phase 4] Running All 5 Deterministic Verification Oracles ===');
  const rawCandPath = path.join(getStateDir(targetDir), 'golden-master', 'raw-candidate.json');
  console.log('Oracle 1 & 3: Running real Maven clean build + Golden Master + Exploit Regression (-Dfoss.verify.exploits=true)...');
  runMvn(targetDir, ['-B', 'clean', 'test', '-Dfoss.verify.exploits=true', `-Dfoss.golden.out=${rawCandPath}`]);

  // Oracle 2: Golden Master Diff
  const candPath = path.join(getStateDir(targetDir), 'golden-master', 'candidate.json');
  captureGoldenMaster(candPath, JSON.parse(fs.readFileSync(rawCandPath, 'utf8')));
  const gmDiff = diffGoldenMaster(sealedBasePath, candPath);
  assert.equal(gmDiff.matched, true, `Golden Master behavioral regression detected: ${JSON.stringify(gmDiff.diffs)}`);
  console.log(`Oracle 2 (Golden Master): PASSED (0 diffs across ${baseCap.count} HTTP/DB scenarios)`);

  // Oracle 4: Post-Fix Inventory Clearance
  const postInv = await det.adapter.inventory(targetDir, { skipMavenExec: true });
  assert.equal(postInv.components.find((c) => c.name === 'commons-collections'), undefined);
  assert.equal(postInv.components.find((c) => c.name === 'commons-text')?.version, '1.12.0');
  assert.equal(postInv.components.find((c) => c.name === 'snakeyaml')?.version, '2.2');
  console.log('Oracle 4 (Post-Fix Dependency Clearance): PASSED');

  // Oracle 5: Blast Radius & Sealed Baseline Integrity
  const state = loadState(targetDir);
  const blast = measureBlastRadius(targetDir, {
    baselineSnapshot: cp.checkpoint.files,
    policy: state.policy,
    sealedBaselineFiles: state.sealedBaselineFiles
  });
  assert.equal(blast.passed, true, `Blast radius check failed: ${blast.violations.join('; ')}`);
  console.log(
    `Oracle 5 (Blast Radius): PASSED (${blast.nonTestFiles.length} non-test files, ${blast.netChangedLines} net lines, 0 sealed violations)`
  );

  // Phase 5: HKMA Evidence Bundles & Portfolio Report
  console.log('\n=== [Phase 5] Generating HKMA Evidence Bundles & Round-Trip Portfolio CSV ===');
  for (const [id, pkg, fromV, toV, track] of [
    ['CVE-2015-7501', 'commons-collections:commons-collections', '3.2.1', 'REMOVED', TRACKS.DEAD_DEPENDENCY_REMOVAL],
    ['CVE-2022-42889', 'org.apache.commons:commons-text', '1.9', '1.12.0', TRACKS.MINOR_OR_PATCH_UPGRADE],
    ['CVE-2022-1471', 'org.yaml:snakeyaml', '1.33', '2.2', TRACKS.MAJOR_UPGRADE_DEEP_DIVE]
  ]) {
    transitionPhase(targetDir, id, PHASES.VERIFIED);
    transitionPhase(targetDir, id, PHASES.EVIDENCE_READY);
    const ev = writeEvidenceBundle(targetDir, id, {
      packageKey: pkg,
      installedVersion: fromV,
      targetVersion: toV,
      track,
      status: 'REMEDIATED',
      reachability: triageByCve[id].reach,
      blastRadius: blast,
      oracles: {
        compileAndTests: 'PASSED',
        goldenMasterDiffs: 0,
        exploitRegressionBlocked: true,
        postFixInventoryCleared: true,
        blastRadiusPassed: true
      }
    });
    portfolioRecords.push({
      repoUrl,
      cveId: id,
      status: 'REMEDIATED',
      ecosystem: det.ecosystem,
      packageKey: pkg,
      installedVersion: fromV,
      targetVersion: toV,
      reachability: triageByCve[id].reach.status,
      track,
      branch: acquired.branch,
      prReady: true,
      evidencePath: normalizeRelPath(path.relative(targetDir, ev.summaryMdPath)),
      vexPath: '',
      proposalPath: id === 'CVE-2022-1471' ? '.foss-remediator/evidence/CVE-2022-1471/COVERAGE_IMPACT_AND_TEST_PROPOSAL.md' : ''
    });
  }

  writeSessionSummary(
    targetDir,
    portfolioRecords.map((r) => ({
      cveId: r.cveId,
      packageKey: r.packageKey,
      track: r.track,
      status: r.status,
      targetVersion: r.targetVersion,
      note: r.vexPath || r.proposalPath || r.evidencePath
    }))
  );

  const portfolio = writePortfolioReport(portfolioOutDir, portfolioRecords);
  console.log(`\nPortfolio CSV written to: ${portfolio.csvPath}`);
  console.log(`Portfolio Summary written to: ${portfolio.summaryPath}`);
  console.log('\n' + fs.readFileSync(portfolio.summaryPath, 'utf8'));

  // Clean up isolated temp workspace after verification
  fs.rmSync(tempWorkRoot, { recursive: true, force: true });
  console.log('=== END-TO-END JAVA SPRING BOOT DEMO PASSED 100% ===');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
