import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildRepoMap } from '../lib/repo-map.mjs';
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from '../lib/impact-analyzer.mjs';
import { generateTestPlan } from '../lib/test-generator.mjs';
import { writeEvidenceBundle } from '../lib/evidence-bundler.mjs';
import { TRACKS } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const JAVA_EXAMPLE = path.resolve(__dirname, '../../examples/java-springboot-remittance');

function copyJavaExample() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-arch-narrative-'));
  fs.cpSync(JAVA_EXAMPLE, tmp, {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}target`) && !src.includes(`${path.sep}remediation-reference`)
  });
  return tmp;
}

test('Track D impact report & test generation plan explain blast radius, concrete code paths, FMEA, testing principles, and confidence rationale', () => {
  const dir = copyJavaExample();
  const repoMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
  const finding = {
    cveId: 'CVE-2022-1471',
    packageKey: 'org.yaml:snakeyaml',
    installedVersion: '1.33',
    targetVersion: '2.2',
    importPrefixes: ['org.yaml.snakeyaml'],
    vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor'],
    breakingChanges: ['Constructor(Class) removed in 2.0; requires LoaderOptions + TagInspector']
  };
  const reachability = {
    status: 'REACHABLE',
    evidence: [{ file: 'src/main/java/com/hkbank/remittance/service/FxRuleService.java', line: 21 }],
    transitiveParents: ['org.springframework.boot:spring-boot-starter']
  };

  const impact = analyzeMajorUpgradeImpact({ repoDir: dir, repoMap, finding, reachability });
  const impactMd = fs.readFileSync(impact.markdownPath, 'utf8');

  // Quantitative structural blast radius + code paths + Mermaid + FMEA + Why
  assert.ok(impact.architecturalImpact, 'impact must expose structured architecturalImpact');
  assert.ok(impact.architecturalImpact.callPaths.length >= 1, 'must trace at least 1 concrete execution call path');
  assert.ok(
    impact.architecturalImpact.callPaths.some(
      (p) => p.entryPoint.includes('/api/v1/fx-rules') && p.sinkFile.includes('FxRuleService.java')
    ),
    'must trace POST /api/v1/fx-rules -> FxRuleService.java'
  );
  assert.match(impactMd, /Architectural Blast Radius/i);
  assert.match(impactMd, /Structural Blast Score/i);
  assert.match(impactMd, /Code Paths.*Why/i);
  assert.match(impactMd, /RemittanceController\.java/);
  assert.match(impactMd, /FxRuleService\.java/);
  assert.match(impactMd, /```mermaid/);
  assert.match(impactMd, /Failure Mode & Effect Analysis/i);

  // Test generation plan must explain blast radius, code paths, industry principles, traceability & residual risks
  const plan = generateTestPlan({
    repoDir: dir,
    repoMap,
    ecosystem: 'java-maven',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    finding
  });
  const planMd = fs.readFileSync(plan.planMdPath, 'utf8');
  assert.ok(plan.architecturalImpact, 'test plan JSON must include architecturalImpact');
  assert.ok(plan.testingPrinciples?.length >= 5, 'test plan JSON must include industry testing principles');
  assert.match(planMd, /Blast Radius & Code Paths Under Test/i);
  assert.match(planMd, /Engineering & Testing Principles/i);
  assert.match(planMd, /Confidence Dimensions & Score Calculation/i);
  assert.match(planMd, /Satisfied Required Dimensions \/ Total Required Dimensions/i);
  assert.ok(!/Principal Engineer/i.test(impactMd), 'impact report must not contain Principal Engineer wording');
  assert.ok(!/Principal Engineer/i.test(planMd), 'test plan must not contain Principal Engineer wording');
  assert.match(planMd, /Michael Feathers/i);
  assert.match(planMd, /Equivalence Partitioning/i);
  assert.match(planMd, /Risk-Based Testing/i);
  assert.match(planMd, /Why These Test Cases Provide Sufficient Confidence/i);
  assert.match(planMd, /Residual Blind Spots/i);

  // Evidence bundle SUMMARY.md & PR_DESCRIPTION.md must include architect blast radius, code paths & confidence rationale
  const ev = writeEvidenceBundle(dir, finding.cveId, {
    packageKey: finding.packageKey,
    installedVersion: finding.installedVersion,
    targetVersion: finding.targetVersion,
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    status: 'VERIFIED',
    reachability,
    architecturalImpact: impact.architecturalImpact,
    testPlan: plan,
    blastRadius: { nonTestFiles: ['pom.xml', 'FxRuleService.java'], netChangedLines: 22, sealedViolations: [] }
  });
  const summaryMd = fs.readFileSync(ev.summaryMdPath, 'utf8');
  const prMd = fs.readFileSync(ev.prDescriptionPath, 'utf8');
  assert.match(summaryMd, /Architectural Blast Radius.*Why/i);
  assert.match(summaryMd, /Execution Code Paths/i);
  assert.match(summaryMd, /Test Confidence Principles/i);
  assert.match(prMd, /Blast Radius & Code Paths/i);
  assert.match(prMd, /Why Reviewers Can Trust This Change/i);
});

test('Track E no-fix proposal & test plan explain wire-seam principles, code paths, and blast radius containment', () => {
  const dir = copyJavaExample();
  const repoMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
  const finding = {
    cveId: 'CVE-2014-3577',
    packageKey: 'commons-httpclient:commons-httpclient',
    installedVersion: '3.1',
    latestOverallVersion: '3.1',
    eol: true,
    importPrefixes: ['org.apache.commons.httpclient'],
    vulnerableSymbols: ['HttpClient', 'GetMethod'],
    recommendedAlternatives: ['java.net.http.HttpClient (JDK 11+ standard library)']
  };
  const reachability = {
    status: 'REACHABLE',
    evidence: [{ file: 'src/main/java/com/hkbank/remittance/service/LegacyRateFeedClient.java', line: 23 }]
  };

  const prop = generateNoFixProposal({ repoDir: dir, repoMap, finding, reachability });
  const propMd = fs.readFileSync(prop.markdownPath, 'utf8');
  assert.ok(prop.plan.architecturalImpact, 'remediation-plan.json must include architecturalImpact');
  assert.match(propMd, /Architectural Blast Radius/i);
  assert.match(propMd, /LegacyRateFeedClient\.java/);
  assert.match(propMd, /```mermaid/);
  assert.match(propMd, /Failure Mode & Effect Analysis/i);

  const plan = generateTestPlan({
    repoDir: dir,
    repoMap,
    ecosystem: 'java-maven',
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    finding
  });
  const planMd = fs.readFileSync(plan.planMdPath, 'utf8');
  assert.match(planMd, /Wire-Contract Seam/i);
  assert.match(planMd, /ClassNotFoundException|MODULE_NOT_FOUND/i);
  assert.match(planMd, /LegacyRateFeedClient\.java/);
});
