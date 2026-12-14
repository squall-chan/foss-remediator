import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { buildQuarantineRecoveryPlan, detectNexusQuarantine } from '../lib/nexus-quarantine.mjs';
import { evaluateBeforeTool } from '../lib/policy-engine.mjs';
import { initSession, PHASES, recordBaselineQuarantine, registerCve, TRACKS, transitionPhase } from '../lib/state-machine.mjs';
import {
  aggregateSavedPortfolio,
  loadAppResultManifests,
  retryFailedPortfolioApps,
  runParallelPortfolio
} from '../lib/portfolio-orchestrator.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const E2E_DIR = path.join(ROOT, 'examples', 'enterprise-portfolio-e2e');
const INTAKE_CSV = path.join(E2E_DIR, 'enterprise-intake.csv');

const FULL_REPO_MAP = {
  'https://github.hkbank.internal/payments/hk-remittance-service': path.join(ROOT, 'examples', 'java-springboot-remittance'),
  'https://github.hkbank.internal/fx/hk-fx-settlement-service': path.join(E2E_DIR, 'apps', 'java-fx-settlement-service'),
  'https://github.hkbank.internal/digital-channels/hk-remittance-portal': path.join(ROOT, 'examples', 'react-remittance-portal'),
  'https://github.hkbank.internal/wealth/hk-wealth-dashboard': path.join(E2E_DIR, 'apps', 'react-wealth-dashboard'),
  'https://github.hkbank.internal/treasury/hk-remittance-flask-api': path.join(ROOT, 'examples', 'python-flask-remittance'),
  'https://github.hkbank.internal/compliance/hk-kyc-screening-api': path.join(E2E_DIR, 'apps', 'python-kyc-screening-api')
};

const IQ_MAP = {
  'https://iq.hkbank.internal/ui/links/application/hk-fx-settlement-service/report/rpt-fx-02': path.join(
    E2E_DIR,
    'fixtures',
    'iq-java-fx.json'
  )
};

const CONFLUENCE_MAP = {
  'https://confluence.hkbank.internal/pages/viewpage.action?pageId=884422': path.join(
    E2E_DIR,
    'fixtures',
    'confluence-sdlc-sop.md'
  )
};

function collectMdFiles(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectMdFiles(full, acc);
    else if (entry.isFile() && entry.name.endsWith('.md')) acc.push(full);
  }
  return acc;
}

test('Nexus Firewall quarantine detector identifies Maven/npm/pip/Xray 403 blocks and preserves GR-002/GR-007/GR-008', () => {
  const mvnErr =
    '[ERROR] Failed to collect dependencies at org.apache.commons:commons-text:jar:1.9: Failed to read artifact descriptor: Return code is: 403, ReasonPhrase: Quarantined by Sonatype Nexus Firewall';
  const mvnQ = detectNexusQuarantine({ output: mvnErr, ecosystem: 'java-maven' });
  assert.equal(mvnQ.quarantined, true);
  assert.equal(mvnQ.vendor, 'sonatype-nexus-firewall');
  assert.ok(mvnQ.quarantinedArtifacts.includes('org.apache.commons:commons-text@1.9'));

  const npmQ = detectNexusQuarantine({
    output: 'npm ERR! code E403\nnpm ERR! 403 Forbidden - GET https://nexus.corp/repository/npm/-/lodash-4.17.20.tgz - Artifact quarantined by repository policy',
    ecosystem: 'node-npm'
  });
  assert.equal(npmQ.quarantined, true);
  assert.ok(npmQ.quarantinedArtifacts.includes('lodash@4.17.20'));

  const pipQ = detectNexusQuarantine({
    output: 'ERROR: HTTP error 403 while getting https://nexus.corp/pypi/Jinja2-3.1.2-py3-none-any.whl (blocked by JFrog Xray)',
    ecosystem: 'python-pip'
  });
  assert.equal(pipQ.quarantined, true);
  assert.equal(pipQ.vendor, 'jfrog-xray');
  assert.ok(pipQ.quarantinedArtifacts.includes('Jinja2@3.1.2'));

  // Verify GR-001/GR-002/GR-007/GR-008 enforcement when baseline is quarantined
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-quarantine-gr-'));
  fs.mkdirSync(path.join(tmpRepo, 'src', 'test'), { recursive: true });
  fs.writeFileSync(path.join(tmpRepo, 'pom.xml'), '<project></project>', 'utf8');
  fs.writeFileSync(path.join(tmpRepo, 'src', 'test', 'AppTest.java'), 'class AppTest {}', 'utf8');

  initSession(tmpRepo, { ecosystem: 'java-maven' });
  registerCve(tmpRepo, {
    cveId: 'CVE-2022-42889',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    targetVersion: '1.12.0',
    track: TRACKS.MINOR_OR_PATCH_UPGRADE
  });
  transitionPhase(tmpRepo, 'CVE-2022-42889', PHASES.TRIAGED);

  // Before recording quarantine, GR-001 blocks pom.xml edit
  const blockedBefore = evaluateBeforeTool({
    tool: 'edit',
    args: { filePath: path.join(tmpRepo, 'pom.xml'), newString: '<version>1.12.0</version>' },
    cwd: tmpRepo
  });
  assert.equal(blockedBefore.allow, false);
  assert.equal(blockedBefore.ruleId, 'GR-001');

  // Record quarantine with sealed existing test file -> Quick Win unblocks pom.xml while GR-002 STILL protects AppTest.java
  recordBaselineQuarantine(tmpRepo, 'CVE-2022-42889', {
    vendor: mvnQ.vendor,
    quarantinedArtifacts: mvnQ.quarantinedArtifacts,
    detail: mvnQ.rawExcerpt,
    sealedFiles: ['src/test/AppTest.java']
  });

  const allowedPom = evaluateBeforeTool({
    tool: 'edit',
    args: { filePath: path.join(tmpRepo, 'pom.xml'), newString: '<version>1.12.0</version>' },
    cwd: tmpRepo
  });
  assert.equal(allowedPom.allow, true);

  const blockedSealedTest = evaluateBeforeTool({
    tool: 'edit',
    args: { filePath: path.join(tmpRepo, 'src', 'test', 'AppTest.java'), newString: '// weakened' },
    cwd: tmpRepo
  });
  assert.equal(blockedSealedTest.allow, false);
  assert.equal(blockedSealedTest.ruleId, 'GR-002');

  // Track E quarantined library MUST STILL be blocked by GR-008
  registerCve(tmpRepo, {
    cveId: 'CVE-2014-3577',
    packageKey: 'commons-httpclient:commons-httpclient',
    installedVersion: '3.1',
    track: TRACKS.NO_FIX_REMEDIATION_PLAN
  });
  transitionPhase(tmpRepo, 'CVE-2014-3577', PHASES.TRIAGED);
  recordBaselineQuarantine(tmpRepo, 'CVE-2014-3577', {
    vendor: 'sonatype-nexus-firewall',
    quarantinedArtifacts: ['commons-httpclient:commons-httpclient@3.1'],
    detail: '403 Quarantined'
  });
  const blockedTrackE = evaluateBeforeTool({
    tool: 'edit',
    args: { filePath: path.join(tmpRepo, 'pom.xml'), newString: '<!-- remove -->' },
    cwd: tmpRepo
  });
  assert.equal(blockedTrackE.allow, false);
  assert.equal(blockedTrackE.ruleId, 'GR-008');

  const planE = buildQuarantineRecoveryPlan({
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    cveId: 'CVE-2014-3577',
    packageKey: 'commons-httpclient:commons-httpclient',
    installedVersion: '3.1',
    quarantineInfo: mvnQ
  });
  assert.equal(planE.autoUnblockAllowed, false);
  assert.equal(planE.strategy, 'QUARANTINE_ESCALATE_ARCHITECT_DECISION');
});

test('6-app polyglot E2E: parallel run with partial failure + Nexus quarantine + targeted retry + standalone aggregation + shared/unique CVE analytics', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-ent-e2e-'));
  const outDir = path.join(tmpDir, 'portfolio-out');
  const workRoot = path.join(tmpDir, 'workspaces');

  // Simulate partial failure: omit hk-kyc-screening-api from repoMap on Run 1 (cannot clone internal fake URL)
  const partialRepoMap = { ...FULL_REPO_MAP };
  delete partialRepoMap['https://github.hkbank.internal/compliance/hk-kyc-screening-api'];

  // Simulate Nexus Firewall quarantine blocking baseline build of hk-fx-settlement-service
  const baselineProbe = async ({ appName }) => {
    if (appName === 'hk-fx-settlement-service') {
      return {
        passed: false,
        output:
          '[ERROR] Failed to collect dependencies: org.apache.commons:commons-text:jar:1.9 and org.yaml:snakeyaml:jar:1.33 — HTTP 403 Forbidden: Quarantined by Sonatype Nexus Firewall'
      };
    }
    return { passed: true, output: 'OK' };
  };

  // Phase A: Parallel run across all 6 apps with skipAggregate: true (demonstrating decoupled execution & aggregation)
  const phaseA = await runParallelPortfolio({
    csvPath: INTAKE_CSV,
    repoMap: partialRepoMap,
    iqReportMap: IQ_MAP,
    confluenceMap: CONFLUENCE_MAP,
    baselineProbe,
    workRoot,
    outDir,
    concurrency: 4,
    runId: '2026-12-14-run1',
    referenceDate: '2026-12-14',
    skipAggregate: true
  });

  assert.equal(phaseA.aggregated, false);
  const manifestsAfterA = loadAppResultManifests(outDir);
  assert.equal(manifestsAfterA.length, 6);
  assert.equal(manifestsAfterA.filter((m) => m.status === 'COMPLETED').length, 5);
  assert.equal(manifestsAfterA.filter((m) => m.status === 'FAILED').length, 1);

  // Phase B: Separate standalone aggregation while 1 app is still FAILED
  const agg1 = aggregateSavedPortfolio({ outDir, runId: '2026-12-14-agg1' });
  assert.equal(agg1.metrics.totalApps, 6);
  assert.equal(agg1.metrics.succeededApps, 5);
  assert.equal(agg1.metrics.failedApps, 1);
  assert.equal(agg1.metrics.quarantinedTotal, 2); // commons-text:1.9 + snakeyaml:1.33 in hk-fx-settlement-service
  assert.equal(agg1.metrics.quarantinedUnblocked, 1); // commons-text:1.9 auto-unblocked via Track C Quick Win
  assert.equal(agg1.metrics.quarantinedStillBlocked, 1); // snakeyaml:1.33 Track D urgent build blocker

  const execMd1 = fs.readFileSync(agg1.outputs.executiveSummaryPath, 'utf8');
  assert.match(execMd1, /Partial Run Recovery Notice/);
  assert.match(execMd1, /hk-kyc-screening-api/);
  assert.match(execMd1, /Nexus Firewall Quarantine Impact/);

  // Phase C: Retry ONLY the failed app (hk-kyc-screening-api) with skipAggregate: true, then run separate aggregation!
  const retryRes = await retryFailedPortfolioApps({
    csvPath: INTAKE_CSV,
    outDir,
    workRoot,
    repoMap: FULL_REPO_MAP,
    iqReportMap: IQ_MAP,
    confluenceMap: CONFLUENCE_MAP,
    baselineProbe,
    concurrency: 4,
    runId: '2026-12-14-retry',
    referenceDate: '2026-12-14',
    skipAggregate: true
  });

  assert.deepEqual(retryRes.retriedApps, ['hk-kyc-screening-api']);

  // Phase D: Standalone aggregation after retry succeeds!
  const agg2 = aggregateSavedPortfolio({ outDir, runId: '2026-12-14-agg2' });
  assert.equal(agg2.metrics.totalApps, 6);
  assert.equal(agg2.metrics.succeededApps, 6);
  assert.equal(agg2.metrics.failedApps, 0);
  assert.equal(agg2.metrics.totalCves, 24);
  assert.equal(agg2.metrics.uniqueDistinctCves, 18);
  assert.equal(agg2.metrics.sharedCves.length, 6);
  assert.equal(agg2.metrics.uniqueOnlyCveCount, 12);
  assert.equal(agg2.outputs.historyCount, 2);

  // Verify context-sensitive reachability on the SAME shared CVEs across apps!
  const findCve = (appName, cveId) =>
    agg2.metrics.allCves.find((c) => c.appName === appName && c.cveId === cveId);

  assert.equal(findCve('hk-remittance-portal', 'CVE-2021-23337').track, TRACKS.OPENVEX_NOT_AFFECTED);
  assert.equal(findCve('hk-wealth-dashboard', 'CVE-2021-23337').track, TRACKS.MINOR_OR_PATCH_UPGRADE);
  assert.equal(findCve('hk-remittance-flask-api', 'CVE-2024-34064').track, TRACKS.OPENVEX_NOT_AFFECTED);
  assert.equal(findCve('hk-kyc-screening-api', 'CVE-2024-34064').track, TRACKS.MINOR_OR_PATCH_UPGRADE);
  assert.equal(findCve('hk-wealth-dashboard', 'CVE-2021-44906').track, TRACKS.DEAD_DEPENDENCY_REMOVAL);
  assert.equal(findCve('hk-kyc-screening-api', 'CVE-2023-30861').track, TRACKS.MINOR_OR_PATCH_UPGRADE);
  assert.equal(findCve('hk-fx-settlement-service', 'CVE-2020-36518').track, TRACKS.MINOR_OR_PATCH_UPGRADE);

  // Verify Nexus quarantine + Sonatype IQ + Confluence SDLC details in hk-fx-settlement-service reports
  const fxApp = agg2.metrics.apps.find((a) => a.appName === 'hk-fx-settlement-service');
  const fxReviewMd = fs.readFileSync(fxApp.reviewReportPath, 'utf8');
  assert.match(fxReviewMd, /Nexus Firewall Quarantine Notice/);
  assert.match(fxReviewMd, /## 5\. SDLC & Internal Confluence Alignment/);
  assert.match(fxReviewMd, /HK Bank FOSS Vulnerability SDLC Standard/);

  const fxDeepDive = fs.readFileSync(
    path.join(path.dirname(fxApp.reviewReportPath), 'CVE-2022-42889', 'DEEP_DIVE.md'),
    'utf8'
  );
  assert.match(fxDeepDive, /## Nexus Firewall Quarantine & Baseline Recovery/);
  assert.match(fxDeepDive, /QUARANTINE_UNBLOCK_QUICK_WIN/);
  assert.match(fxDeepDive, /## Sonatype IQ Intelligence/);

  // Verify Executive Summary sections & multi-run trend
  const execMd2 = fs.readFileSync(agg2.outputs.executiveSummaryPath, 'utf8');
  assert.match(execMd2, /### Shared Cross-Application CVEs \(Systemic Exposure\)/);
  assert.match(execMd2, /CVE-2022-42889/);
  assert.match(execMd2, /CVE-2021-23337/);
  assert.match(execMd2, /CVE-2024-34064/);
  assert.match(execMd2, /Run 1 \(2026-12-14-agg1\)/);
  assert.match(execMd2, /Run 2 \(2026-12-14-agg2\)/);
  assert.match(execMd2, /xychart-beta/);
  assert.ok(!/Partial Run Recovery Notice/.test(execMd2), 'Recovery notice must clear once all 6 apps succeed');

  // Validate strict GFM Markdown format across EVERY generated .md file in the 6-app E2E run
  const allMd = [
    ...collectMdFiles(outDir),
    ...agg2.metrics.apps.flatMap((a) => (a.repoDir ? collectMdFiles(path.join(a.repoDir, '.foss-remediator')) : []))
  ];
  assert.ok(allMd.length >= 30, `Expected >= 30 generated markdown files across 6 apps, got ${allMd.length}`);
  for (const file of allMd) {
    const text = fs.readFileSync(file, 'utf8');
    const check = validateMarkdownFormat(text);
    assert.equal(check.valid, true, `GFM lint failed for ${file}: ${check.errors.join('; ')}`);
    assert.ok(!/Principal Engineer/i.test(text), `Principal Engineer wording leaked in ${file}`);
  }
});

test('Built standalone Agent Skill CLI executes parallel --no-aggregate run and separate portfolio-aggregate across all 6 apps', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], {
    cwd: ROOT,
    encoding: 'utf8'
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-skill-e2e-'));
  const repoMapFile = path.join(tmpDir, 'repo-map.json');
  const iqMapFile = path.join(tmpDir, 'iq-map.json');
  const confMapFile = path.join(tmpDir, 'conf-map.json');
  const outDir = path.join(tmpDir, 'out');
  fs.writeFileSync(repoMapFile, JSON.stringify(FULL_REPO_MAP), 'utf8');
  fs.writeFileSync(iqMapFile, JSON.stringify(IQ_MAP), 'utf8');
  fs.writeFileSync(confMapFile, JSON.stringify(CONFLUENCE_MAP), 'utf8');

  const skillCli = path.join(ROOT, 'packages', 'foss-remediator-skill', 'scripts', 'cli.mjs');

  // Step 1: Trigger parallel runs via Agent Skill CLI without aggregating yet
  const runOut = JSON.parse(
    execFileSync(
      process.execPath,
      [
        skillCli,
        'portfolio-run',
        '--csv',
        INTAKE_CSV,
        '--repo-map',
        repoMapFile,
        '--iq-map',
        iqMapFile,
        '--confluence-map',
        confMapFile,
        '--out-dir',
        outDir,
        '--concurrency',
        '4',
        '--ref-date',
        '2026-12-14',
        '--no-aggregate'
      ],
      { encoding: 'utf8' }
    )
  );
  assert.equal(runOut.aggregated, false);
  assert.equal(runOut.apps.length, 6);
  assert.equal(runOut.apps.every((a) => a.status === 'COMPLETED'), true);

  // Step 2: Run standalone aggregation separately via Agent Skill CLI
  const aggOut = JSON.parse(
    execFileSync(
      process.execPath,
      [skillCli, 'portfolio-aggregate', '--out-dir', outDir, '--run-id', 'skill-standalone-agg'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(aggOut.totalApps, 6);
  assert.equal(aggOut.succeededApps, 6);
  assert.equal(aggOut.totalCves, 24);
  assert.equal(aggOut.sharedCvesCount, 6);
  assert.ok(fs.existsSync(aggOut.outputs.executiveSummaryPath));
});
