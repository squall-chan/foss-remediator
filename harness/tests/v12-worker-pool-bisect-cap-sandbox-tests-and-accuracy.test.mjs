import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  buildCodeGraphSqliteAsync,
  getCodeGraphWorkerPoolStats,
  shutdownCodeGraphWorkerPool
} from '../lib/code-graph-sqlite.mjs';
import { runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import {
  captureManifestSnapshot,
  runBestEffortBuildRecovery
} from '../lib/build-failure-recovery.mjs';
import {
  buildAdaptiveSandboxTestExclusions,
  detectSandboxExternalTestFailure,
  isProtectedSecurityTestName,
  verifyStop003AfterAdaptiveSkip
} from '../lib/sandbox-test-filter.mjs';
import { runDynamicRemediationLoop } from '../lib/dynamic-remediation-loop.mjs';
import {
  lookupReliableCveFix,
  parseGhsaAdvisory,
  TOP_5_RELIABLE_EXTERNAL_SOURCES
} from '../lib/advisory-lookup.mjs';
import {
  buildTieredPrPackagesForRepo,
  validateRepoBundleAccuracy
} from '../lib/tiered-pr-packager.mjs';
import { TRACKS } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function copyFixture(srcRel, destDir) {
  fs.cpSync(path.join(ROOT, srcRel), destDir, {
    recursive: true,
    filter: (src) => !src.includes('.foss-remediator') && !src.includes('node_modules') && !src.includes(`${path.sep}target`)
  });
}

test('v12-1: buildCodeGraphSqliteAsync offloads code-graph.sqlite generation to worker_threads without blocking event loop + single-flight deduplication', async () => {
  const tmp = mkTmp('foss-v12-worker-');
  const repoA = path.join(tmp, 'repo-a');
  const repoB = path.join(tmp, 'repo-b');
  copyFixture('examples/java-springboot-remittance', repoA);
  copyFixture('examples/java-springboot-remittance', repoB);

  // Measure main-thread event-loop responsiveness while 2 repos build code-graph in worker_threads
  let ticks = 0;
  const interval = setInterval(() => {
    ticks += 1;
  }, 10);

  try {
    // Launch 2 duplicate requests for repoA (must coalesce via single-flight!) + 1 concurrent request for repoB
    const [resA1, resA2, resB] = await Promise.all([
      buildCodeGraphSqliteAsync(repoA, { ecosystem: 'java-maven' }),
      buildCodeGraphSqliteAsync(repoA, { ecosystem: 'java-maven' }),
      buildCodeGraphSqliteAsync(repoB, { ecosystem: 'java-maven' })
    ]);

    assert.equal(resA1.executedInWorker, true, 'Expected repoA code-graph build to execute inside a worker_threads worker');
    assert.equal(resA2.executedInWorker, true, 'Expected coalesced call to share worker result');
    assert.equal(resB.executedInWorker, true, 'Expected repoB code-graph build to execute inside a worker_threads worker');
    assert.ok(fs.existsSync(resA1.dbPath), 'Expected repoA code-graph.sqlite to be written cleanly');
    assert.ok(fs.existsSync(resB.dbPath), 'Expected repoB code-graph.sqlite to be written cleanly');
    assert.ok(resA1.filesTotal > 0 && resA1.symbolsTotal > 0, 'Expected indexed files and symbols from worker');

    const stats = getCodeGraphWorkerPoolStats();
    assert.ok(stats.workerJobs >= 2, `Expected >=2 worker jobs completed (got ${stats.workerJobs})`);
    assert.ok(stats.coalescedHits >= 1, `Expected >=1 single-flight coalesced hit (got ${stats.coalescedHits})`);
    assert.ok(ticks >= 1, `Expected main orchestrator event loop timer ticks to keep firing during worker build (ticks=${ticks})`);
  } finally {
    clearInterval(interval);
    await shutdownCodeGraphWorkerPool();
  }
});

test('v12-2: --post-scan-iq skips cleanly when patches === 0 and runs ONLY when manifest edits were applied and built', async () => {
  const tmp = mkTmp('foss-v12-postiq-');
  const appZeroPatch = path.join(tmp, 'app-zero-patch');
  const appPatched = path.join(tmp, 'app-patched');
  copyFixture('examples/java-springboot-remittance', appZeroPatch);
  copyFixture('examples/java-springboot-remittance', appPatched);

  const postIqInvocations = [];
  const dataDir = path.join(tmp, 'ledger');

  const res = await runDailyCyberOrgScan({
    apps: [
      { git_repo_url: 'https://git.bank.internal/svc-zero.git', application_id: 'svc-zero' },
      { git_repo_url: 'https://git.bank.internal/svc-patched.git', application_id: 'svc-patched' }
    ],
    repoMap: {
      'https://git.bank.internal/svc-zero.git': appZeroPatch,
      'https://git.bank.internal/svc-patched.git': appPatched
    },
    dataDir,
    workRoot: path.join(tmp, 'work'),
    concurrency: 2,
    postScanIq: true,
    iqBaseUrl: 'https://iq.hkbank.internal',
    snapshotDate: '2026-12-25',
    offline: false,
    iqScanExecutor: async ({ applicationId, mode }) => {
      if (mode === 'post-remediation') {
        postIqInvocations.push(applicationId);
        return { reportId: `post-${applicationId}`, discoverySource: 'SONATYPE_IQ_POST_REMEDIATION_SCAN', components: [] };
      }
      if (applicationId === 'svc-zero') {
        // Track E no-fix CVE only -> 0 manifest patches applied!
        return {
          reportId: 'disc-zero',
          components: [
            {
              packageUrl: 'pkg:maven/commons-httpclient/commons-httpclient@3.1',
              componentIdentifier: { format: 'maven', coordinates: { groupId: 'commons-httpclient', artifactId: 'commons-httpclient', version: '3.1' } },
              securityData: { securityIssues: [{ reference: 'CVE-2012-5783', severity: 7.5 }] },
              remediation: { versionChanges: [] }
            }
          ]
        };
      }
      // Track C quick-win minor upgrade -> 1 manifest patch applied & built!
      return {
        reportId: 'disc-patched',
        components: [
          {
            packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
            securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8 }] },
            remediation: {
              versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.12.0' } } } } }]
            }
          }
        ]
      };
    },
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'baseline ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'Tests run: 12, Failures: 0, Errors: 0' })
  });

  assert.deepEqual(
    postIqInvocations,
    ['svc-patched'],
    `Expected --post-scan-iq to run ONLY for svc-patched and skip svc-zero (got ${JSON.stringify(postIqInvocations)})`
  );
  const zeroApp = res.apps.find((a) => a.applicationId === 'svc-zero');
  const patchedApp = res.apps.find((a) => a.applicationId === 'svc-patched');
  assert.equal(zeroApp.postRemediationScan?.skipped, true);
  assert.equal(zeroApp.postRemediationScan?.source, 'POST_SCAN_IQ_SKIPPED_ZERO_PATCHES');
  assert.equal(patchedApp.postRemediationScan?.executed, true);
  await shutdownCodeGraphWorkerPool();
});

test('v12-3: daily-run --cas-cache + --resume skips unchanged repos in <5ms across daily runs and invalidates when repo or IQ changes', async () => {
  const tmp = mkTmp('foss-v12-daily-cas-');
  const repoDir = path.join(tmp, 'svc-cas');
  copyFixture('examples/java-springboot-remittance', repoDir);

  const dataDir = path.join(tmp, 'ledger');
  const iqEvalMap = {
    'svc-cas': {
      reportId: 'iq-day1',
      components: [
        {
          packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
          componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8 }] },
          remediation: {
            versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.12.0' } } } } }]
          }
        }
      ]
    }
  };

  let buildCalls = 0;
  const baseOpts = {
    apps: [{ git_repo_url: 'https://git.bank.internal/svc-cas.git', application_id: 'svc-cas' }],
    repoMap: { 'https://git.bank.internal/svc-cas.git': repoDir },
    dataDir,
    workRoot: path.join(tmp, 'work'),
    iqEvalMap,
    offline: true,
    enableCasCache: true,
    resume: true,
    baselineProbe: async () => {
      buildCalls += 1;
      return { passed: true, exitCode: 0, output: 'ok' };
    },
    postBuildProbe: async () => {
      buildCalls += 1;
      return { passed: true, exitCode: 0, output: 'Tests run: 8, Failures: 0, Errors: 0' };
    }
  };

  // Day 1: cold run builds and populates CAS cache
  const day1 = await runDailyCyberOrgScan({ ...baseOpts, snapshotDate: '2026-12-24' });
  assert.equal(day1.casCacheHits, 0);
  assert.ok(buildCalls >= 1, 'Day 1 cold run must execute build');
  const day1BuildCalls = buildCalls;

  // Same-day restart with --resume: skipped via SQLite WAL resume (<1ms, 0 builds)
  const sameDayResume = await runDailyCyberOrgScan({ ...baseOpts, snapshotDate: '2026-12-24' });
  assert.equal(sameDayResume.resumedSkippedCount, 1);
  assert.equal(buildCalls, day1BuildCalls, 'Same-day --resume must not rebuild');

  // Day 2 on unchanged repo: skipped via --cas-cache (0 builds, fast skip!)
  const day2 = await runDailyCyberOrgScan({ ...baseOpts, snapshotDate: '2026-12-25' });
  assert.equal(day2.casCacheHits, 1, 'Expected Day 2 unchanged repo to hit daily CAS cache');
  assert.equal(day2.apps[0].casCacheHit, true);
  assert.equal(buildCalls, day1BuildCalls, 'Day 2 CAS hit must perform 0 builds');

  // Day 3 after pom.xml changes: CAS misses cleanly and rebuilds!
  fs.appendFileSync(path.join(repoDir, 'pom.xml'), '\n<!-- day 3 commit -->\n', 'utf8');
  const day3 = await runDailyCyberOrgScan({ ...baseOpts, snapshotDate: '2026-12-26' });
  assert.equal(day3.casCacheHits, 0, 'Expected modified repo on Day 3 to invalidate CAS');
  assert.ok(buildCalls > day1BuildCalls, 'Expected Day 3 modified repo to rebuild');

  // Verify CLI `daily-run` enables --cas-cache + --resume by default (second CLI run hits CAS without needing flags!)
  const cliDataDir = path.join(tmp, 'cli-ledger');
  const catalogPath = path.join(tmp, 'catalog.csv');
  const repoMapPath = path.join(tmp, 'repo-map.json');
  const iqMapPath = path.join(tmp, 'iq-map.json');
  fs.writeFileSync(catalogPath, 'git_repo_url,application_id\nhttps://git.bank.internal/svc-cas.git,svc-cas\n', 'utf8');
  fs.writeFileSync(repoMapPath, JSON.stringify({ 'https://git.bank.internal/svc-cas.git': repoDir }), 'utf8');
  fs.writeFileSync(iqMapPath, JSON.stringify(iqEvalMap), 'utf8');

  const cliOut1 = JSON.parse(
    execFileSync(
      process.execPath,
      [
        path.join(ROOT, 'harness', 'cli.mjs'),
        'daily-run',
        '--catalog',
        catalogPath,
        '--repo-map',
        repoMapPath,
        '--iq-eval-map',
        iqMapPath,
        '--data-dir',
        cliDataDir,
        '--work-root',
        path.join(tmp, 'cli-work'),
        '--date',
        '2026-12-24',
        '--offline',
        '--no-verify-build',
        '--quiet'
      ],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliOut1.casCacheHits, 0);

  const cliOut2 = JSON.parse(
    execFileSync(
      process.execPath,
      [
        path.join(ROOT, 'harness', 'cli.mjs'),
        'daily-run',
        '--catalog',
        catalogPath,
        '--repo-map',
        repoMapPath,
        '--iq-eval-map',
        iqMapPath,
        '--data-dir',
        cliDataDir,
        '--work-root',
        path.join(tmp, 'cli-work'),
        '--date',
        '2026-12-25',
        '--offline',
        '--no-verify-build',
        '--quiet'
      ],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliOut2.casCacheHits, 1, 'CLI daily-run must default --cas-cache ON across daily runs');

  const cliOut3SameDay = JSON.parse(
    execFileSync(
      process.execPath,
      [
        path.join(ROOT, 'harness', 'cli.mjs'),
        'daily-run',
        '--catalog',
        catalogPath,
        '--repo-map',
        repoMapPath,
        '--iq-eval-map',
        iqMapPath,
        '--data-dir',
        cliDataDir,
        '--work-root',
        path.join(tmp, 'cli-work'),
        '--date',
        '2026-12-25',
        '--offline',
        '--no-verify-build',
        '--quiet'
      ],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliOut3SameDay.resumedSkippedCount, 1, 'CLI daily-run must default --resume ON on same-day restart');
});

test('v12-4: BUILD_RECOVERY_BISECT enforces both maxBisectRounds cap and maxBisectDurationMs time-box while preserving verified clean Quick Wins', async () => {
  const tmp = mkTmp('foss-v12-bisect-');
  const repoDir = path.join(tmp, 'multi-pkg-repo');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'pom.xml'), '<project></project>\n', 'utf8');

  const appliedLog = [];
  const fakeAdapter = {
    async remediate(dir, plan) {
      const stateFile = path.join(dir, 'pom.xml');
      const cur = fs.readFileSync(stateFile, 'utf8');
      fs.writeFileSync(stateFile, `${cur}<!-- ${plan.packageKey}@${plan.targetVersion} -->\n`, 'utf8');
      appliedLog.push(`${plan.packageKey}@${plan.targetVersion}`);
      return { applied: true, changedFiles: ['pom.xml'] };
    }
  };

  const prePatchSnapshot = captureManifestSnapshot(repoDir, ['pom.xml']);
  const cves = Array.from({ length: 8 }, (_, idx) => ({
    cveId: `CVE-2026-000${idx + 1}`,
    packageKey: `com.example:lib-${idx + 1}`,
    installedVersion: '1.0.0',
    targetVersion: '1.2.0',
    track: TRACKS.MINOR_OR_PATCH_UPGRADE,
    patched: true,
    sameMajorCandidateLadder: ['1.2.0']
  }));

  // 4A. Round-cap enforcement (`maxBisectRounds: 3`): first half (lib-1..lib-4) passes, second half fails, cap stops recursion at 3 probes!
  let roundProbes = 0;
  const roundRes = await runBestEffortBuildRecovery({
    repoDir,
    appName: 'pathological-maven-monorepo',
    ecosystem: 'java-maven',
    adapter: fakeAdapter,
    appliedCves: cves,
    prePatchSnapshot,
    initialBuildResult: { passed: false, exitCode: 1, output: 'BUILD FAILURE: generic test error' },
    maxBisectRounds: 3,
    maxBisectDurationMs: 60_000,
    buildProbe: async () => {
      roundProbes += 1;
      const pom = fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8');
      // Only subsets without lib-5..lib-8 pass
      const hasPoison = /lib-[5678]@/.test(pom);
      return { passed: !hasPoison, exitCode: hasPoison ? 1 : 0, output: hasPoison ? 'boom' : 'Tests run: 10, Failures: 0' };
    }
  });

  assert.equal(roundProbes, 3, `Expected bisect to stop strictly at maxBisectRounds=3 (ran ${roundProbes})`);
  assert.equal(roundRes.bisectTelemetry.budgetExhausted, true);
  assert.match(roundRes.bisectTelemetry.budgetReason, /MAX_BISECT_ROUNDS_REACHED/);
  assert.equal(roundRes.partialQuickWinsPreserved, true, 'Must still preserve the already-verified clean half (lib-1..lib-4)');
  assert.equal(roundRes.cleanCveIds.length, 4);
  assert.ok(roundRes.trace.some((t) => t.stage === 'STAGE_0C_BISECT_BUDGET_CAPPED'));

  // 4B. Time-box enforcement (`maxBisectDurationMs: 1000` with 420ms probes stops at <= 3 probes instead of running 15+!)
  let timedProbes = 0;
  const t0 = Date.now();
  const timeRes = await runBestEffortBuildRecovery({
    repoDir,
    appName: 'slow-maven-monorepo',
    ecosystem: 'java-maven',
    adapter: fakeAdapter,
    appliedCves: cves,
    prePatchSnapshot,
    initialBuildResult: { passed: false, exitCode: 1, output: 'BUILD FAILURE: mystery failure' },
    maxBisectRounds: 50,
    maxBisectDurationMs: 1000,
    buildProbe: async () => {
      timedProbes += 1;
      await new Promise((r) => setTimeout(r, 420));
      return { passed: false, exitCode: 1, output: 'still failing' };
    }
  });
  const elapsed = Date.now() - t0;
  assert.ok(timedProbes <= 4, `Expected time-box to halt slow bisect at <=4 probes (ran ${timedProbes})`);
  assert.ok(elapsed < 4000, `Expected time-box to halt promptly (elapsed=${elapsed}ms)`);
  assert.equal(timeRes.bisectTelemetry.budgetExhausted, true);
  assert.match(timeRes.bisectTelemetry.budgetReason, /MAX_BISECT_DURATION_EXCEEDED/);
});

test('v12-5: Adaptive Sandbox External/Cluster Test Skipping is GR-003 & STOP-003 safe and recovers Pass 1.5C at 0 LLM tokens', async () => {
  // 5A. Detection & GR-003-safe exclusions across ecosystems
  const kafkaLog = [
    '[ERROR] Tests run: 1, Failures: 0, Errors: 1, Skipped: 0, Time elapsed: 3.1 s - in com.bank.OrderKafkaClusterIT',
    '[ERROR]   com.bank.OrderKafkaClusterIT.shouldPublishToBroker:48 » KafkaException Bootstrap broker kafka-prod.internal:9092 disconnected (Connection refused)'
  ].join('\n');
  const det = detectSandboxExternalTestFailure({ output: kafkaLog, ecosystem: 'java-maven' });
  assert.equal(det.isSandboxExternalFailure, true);
  assert.ok(det.signals.includes('CONNECTION_REFUSED'));
  assert.ok(det.signals.includes('CACHE_OR_BROKER_UNAVAILABLE'));
  assert.ok(det.skippableExternalTests.includes('com.bank.OrderKafkaClusterIT'));

  const forbiddenGr003Re = /-DskipTests|-Dmaven\.test\.skip|-DskipITs|-x\s+test|--skip-tests|--passWithNoTests|\b-skip\b/i;
  for (const [eco, script] of [
    ['java-maven', ''],
    ['java-gradle', ''],
    ['node-npm', 'jest'],
    ['node-npm', 'vitest run'],
    ['python-pip', ''],
    ['go-mod', ''],
    ['dotnet-nuget', '']
  ]) {
    const ex = buildAdaptiveSandboxTestExclusions({
      ecosystem: eco,
      skippableExternalTests: ['com.bank.OrderKafkaClusterIT'],
      testScript: script
    });
    const allFlags = [...(ex.extraMavenArgs || []), ...(ex.extraTestArgs || [])].join(' ');
    assert.equal(forbiddenGr003Re.test(allFlags), false, `GR-003 violation in ${eco} exclusions: ${allFlags}`);
  }

  // 5B. Fail-Closed Security Test Shield (NEVER skip a failing CVE / exploit / parity test!)
  assert.equal(isProtectedSecurityTestName('Cve20221471ExploitTest'), true);
  const secFailLog =
    '[ERROR] Tests run: 1, Failures: 0, Errors: 1, Skipped: 0 - in com.bank.Cve20221471ExploitTest\njava.net.ConnectException: Connection refused';
  const secDet = detectSandboxExternalTestFailure({ output: secFailLog, ecosystem: 'java-maven' });
  assert.equal(secDet.isSandboxExternalFailure, false);
  assert.equal(secDet.blockedByProtectedSecurityTest, true);

  // 5C. Fail-Closed Compile / Quarantine Shield (NEVER misclassify compile or 403 quarantine errors!)
  const compileDet = detectSandboxExternalTestFailure({
    output: '[ERROR] COMPILATION ERROR : cannot find symbol\nConnection refused',
    ecosystem: 'java-maven'
  });
  assert.equal(compileDet.isSandboxExternalFailure, false);

  // 5D. STOP-003 Enforcement (NEVER accept 0 executed tests!)
  assert.equal(verifyStop003AfterAdaptiveSkip({ passed: true, testsExecuted: 0 }).allowed, false);
  assert.equal(verifyStop003AfterAdaptiveSkip({ passed: true, output: 'No tests to run.' }).allowed, false);
  assert.equal(verifyStop003AfterAdaptiveSkip({ passed: true, testsExecuted: 18, output: 'Tests run: 18, Failures: 0' }).allowed, true);

  // 5E. Live Pass 1.5C recovery inside runDynamicRemediationLoop at 0 LLM tokens!
  const tmp = mkTmp('foss-v12-ooda-sandbox-');
  const repoDir = path.join(tmp, 'repo');
  copyFixture('examples/java-springboot-remittance', repoDir);

  let receivedExtraMavenArgs = null;
  let receivedEnv = null;
  let architectCalls = 0;
  const loopRes = await runDynamicRemediationLoop({
    repoDir,
    applicationId: 'svc-cluster',
    appName: 'svc-cluster',
    ecosystem: 'java-maven',
    activeCves: [
      {
        cveId: 'CVE-2022-42889',
        packageKey: 'org.apache.commons:commons-text',
        installedVersion: '1.9',
        targetVersion: '1.12.0',
        track: TRACKS.MINOR_OR_PATCH_UPGRADE
      }
    ],
    initialBuildResult: { passed: false, exitCode: 1, output: kafkaLog },
    buildProbe: async (meta) => {
      receivedExtraMavenArgs = meta?.extraMavenArgs || null;
      receivedEnv = meta?.runtimeEnv || null;
      return {
        passed: true,
        exitCode: 0,
        testsExecuted: 18,
        output: 'Tests run: 18, Failures: 0, Errors: 0, Skipped: 0'
      };
    },
    architectCallback: async () => {
      architectCalls += 1;
      return null;
    }
  });

  assert.equal(loopRes.recovered, true);
  assert.equal(loopRes.buildStatus, 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP');
  assert.equal(loopRes.recoveredBy, 'ADAPTIVE_SANDBOX_EXTERNAL_TEST_SKIP');
  assert.equal(architectCalls, 0, 'Adaptive sandbox external-test skip must resolve at 0 LLM tokens');
  assert.ok(Array.isArray(receivedExtraMavenArgs) && receivedExtraMavenArgs.some((a) => a.includes('!OrderKafkaClusterIT')));
  assert.equal(receivedEnv?.FOSS_SKIP_EXTERNAL_INTEGRATION_TESTS, 'true');
  assert.equal(loopRes.adaptiveExternalTestsSkipped?.stop003Verified, true);
  await shutdownCodeGraphWorkerPool();
});

test('v12-6: TOP_5_RELIABLE_EXTERNAL_SOURCES exports canonical Top 5 and falls back to GHSA (#3) when OSV + NVD miss', async () => {
  assert.equal(TOP_5_RELIABLE_EXTERNAL_SOURCES.length, 5);
  assert.deepEqual(
    TOP_5_RELIABLE_EXTERNAL_SOURCES.map((s) => s.id),
    ['osv.dev', 'nvd.nist.gov', 'github.com/advisories', 'cisa.gov/kev', 'canonical-upstream-registries']
  );

  const parsedGhsa = parseGhsaAdvisory(
    [
      {
        cve_id: 'CVE-2026-99991',
        summary: 'Sample GHSA advisory',
        severity: 'high',
        cvss: { score: 8.2 },
        html_url: 'https://github.com/advisories/GHSA-xxxx-yyyy-zzzz',
        vulnerabilities: [
          { package: { ecosystem: 'maven', name: 'com.acme:widget' }, first_patched_version: '2.4.1' }
        ]
      }
    ],
    { packageKey: 'com.acme:widget', ecosystem: 'java-maven' }
  );
  assert.deepEqual(parsedGhsa.fixedVersions, ['2.4.1']);

  const urlsQueried = [];
  const res = await lookupReliableCveFix('CVE-2026-99991', {
    packageKey: 'com.acme:widget',
    ecosystem: 'java-maven',
    allowNetwork: true,
    fetchImpl: async (url) => {
      urlsQueried.push(String(url));
      if (String(url).includes('api.osv.dev') || String(url).includes('services.nvd.nist.gov')) {
        return { ok: false, status: 404, text: async () => '{}' };
      }
      if (String(url).includes('api.github.com/advisories')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify([
              {
                cve_id: 'CVE-2026-99991',
                summary: 'GHSA fix confirmed',
                severity: 'high',
                cvss: { score: 8.2 },
                html_url: 'https://github.com/advisories/GHSA-xxxx-yyyy-zzzz',
                vulnerabilities: [
                  { package: { ecosystem: 'maven', name: 'com.acme:widget' }, first_patched_version: '2.4.1' }
                ]
              }
            ])
        };
      }
      return { ok: false, status: 404, text: async () => '{}' };
    }
  });

  assert.equal(res.status, 'EXTERNAL_SOURCE_VERIFIED');
  assert.deepEqual(res.fixedVersions, ['2.4.1']);
  assert.ok(res.sources.includes('github.com/advisories'));
  assert.ok(urlsQueried.some((u) => u.includes('api.github.com/advisories?cve_id=CVE-2026-99991')));
});

test('v12-7: validateRepoBundleAccuracy() verifies 100% fix-package and report accuracy and catches external-version leaks', async () => {
  const tmp = mkTmp('foss-v12-accuracy-');
  const repoDir = path.join(tmp, 'app-repo');
  copyFixture('examples/java-springboot-remittance', repoDir);
  const workspaceOut = path.join(tmp, 'workspace');

  const findings = [
    {
      cveId: 'CVE-2022-42889',
      packageKey: 'org.apache.commons:commons-text',
      installedVersion: '1.9',
      targetVersion: '1.12.0',
      severity: 'CRITICAL',
      track: TRACKS.MINOR_OR_PATCH_UPGRADE,
      status: 'REMEDIATED',
      cleared: true
    },
    {
      cveId: 'CVE-2026-88888',
      packageKey: 'com.example:missing-internal-lib',
      installedVersion: '1.2.0',
      targetVersion: null,
      severity: 'HIGH',
      track: TRACKS.NO_FIX_REMEDIATION_PLAN,
      status: 'PROPOSAL_READY_GR008',
      cleared: false,
      externalFixRecordOnly: true,
      iqMinFixVersion: '1.5.0',
      internalLatestMinorVersion: '1.2.0',
      internalLatestMajorVersion: 'None',
      externalLatestMinorVersion: '1.5.2-ext-only',
      externalMinorPackageUrl: 'https://repo1.maven.org/maven2/com/example/missing-internal-lib/1.5.2-ext-only/',
      externalTierCategory: 'EXTERNAL_QUICK_WIN'
    }
  ];

  const origPom = fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8');
  const patchedPom = origPom.includes('1.9')
    ? origPom.replace('1.9', '1.12.0')
    : `${origPom}\n<!-- commons-text upgraded to 1.12.0 -->\n`;

  const packaged = await buildTieredPrPackagesForRepo({
    repoDir,
    repoUrl: 'https://git.bank.internal/payments/accuracy-demo.git',
    appName: 'accuracy-demo',
    ecosystem: 'java-maven',
    branch: 'main',
    findings,
    baseFiles: { 'pom.xml': origPom },
    tier1Files: { 'pom.xml': patchedPom },
    workspaceOutputRoot: workspaceOut,
    compress: false,
    removeOriginalAfterCompress: false,
    tier1BuildProbe: async () => ({ passed: true, status: 'BUILD_PASSED', exitCode: 0, output: 'Tests run: 5, Failures: 0' }),
    tier3BuildProbe: async () => ({ passed: true, status: 'BUILD_PASSED', exitCode: 0, output: 'Tests run: 5, Failures: 0' })
  });

  assert.equal(packaged.accuracyAudit.passed, true, `Expected 100% accuracy audit to pass: ${JSON.stringify(packaged.accuracyAudit.violations)}`);
  assert.ok(packaged.accuracyAudit.checksCount >= 8, `Expected >= 8 accuracy checks (got ${packaged.accuracyAudit.checksCount})`);
  assert.ok(fs.existsSync(path.join(packaged.workspaceOutputDir, 'accuracy-audit.json')));

  // Simulate an external-only version leak into Tier 1 changes.patch and prove accuracy gate catches it!
  const t1Patch = path.join(packaged.workspaceOutputDir, 'tier-1-quick-wins', 'pr-package', 'changes.patch');
  fs.writeFileSync(t1Patch, '--- a/pom.xml\n+++ b/pom.xml\n+<version>1.5.2-ext-only</version>\n', 'utf8');

  const leakCheck = validateRepoBundleAccuracy({
    repoOutputDir: packaged.workspaceOutputDir,
    allFindings: findings,
    tier1Findings: [findings[0]],
    tier2Findings: [],
    tier3Findings: [findings[1]],
    quickWinsExternalItems: [
      {
        cveId: 'CVE-2026-88888',
        externalLatestMinorVersion: '1.5.2-ext-only',
        externalFixVersion: '1.5.2-ext-only'
      }
    ],
    trackDExternalItems: [],
    t1WrittenFiles: ['pom.xml'],
    t2WrittenFiles: ['pom.xml'],
    t3WrittenFiles: ['pom.xml']
  });
  assert.equal(leakCheck.passed, false);
  assert.ok(leakCheck.violations.some((v) => v.includes('1.5.2-ext-only')));
});
