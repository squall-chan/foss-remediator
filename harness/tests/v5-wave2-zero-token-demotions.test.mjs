import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import * as javaMavenAdapter from '../../adapters/java-maven/adapter.mjs';
import * as nodeNpmAdapter from '../../adapters/node-npm/adapter.mjs';
import * as pythonPipAdapter from '../../adapters/python-pip/adapter.mjs';
import { seedSchedulerFromGraph } from '../core/intelligence/graph-advisor.mjs';
import { compactToolOutput, stripAnsi } from '../lib/aci-logger.mjs';
import { lookupReliableCveFixesBatch } from '../lib/advisory-lookup.mjs';
import { runBestEffortBuildRecovery } from '../lib/build-failure-recovery.mjs';
import { buildCodeGraphSqlite, queryMethodParamContext } from '../lib/code-graph-sqlite.mjs';
import { createGenericAdapter } from '../lib/generic-adapter.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import {
  evaluateChildSubsumption,
  findStaleOverridesAfterParentUpgrade,
  parsePomHierarchy,
  resolveManagedVersionsFromLocalPom
} from '../lib/maven-bom-resolver.mjs';
import { queryNexusAvailableVersions } from '../lib/nexus-registry.mjs';
import {
  ackWakeQueueEvents,
  clusterWakeEvents,
  emitWakeUpEvent,
  flushCoalescedHttpWakes,
  formatCoalescedWakePrompt,
  readPendingWakeQueue
} from '../lib/opencode-v1-wakeup.mjs';
import { buildPortfolioExecutionPlan } from '../lib/portfolio-scheduler.mjs';
import { FAILURE_PATTERNS } from '../lib/resilience.mjs';
import { compareVersions, fetchEolLifecycleAsync, parseVersion } from '../lib/sca-normalizer.mjs';
import {
  SchedulerControlPlane,
  createSchedulerWatchdog
} from '../lib/scheduler-watchdog.mjs';
import {
  PHASES,
  TRACKS,
  initSession,
  registerCve,
  transitionPhase
} from '../lib/state-machine.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('w2-1: Clustered wake-ups collapse sibling storm wakes, coalesce HTTP pushes, read SQLite queue, and compact cursor >500 without replay', async () => {
  const dir = mkTmp('foss-w2-wake-');
  const dbPath = path.join(dir, 'ledger.sqlite');
  const wakeDir = path.join(dir, 'wake-bus');
  const ledger = openCyberLedger(null, { dbPath });
  try {
    // 1. Clustering 12 sibling failures with same signature -> 1 cluster digest + overflow table for >5 clusters
    const events = [];
    for (let i = 1; i <= 12; i++) {
      events.push({
        eventId: `ev-sib-${i}`,
        eventType: 'DLQ_POISON_PILL_IMMEDIATE',
        priority: 'HIGH',
        applicationId: `app-sib-${i}`,
        failurePattern: 'POISON_PILL_DETERMINISTIC',
        errorSignatureId: 'bf-shared403',
        ecosystem: 'java-maven',
        parentBom: 'com.hkbank:corp-parent',
        summary: '403 quarantine on snakeyaml 2.2'
      });
    }
    for (let j = 1; j <= 6; j++) {
      events.push({
        eventId: `ev-uniq-${j}`,
        eventType: 'DLQ_RETRY_EXHAUSTED',
        priority: 'NORMAL',
        applicationId: `app-uniq-${j}`,
        failurePattern: `UNIQUE_PAT_${j}`,
        errorSignatureId: `bf-uniq-${j}`,
        ecosystem: 'python-pip',
        summary: `Unique failure ${j}`
      });
    }
    const clusters = clusterWakeEvents(events);
    assert.equal(clusters.length, 7, '12 identical siblings + 6 unique errors = 7 clusters');
    assert.equal(clusters[0].events.length, 12);
    const prompt = formatCoalescedWakePrompt(events, { maxDetailedClusters: 5 });
    assert.match(prompt, /clusters=7/);
    assert.match(prompt, /Cluster Deduplication: 12 sibling failure/);
    assert.match(prompt, /Additional Clustered Items \(2 cluster\(s\)/);

    // 2. Coalesced HTTP push collapses 5 simultaneous emissions into ONE HTTP POST!
    let httpPosts = 0;
    let lastPostedText = '';
    const mockFetch = async (url, init) => {
      if (String(url).includes('/prompt_async')) {
        httpPosts += 1;
        lastPostedText = JSON.parse(init.body).parts[0].text;
        return { ok: true, status: 204, text: async () => '' };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify([{ id: 'sess-1' }]) };
    };

    const promises = [];
    for (let i = 1; i <= 5; i++) {
      promises.push(
        emitWakeUpEvent({
          wakeDir,
          ledger,
          eventType: 'DLQ_POISON_PILL_IMMEDIATE',
          priority: 'HIGH',
          applicationId: `svc-storm-${i}`,
          failurePattern: 'POISON_PILL_DETERMINISTIC',
          errorSignatureId: 'bf-storm-same',
          ecosystem: 'java-maven',
          dedupKey: `run1:APP_FAILURE:svc-storm-${i}`,
          summary: 'Shared Nexus 403 error',
          httpCoalesceMs: 30,
          opencodeServerUrl: 'http://127.0.0.1:4096',
          targetSessionId: 'sess-1',
          fetchImpl: mockFetch
        })
      );
    }
    await Promise.all(promises);
    await flushCoalescedHttpWakes({ wakeDir });
    assert.equal(httpPosts, 1, '5 simultaneous failures must coalesce into ONE single HTTP push');
    assert.match(lastPostedText, /5 sibling failure/);

    // 3. Authoritative SQLite readPendingWakeQueue returns unacked SQLite events
    await emitWakeUpEvent({
      wakeDir,
      ledger,
      eventType: 'RUN_COMPLETE',
      priority: 'NORMAL',
      dedupKey: 'run1:SQLITE_PENDING',
      summary: 'Pending in SQLite'
    });
    const sqlPending = readPendingWakeQueue(wakeDir, { ledger });
    assert.equal(sqlPending.length, 1);
    assert.equal(sqlPending[0].dedupKey, 'run1:SQLITE_PENDING');

    // 4. NDJSON cursor compaction >500 entries never replays evicted acked IDs!
    const compactDir = path.join(dir, 'wake-compact');
    const firstBatch = [];
    for (let i = 0; i < 510; i++) {
      const r = await emitWakeUpEvent({
        wakeDir: compactDir,
        eventType: 'INFO',
        dedupKey: `dk-${i}`,
        summary: `Event ${i}`
      });
      firstBatch.push(r.event);
    }
    ackWakeQueueEvents(compactDir, firstBatch);
    const afterAck = readPendingWakeQueue(compactDir);
    assert.equal(afterAck.length, 0, 'Compacted NDJSON queue must NEVER replay evicted acked events (>500)');
  } finally {
    ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('w2-2: Tier-1 Watchdog uses multi-step storm backoff, ignores pre-pause & APP_DETERMINISTIC errors, respects build activity/duration, and unblocks exhausted DAG nodes', async () => {
  let now = 10_000_000;
  let supervisorCalls = 0;
  const unblocked = [];
  const cp = new SchedulerControlPlane({ nowFn: () => now });
  let metrics = { activeCount: 1, readyCount: 10, waitingDagCount: 0, stalledUpstreams: [] };

  const wd = createSchedulerWatchdog({
    controlPlane: cp,
    tickIntervalMs: 0,
    stormWindowMs: 120_000,
    stormMinApps: 3,
    stormBackoffStepsMs: [30_000, 60_000, 120_000],
    stallThresholdMs: 30_000,
    diskProbe: () => ({ freeDiskMb: 20_000 }),
    getSchedulerMetrics: () => metrics,
    onUnblockUpstream: (ev) => unblocked.push(ev),
    supervisorCallback: async () => {
      supervisorCalls += 1;
      return null;
    },
    nowFn: () => now
  });

  // 1. 5 APP_DETERMINISTIC compile failures MUST NOT trigger PERSISTENT_DEGRADATION Tier-2 LLM!
  for (let i = 1; i <= 5; i++) {
    wd.recordFailure({
      repoUrl: `compile-err-${i}`,
      appName: `compile-err-${i}`,
      pattern: FAILURE_PATTERNS.POISON_PILL_DETERMINISTIC,
      category: 'APP_DETERMINISTIC',
      error: 'COMPILATION ERROR: cannot find symbol'
    });
  }
  await wd.evaluateTick();
  assert.equal(supervisorCalls, 0, 'APP_DETERMINISTIC compile failures must NOT wake Tier-2 LLM');

  // 2. Correlated 503 storm -> Tier-1 backoff step #1 (30s) -> resume -> OLD pre-pause errors MUST NOT false-trigger Tier-2!
  for (let i = 1; i <= 3; i++) {
    wd.recordFailure({
      repoUrl: `s503-${i}`,
      appName: `s503-${i}`,
      pattern: FAILURE_PATTERNS.UPSTREAM_5XX_BURST,
      category: 'INFRA_PRESSURE',
      error: 'HTTP 503 Service Unavailable'
    });
  }
  const tPause1 = await wd.evaluateTick();
  assert.ok(tPause1.tickEvents.some((e) => e.type === 'TIER1_INFRA_STORM_PAUSED' && e.pauseMs === 30_000));
  now += 31_000;
  wd.recordActivity({ appName: 'monolith' }); // keep stall timer happy
  const tResume1 = await wd.evaluateTick();
  assert.ok(tResume1.tickEvents.some((e) => e.type === 'TIER1_RESUMED_LAUNCHES'));
  assert.equal(supervisorCalls, 0, 'Pre-pause 503 errors must NOT trigger Tier-2 upon resume');

  // 3. Fresh storm after resume -> Tier-1 backoff step #2 (60s) at 0 LLM tokens!
  now += 2_000;
  for (let i = 1; i <= 3; i++) {
    wd.recordFailure({
      repoUrl: `s503-b-${i}`,
      appName: `s503-b-${i}`,
      pattern: FAILURE_PATTERNS.UPSTREAM_5XX_BURST,
      category: 'INFRA_PRESSURE',
      error: 'HTTP 503 again'
    });
  }
  const tPause2 = await wd.evaluateTick();
  assert.ok(tPause2.tickEvents.some((e) => e.type === 'TIER1_INFRA_STORM_PAUSED' && e.pauseMs === 60_000));
  assert.equal(supervisorCalls, 0);

  // 4. Long active monolith with historical duration 120s -> stall threshold scales to 180s (no false stall at 90s!)
  now += 61_000;
  metrics = {
    activeCount: 1,
    readyCount: 2,
    waitingDagCount: 0,
    maxActiveExpectedDurationMs: 120_000,
    stalledUpstreams: []
  };
  wd.recordCompletion({ repoUrl: 'warmup', appName: 'warmup' });
  now += 90_000;
  await wd.evaluateTick();
  assert.equal(supervisorCalls, 0, 'Active build within 1.5x historical duration must NOT false-trigger GLOBAL_STALL');

  // 5. Retry-exhausted upstream DAG blocker -> deterministically unblocked in Tier-1 at 0 LLM tokens!
  metrics = {
    activeCount: 0,
    readyCount: 0,
    waitingDagCount: 3,
    stalledUpstreams: [
      { repoUrl: 'https://git/broken-parent', appName: 'broken-parent', downstreamCount: 3, retries: 2, retryExhausted: true }
    ]
  };
  const tUnblock = await wd.evaluateTick();
  assert.ok(tUnblock.tickEvents.some((e) => e.type === 'TIER1_DETERMINISTIC_DAG_UNBLOCK'));
  assert.equal(unblocked.length, 1);
  assert.equal(unblocked[0].upstreamRepoUrl, 'https://git/broken-parent');
  assert.equal(supervisorCalls, 0, 'Retry-exhausted upstream DAG unblock must run in Tier-1 at 0 LLM tokens');
  wd.stop();
});

test('w2-3: Canary-First Cohort Gating schedules Tier-3 Canary in Wave 0 ahead of Tier-1 followers without false Parent BOM flags', () => {
  const dir = mkTmp('foss-w2-canary-');
  const dbPath = path.join(dir, 'ledger.sqlite');
  const ledger = openCyberLedger(null, { dbPath });
  try {
    const snapDate = '2026-12-18';
    const upsertApp = (appId, tier) => {
      ledger.upsertAppResult({
        runId: 'run-canary',
        snapshotDate: snapDate,
        taskType: 'foss-remediation',
        app: {
          applicationId: appId,
          appName: appId,
          gitRepoUrl: `https://git.bank.internal/${appId}`,
          ecosystem: 'java-maven',
          tier,
          status: 'COMPLETED',
          buildStatus: 'BUILD_PASSED',
          findings: [
            {
              findingId: 'CVE-2022-1471',
              packageKey: 'org.yaml:snakeyaml',
              resourceKey: 'org.yaml:snakeyaml',
              installedVersion: '1.33',
              targetVersion: '2.2',
              severity: 'CRITICAL',
              track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
              status: 'IMPACT_ASSESSED',
              cleared: false
            }
          ]
        }
      });
    };
    upsertApp('svc-tier3-canary', 3);
    upsertApp('svc-tier1-payments', 1);
    upsertApp('svc-tier1-fx', 1);

    const entries = [
      { repoUrl: 'https://git.bank.internal/svc-tier1-payments', appName: 'svc-tier1-payments', appEntry: { applicationId: 'svc-tier1-payments', tier: 1 } },
      { repoUrl: 'https://git.bank.internal/svc-tier1-fx', appName: 'svc-tier1-fx', appEntry: { applicationId: 'svc-tier1-fx', tier: 1 } },
      { repoUrl: 'https://git.bank.internal/svc-tier3-canary', appName: 'svc-tier3-canary', appEntry: { applicationId: 'svc-tier3-canary', tier: 3 } }
    ];

    const seed = seedSchedulerFromGraph(ledger, entries, { snapshotDate: snapDate });
    assert.equal(seed.canaryCohorts.canaryEdgesAdded, 2);
    assert.deepEqual(seed.canaryCohorts.canaryApps, ['svc-tier3-canary']);
    assert.ok(
      seed.priorityByApp['https://git.bank.internal/svc-tier3-canary'].score >
        seed.priorityByApp['https://git.bank.internal/svc-tier1-payments'].score,
      'Tier-3 Canary leader must outrank Tier-1 followers'
    );

    const plan = buildPortfolioExecutionPlan(entries, { graphSeed: seed });
    assert.equal(plan.strategy, 'ADAPTIVE_DAG_WAVES');
    assert.equal(plan.waves.length, 2);
    assert.equal(plan.waves[0].repos[0].appName, 'svc-tier3-canary');
    assert.equal(plan.waves[0].repos[0].isParentOrBomRepo, false, 'Canary gate must NOT falsely mark app as Parent BOM');
    assert.deepEqual(
      plan.waves[1].repos.map((r) => r.appName).sort(),
      ['svc-tier1-fx', 'svc-tier1-payments']
    );
  } finally {
    ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('w2-4: foss_audit codemod enforces BASELINE_LOCKED + auto-checkpoint, and composite verify-all runs all oracles in 1 call', async () => {
  const repoDir = mkTmp('foss-w2-tools-');
  try {
    fs.writeFileSync(
      path.join(repoDir, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-svc',
          version: '1.0.0',
          scripts: { test: 'node -e "process.exit(0)"' },
          dependencies: { lodash: '4.17.21' }
        },
        null,
        2
      ),
      'utf8'
    );
    fs.mkdirSync(path.join(repoDir, 'tests'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'tests', 'exploit.test.js'),
      '// FOSS_VERIFY_EXPLOITS check\nconsole.log("ok");\n',
      'utf8'
    );
    initSession(repoDir, { ecosystem: 'node-npm' });
    registerCve(repoDir, {
      cveId: 'CVE-2021-23337',
      packageKey: 'lodash',
      installedVersion: '4.17.21',
      targetVersion: '4.17.21',
      track: TRACKS.MINOR_OR_PATCH_UPGRADE,
      phase: PHASES.TRIAGED
    });

    // 1. Live codemod MUST block before BASELINE_LOCKED (GR-001)
    const blockedCm = await executeFossTool(
      'foss_audit',
      {
        action: 'codemod',
        targetDir: repoDir,
        cveId: 'CVE-2021-23337',
        payloadJson: JSON.stringify({ packageKey: 'lodash', installedVersion: '4.17.20', targetVersion: '4.17.21', dryRun: false })
      },
      repoDir
    );
    assert.equal(blockedCm.blocked, true);
    assert.equal(blockedCm.rule, 'GR-001');

    // Once BASELINE_LOCKED, codemod auto-creates a checkpoint and executes cleanly!
    transitionPhase(repoDir, 'CVE-2021-23337', PHASES.BASELINE_LOCKED);
    const allowedCm = await executeFossTool(
      'foss_audit',
      {
        action: 'codemod',
        targetDir: repoDir,
        cveId: 'CVE-2021-23337',
        payloadJson: JSON.stringify({ packageKey: 'lodash', installedVersion: '4.17.20', targetVersion: '4.17.21', dryRun: false })
      },
      repoDir
    );
    assert.equal(allowedCm.blocked, undefined);
    assert.ok(allowedCm.checkpointPath, 'codemod must auto-create rollback checkpoint');

    // 2. Composite 1-call `verify-all` runs build/test + exploit + SCA + blast radius + writes evidence!
    const vAll = await executeFossTool(
      'foss_audit',
      { action: 'verify-all', targetDir: repoDir, cveId: 'CVE-2021-23337' },
      repoDir
    );
    assert.equal(vAll.allOraclesPassed, true);
    assert.equal(vAll.build.passed, true);
    assert.equal(vAll.build.exploitBlocked, true);
    assert.equal(vAll.scaRescan.cleared, true);
    assert.equal(vAll.blastRadius.passed, true);
    assert.ok(fs.existsSync(vAll.evidence.reportPath));
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('w2-5: Stage 0B.5 companion alignment (0 tokens), live ~/.m2 POM resolver, pre-release SemVer/EOL, EPSS batch-miss sentinel & polyglot Nexus', async () => {
  const dir = mkTmp('foss-w2-core-');
  try {
    // 1. Stage 0B.5 Cohesive Companion Alignment at 0 LLM tokens!
    const repoDir = path.join(dir, 'jackson-app');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'pom.xml'), '<project></project>', 'utf8');
    const applied = [];
    const fakeAdapter = {
      async remediate(_dir, plan) {
        applied.push(plan);
        return { applied: true, changedFiles: ['pom.xml'] };
      }
    };
    const rec = await runBestEffortBuildRecovery({
      repoDir,
      ecosystem: 'java-maven',
      adapter: fakeAdapter,
      initialBuildResult: {
        passed: false,
        exitCode: 1,
        output: 'java.lang.NoSuchMethodError: com.fasterxml.jackson.core.JsonFactory.isEnabled()'
      },
      appliedCves: [
        {
          cveId: 'CVE-2022-42003',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: '2.13.4',
          targetVersion: '2.15.4',
          track: TRACKS.MINOR_OR_PATCH_UPGRADE,
          remediationApplied: true
        }
      ],
      nexusResultsByKey: new Map([
        ['com.fasterxml.jackson.core:jackson-databind', { queried: true, availableVersions: ['2.15.4'], quarantinedVersions: [] }],
        ['com.fasterxml.jackson.core:jackson-core', { queried: true, availableVersions: ['2.13.4', '2.15.4'], quarantinedVersions: [] }]
      ]),
      buildProbe: async ({ recoveryAction }) => ({
        passed: recoveryAction === 'ALIGN_COMPANION_OR_TRANSITIVE_MINOR',
        exitCode: recoveryAction === 'ALIGN_COMPANION_OR_TRANSITIVE_MINOR' ? 0 : 1,
        output: 'BUILD SUCCESS'
      })
    });
    assert.equal(rec.recovered, true);
    assert.equal(rec.recoveredBy, 'COMPUTATIONAL_COMPANION_ALIGNMENT_ZERO_TOKEN');
    assert.ok(applied.some((p) => p.packageKey === 'com.fasterxml.jackson.core:jackson-core' && p.targetVersion === '2.15.4'));

    // 2. Live Local ~/.m2 Recursive POM Resolver (covers ANY Spring Boot / Corporate Parent BOM!)
    const m2 = path.join(dir, 'm2');
    const bootDepsDir = path.join(m2, 'org', 'springframework', 'boot', 'spring-boot-dependencies', '3.4.9');
    const bootParentDir = path.join(m2, 'org', 'springframework', 'boot', 'spring-boot-starter-parent', '3.4.9');
    fs.mkdirSync(bootDepsDir, { recursive: true });
    fs.mkdirSync(bootParentDir, { recursive: true });
    fs.writeFileSync(
      path.join(bootDepsDir, 'spring-boot-dependencies-3.4.9.pom'),
      `<project>
        <properties><snakeyaml.version>2.4</snakeyaml.version></properties>
        <dependencyManagement><dependencies>
          <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>\${snakeyaml.version}</version></dependency>
        </dependencies></dependencyManagement>
      </project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(bootParentDir, 'spring-boot-starter-parent-3.4.9.pom'),
      `<project>
        <parent>
          <groupId>org.springframework.boot</groupId>
          <artifactId>spring-boot-dependencies</artifactId>
          <version>3.4.9</version>
        </parent>
      </project>`,
      'utf8'
    );
    const managed = resolveManagedVersionsFromLocalPom('org.springframework.boot:spring-boot-starter-parent', '3.4.9', { m2RepoDir: m2 });
    assert.equal(managed['org.yaml:snakeyaml'], '2.4');
    const sub = evaluateChildSubsumption({
      upgradedBoms: [{ packageKey: 'org.springframework.boot:spring-boot-starter-parent', targetVersion: '3.4.9' }],
      childPackageKey: 'org.yaml:snakeyaml',
      minFixedVersion: '2.2',
      m2RepoDir: m2
    });
    assert.equal(sub.subsumed, true);
    assert.equal(sub.source, 'local-m2-pom');

    const childPom = `<project>
      <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.4.1</version></parent>
      <properties><snakeyaml.version>2.2</snakeyaml.version></properties>
    </project>`;
    const stale = findStaleOverridesAfterParentUpgrade({
      bomGraph: parsePomHierarchy(childPom),
      upgradedBom: { packageKey: 'org.springframework.boot:spring-boot-starter-parent', targetVersion: '3.4.9' },
      m2RepoDir: m2
    });
    assert.equal(stale.length, 1);
    assert.equal(stale[0].propertyName, 'snakeyaml.version');

    // 3. Pre-release SemVer ordering + TTL-cached endoflife.date hook
    assert.equal(compareVersions('2.0.0-RC1', '2.0.0'), -1);
    assert.equal(compareVersions('3.2.0.M1', '3.2.0'), -1);
    assert.equal(compareVersions('2.0rc1', '2.0.0'), -1);
    assert.equal(compareVersions('4.1.109.Final', '4.1.109'), 0);
    assert.equal(parseVersion('2.0.0-RC1').prerelease, 'rc1');
    const eolRes = await fetchEolLifecycleAsync('django', {
      cacheDir: path.join(dir, 'eol-cache'),
      allowNetwork: true,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify([{ cycle: '5.1', eol: '2026-04-01', lts: false }])
      })
    });
    assert.equal(eolRes.lines['5.1'].eolDate, '2026-04-01');

    // 4. EPSS batch-miss sentinel prevents redundant per-CVE HTTP queries!
    let epssCalls = 0;
    const batchFetch = async (url) => {
      if (String(url).includes('api.first.org')) {
        epssCalls += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
      }
      return { ok: false, status: 404, text: async () => '' };
    };
    await lookupReliableCveFixesBatch([{ cveId: 'CVE-2099-99999', packageKey: 'demo:pkg' }], {
      allowNetwork: true,
      fetchImpl: batchFetch
    });
    assert.equal(epssCalls, 1, 'Batch miss sentinel must prevent redundant individual EPSS retry');

    // 5. Polyglot Nexus REST &sort=version + assets[].lastModified + Go proxy fallback!
    let seenUrl = '';
    const nexusRest = await queryNexusAvailableVersions({
      ecosystem: 'java-maven',
      packageKey: 'org.yaml:snakeyaml',
      nexusUrl: 'https://nexus-w2-test.internal',
      fetchImpl: async (url) => {
        seenUrl = String(url);
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              items: [{ version: '2.2', assets: [{ lastModified: '2026-10-01T00:00:00Z' }] }]
            })
        };
      }
    });
    assert.match(seenUrl, /sort=version/);
    assert.equal(nexusRest.versionTimestamps['2.2'], '2026-10-01T00:00:00Z');

    const goProxy = await queryNexusAvailableVersions({
      ecosystem: 'go-mod',
      packageKey: 'golang.org/x/net',
      nexusUrl: 'https://goproxy-w2-test.internal',
      fetchImpl: async (url) => {
        if (String(url).includes('/service/rest/v1/search')) return { ok: false, status: 404, text: async () => '' };
        return { ok: true, status: 200, text: async () => 'v0.19.0\nv0.23.0\n' };
      }
    });
    assert.deepEqual(goProxy.availableVersions, ['0.19.0', '0.23.0']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('w2-6: Multi-module Maven, comment/plugin-safe REMOVE_DEPENDENCY, polyglot lockfiles, multi-line code-graph imports + SQL WHERE, and ANSI-stripped aci-logger', async () => {
  const dir = mkTmp('foss-w2-adapters-');
  try {
    // 1. Multi-module Maven + comment/plugin-safe REMOVE_DEPENDENCY
    const mvnDir = path.join(dir, 'multi-mvn');
    fs.mkdirSync(path.join(mvnDir, 'sub-api', 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
    fs.writeFileSync(
      path.join(mvnDir, 'pom.xml'),
      `<project>
        <modules><module>sub-api</module></modules>
        <build><plugins><plugin><dependencies>
          <dependency><groupId>commons-collections</groupId><artifactId>commons-collections</artifactId><version>3.2.1</version></dependency>
        </dependencies></plugin></plugins></build>
        <dependencies>
          <!-- <dependency><groupId>commons-collections</groupId><artifactId>commons-collections</artifactId><version>3.1</version></dependency> -->
          <dependency><groupId>commons-collections</groupId><artifactId>commons-collections</artifactId><version>3.2.2</version></dependency>
        </dependencies>
      </project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(mvnDir, 'sub-api', 'pom.xml'),
      `<project><dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies></project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(mvnDir, 'sub-api', 'src', 'main', 'java', 'com', 'bank', 'SubYaml.java'),
      `package com.bank;\nimport org.yaml.snakeyaml.Yaml;\npublic class SubYaml { Object p(String s) { return new Yaml().load(s); } }\n`,
      'utf8'
    );

    const mvnInv = await javaMavenAdapter.inventory(mvnDir, { skipMavenExec: true });
    assert.ok(mvnInv.components.some((c) => c.name === 'snakeyaml' && c.module === 'sub-api'), 'Must index submodule pom.xml dependencies');
    const mvnReach = await javaMavenAdapter.reachability(mvnDir, {
      packageKey: 'org.yaml:snakeyaml',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['\\.load\\s*\\(']
    });
    assert.equal(mvnReach.status, 'REACHABLE', 'Must scan submodule src/main for reachability');

    const rem = await javaMavenAdapter.remediate(mvnDir, {
      action: 'REMOVE_DEPENDENCY',
      packageKey: 'commons-collections:commons-collections'
    });
    assert.equal(rem.applied, true);
    const afterPom = fs.readFileSync(path.join(mvnDir, 'pom.xml'), 'utf8');
    assert.match(afterPom, /3\.2\.1/, 'Plugin dependency inside <build> must remain untouched');
    assert.match(afterPom, /<!--[\s\S]*?3\.1/, 'Commented dependency must remain untouched');
    assert.doesNotMatch(afterPom, /3\.2\.2/, 'Active direct dependency must be cleanly removed');

    // 2. Polyglot lockfiles: pnpm-lock.yaml, uv.lock, go.sum
    const pnpmDir = path.join(dir, 'pnpm-app');
    fs.mkdirSync(pnpmDir, { recursive: true });
    fs.writeFileSync(path.join(pnpmDir, 'package.json'), JSON.stringify({ dependencies: { axios: '^1.5.0' } }), 'utf8');
    fs.writeFileSync(path.join(pnpmDir, 'pnpm-lock.yaml'), "packages:\n  /axios@1.7.9:\n    resolution: {}\n  /qs@6.11.0:\n    resolution: {}\n", 'utf8');
    const npmInv = await nodeNpmAdapter.inventory(pnpmDir);
    assert.equal(npmInv.resolutionSource, 'pnpm-lock.yaml');
    assert.equal(npmInv.components.find((c) => c.name === 'axios')?.version, '1.7.9');
    assert.equal(npmInv.components.find((c) => c.name === 'qs')?.version, '6.11.0');

    const uvDir = path.join(dir, 'uv-app');
    fs.mkdirSync(uvDir, { recursive: true });
    fs.writeFileSync(path.join(uvDir, 'pyproject.toml'), '[project]\ndependencies = ["requests>=2.31.0"]\n', 'utf8');
    fs.writeFileSync(path.join(uvDir, 'uv.lock'), '[[package]]\nname = "urllib3"\nversion = "2.2.2"\n', 'utf8');
    const pyInv = await pythonPipAdapter.inventory(uvDir);
    assert.equal(pyInv.resolutionSource, 'uv.lock');
    assert.equal(pyInv.components.find((c) => c.name === 'urllib3')?.version, '2.2.2');

    const goDir = path.join(dir, 'go-app');
    fs.mkdirSync(goDir, { recursive: true });
    fs.writeFileSync(path.join(goDir, 'go.mod'), 'module example.com/app\nrequire golang.org/x/text v0.14.0\n', 'utf8');
    fs.writeFileSync(path.join(goDir, 'go.sum'), 'golang.org/x/net v0.23.0 h1:abc=\n', 'utf8');
    const goAdapter = createGenericAdapter('go-mod', { manifestParser: 'go-mod', manifests: ['go.mod'], purlType: 'golang' });
    const goInv = await goAdapter.inventory(goDir);
    assert.equal(goInv.components.find((c) => c.name === 'golang.org/x/net')?.version, '0.23.0');

    // 3. Multi-line ES & Python imports + SQL WHERE filtering in code-graph-sqlite.mjs
    const cgDir = path.join(dir, 'cg-app');
    fs.mkdirSync(path.join(cgDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(cgDir, 'src', 'render.ts'),
      `import {\n  marked,\n  Lexer\n} from 'marked';\nexport function renderNote(md: string) {\n  return marked(md);\n}\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(cgDir, 'src', 'loader.py'),
      `from yaml import (\n  safe_load,\n  FullLoader\n)\ndef parse_cfg(raw):\n    return safe_load(raw)\n`,
      'utf8'
    );
    buildCodeGraphSqlite(cgDir, { ecosystem: 'node-npm' });
    const tsCtx = queryMethodParamContext(cgDir, { packageKey: 'marked', importPrefixes: ['marked'], ensureBuilt: false });
    assert.ok(tsCtx.callSiteGraph.some((s) => s.invocation.libraryMethod === 'marked'), 'Must extract multi-line ES import call site');
    const pyCtx = queryMethodParamContext(cgDir, { packageKey: 'pyyaml', importPrefixes: ['yaml'], ensureBuilt: false });
    assert.ok(pyCtx.callSiteGraph.some((s) => s.invocation.libraryMethod === 'safe_load'), 'Must extract multi-line Python import call site');

    // 4. ANSI stripping + polyglot error highlights in aci-logger.mjs
    assert.equal(stripAnsi('\u001b[31merror TS2339: Property foo does not exist\u001b[0m'), 'error TS2339: Property foo does not exist');
    const digest = compactToolOutput({
      logDir: path.join(dir, 'logs'),
      phase: 'ts-build',
      rawStderr: '\u001b[31mTS2339: Property bar does not exist\u001b[0m\n\u001b[33mImportError: cannot import name X\u001b[0m\n'
    });
    assert.equal(digest.errorHighlights.length, 2);
    assert.doesNotMatch(digest.errorHighlights[0], /\u001b/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
