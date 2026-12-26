import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { createAsyncSemaphore } from '../lib/exec-async.mjs';
import { createBackgroundPool } from '../lib/resilience.mjs';
import {
  getMultiNexusHealthSnapshot,
  recordOriginOutcome,
  resetMultiNexusOriginHealth
} from '../lib/nexus-registry.mjs';
import {
  getCompressionConcurrencyStats,
  setCompressionConcurrency
} from '../lib/tiered-pr-packager.mjs';
import {
  getCodeGraphWorkerPoolStats,
  setCodeGraphWorkerPoolLimit
} from '../lib/code-graph-sqlite.mjs';
import {
  DynamicParentCohortGate,
  WORK_STEALING_LANES,
  WorkStealingQueuePool
} from '../lib/work-stealing-scheduler.mjs';
import {
  AdaptiveConcurrencyController,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import {
  SchedulerControlPlane,
  createSchedulerWatchdog
} from '../lib/scheduler-watchdog.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makePlan(repos = [], edges = []) {
  const dsMap = new Map();
  for (const e of edges) {
    dsMap.set(e.upstreamRepoUrl, (dsMap.get(e.upstreamRepoUrl) || 0) + 1);
  }
  const byWave = new Map();
  for (const r of repos) {
    const w = r.waveIndex ?? 0;
    if (!byWave.has(w)) byWave.set(w, []);
    byWave.get(w).push({
      repoUrl: r.repoUrl,
      appName: r.appName || r.repoUrl,
      ecosystem: r.ecosystem || 'unknown',
      isParentOrBomRepo: Boolean(r.isParentOrBomRepo),
      produces: r.produces || [],
      upstreamDeps: r.upstreamDeps || [],
      parentKey: r.parentKey || null,
      parentVersion: r.parentVersion || null,
      javaVersion: r.javaVersion ?? 17,
      downstreamCount: dsMap.get(r.repoUrl) || 0,
      criticalPathDepth: r.criticalPathDepth ?? (dsMap.get(r.repoUrl) ? 1 : 0),
      graphPriorityScore: r.graphPriorityScore ?? 0,
      historicalDurationMs: r.historicalDurationMs ?? 30_000,
      heftRankMs: r.heftRankMs ?? 30_000,
      estimatedMemoryMb: r.estimatedMemoryMb ?? (r.ecosystem === 'node-npm' ? 512 : 1536)
    });
  }
  const waves = Array.from(byWave.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([waveIndex, list]) => ({ waveIndex, label: `Wave ${waveIndex}`, recommendedConcurrency: 6, repos: list }));
  return {
    strategy: waves.length > 1 ? 'ADAPTIVE_DAG_WAVES' : 'PARALLEL_SINGLE_WAVE',
    totalRepos: repos.length,
    totalWaves: waves.length,
    totalDependencyEdges: edges.length,
    maxConcurrency: 6,
    edges,
    brokenCycleEdges: [],
    waves
  };
}

test('v17-1: Elastic runtime-adaptive semaphores & pools scale up on healthy fast origins and throttle degraded origins independently', async () => {
  // 1A. Adaptive Async Semaphore (IQ / scanner lane)
  const sem = createAsyncSemaphore(4, { minLimit: 2, maxLimit: 8, targetLatencyMs: 500 });
  assert.equal(sem.getLimit(), 4);
  for (let i = 0; i < 6; i++) sem.recordOutcome({ ok: true, latencyMs: 80 });
  assert.ok(sem.getLimit() >= 6, `Fast healthy outcomes should scale semaphore UP (got ${sem.getLimit()})`);
  sem.recordOutcome({ ok: false, latencyMs: 1200, rateLimited: true });
  assert.ok(sem.getLimit() <= 4, `Rate limit must throttle semaphore DOWN immediately (got ${sem.getLimit()})`);
  assert.ok(sem.getStats().adjustments >= 3);

  // 1B. Elastic Background Cleanup Pool
  const bg = createBackgroundPool(2);
  assert.equal(bg.getConcurrency(), 2);
  bg.setConcurrency(10);
  assert.equal(bg.getConcurrency(), 10);
  assert.equal(bg.getStats().concurrencyAdjustments, 1);

  // 1C. Multi-Nexus Per-Origin Independent Adaptive Semaphores
  resetMultiNexusOriginHealth();
  const fastOrigin = 'https://fast-nexus.internal/repository/maven-public';
  const slowOrigin = 'https://slow-nexus.internal/repository/maven-public';
  for (let i = 0; i < 8; i++) recordOriginOutcome(fastOrigin, { ok: true, latencyMs: 40 });
  recordOriginOutcome(slowOrigin, { ok: false, latencyMs: 4000, rateLimited: true });
  const snap = getMultiNexusHealthSnapshot();
  assert.ok(
    snap['https://fast-nexus.internal'].adaptiveLimit > snap['https://slow-nexus.internal'].adaptiveLimit,
    `Fast healthy origin (${snap['https://fast-nexus.internal'].adaptiveLimit}) must scale independently above throttled origin (${snap['https://slow-nexus.internal'].adaptiveLimit})`
  );
  assert.ok(snap['https://slow-nexus.internal'].adaptiveLimit <= 3);
  resetMultiNexusOriginHealth();

  // 1D. Elastic Compression & Code-Graph Pool limits
  const prevComp = setCompressionConcurrency(5);
  assert.equal(prevComp, 5);
  assert.equal(getCompressionConcurrencyStats().limit, 5);
  setCompressionConcurrency(null);

  const cgLimit = setCodeGraphWorkerPoolLimit(2);
  assert.ok(cgLimit >= 1 && cgLimit <= 2);
  assert.equal(getCodeGraphWorkerPoolStats().maxWorkers, cgLimit);
  setCodeGraphWorkerPoolLimit(null);
});

test('v17-2: Mid-Flight Dynamic DAG Edge Discovery re-wires newly cloned remote parent/child repos safely at runtime', async () => {
  const tmp = mkTmp('foss-v17-midflight-dag-');
  try {
    const parentDir = path.join(tmp, 'corp-parent');
    const childDir = path.join(tmp, 'corp-child');
    fs.mkdirSync(parentDir, { recursive: true });
    fs.mkdirSync(childDir, { recursive: true });
    fs.writeFileSync(
      path.join(parentDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion><groupId>com.hkbank</groupId><artifactId>late-parent</artifactId><version>2.1.0</version><packaging>pom</packaging></project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(childDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.hkbank</groupId><artifactId>late-parent</artifactId><version>2.1.0</version></parent><artifactId>late-child</artifactId><version>1.0.0</version></project>`,
      'utf8'
    );

    // At t=0 BOTH remote repos look unknown/independent with 0 DAG edges (simulating uncloned remote enterprise catalog!)
    // `blocker-seed` occupies the single Lane 3 slot first (CRITICAL_BOM) while Lane 1 clones & probes both remote POMs!
    const repos = [
      { repoUrl: 'https://git.corp/blocker-seed', appName: 'blocker-seed', ecosystem: 'node-npm', isParentOrBomRepo: true, graphPriorityScore: 100 },
      { repoUrl: 'https://git.corp/late-child', appName: 'late-child', ecosystem: 'unknown', graphPriorityScore: 50 },
      { repoUrl: 'https://git.corp/late-parent', appName: 'late-parent', ecosystem: 'unknown', graphPriorityScore: 10 }
    ];
    const plan = makePlan(repos, []); // ZERO static edges upfront!
    const itemsByRepoUrl = new Map(repos.map((r) => [r.repoUrl, { ...r, rows: [] }]));
    const controller = new AdaptiveConcurrencyController({
      maxConcurrency: 1, // Holds late-child & late-parent in workPool while blocker-seed runs & Lane 1 clones them!
      verifyBuild: false,
      systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0.5 })
    });

    const startOrder = [];
    let childReceivedUpstream = null;

    const out = await executeDagWithAdaptiveConcurrency({
      executionPlan: plan,
      itemsByRepoUrl,
      controller,
      verifyBuild: false,
      enableWatchdog: false,
      speculativeAcquireFn: async ({ job }) => {
        if (job.appName === 'late-parent') return { repoDir: parentDir };
        if (job.appName === 'late-child') return { repoDir: childDir };
        return { repoDir: tmp };
      },
      workerFn: async ({ job, upstreamOutcomes }) => {
        startOrder.push(job.appName);
        if (job.appName === 'blocker-seed') {
          // Give Lane 1 speculative clone a moment to finish probing both POMs mid-flight!
          await new Promise((r) => setTimeout(r, 40));
          return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
        }
        if (job.appName === 'late-parent') {
          await new Promise((r) => setTimeout(r, 15));
          return {
            repoUrl: job.repoUrl,
            appName: job.appName,
            status: 'COMPLETED',
            buildStatus: 'BUILD_PASSED',
            bomSummary: { projectVersion: '2.1.0' },
            cves: [{ cveId: 'CVE-2026-1111', packageKey: 'org.yaml:snakeyaml', targetVersion: '2.2', cleared: true }]
          };
        }
        childReceivedUpstream = upstreamOutcomes['com.hkbank:late-parent'] || null;
        return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
      }
    });

    assert.equal(out.results.length, 3);
    assert.ok(out.runtimeDagEdgesDiscovered >= 1, 'Must discover and wire parent->child DAG edge mid-flight');
    assert.ok(out.dagMutations.some((m) => m.type === 'RUNTIME_DAG_EDGE_DISCOVERED'));
    assert.ok(
      startOrder.indexOf('late-parent') < startOrder.indexOf('late-child'),
      `Dynamically promoted parent MUST execute before child even though child had higher t=0 priority (order=${startOrder.join(' -> ')})`
    );
    assert.ok(childReceivedUpstream, 'Child must receive synthesized upstream outcome from dynamically wired parent');
    assert.equal(childReceivedUpstream.plannedReleaseVersion, '2.1.1');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v17-3: Split-Phase Pre-Warm warms blocked children while parent runs & Early Triage Unblock overlaps execution', async () => {
  const repos = [
    { repoUrl: 'p-clean', appName: 'p-clean', ecosystem: 'java-maven', waveIndex: 0, isParentOrBomRepo: true, produces: ['com.bank:clean-parent'] },
    { repoUrl: 'c-1', appName: 'c-1', ecosystem: 'java-maven', waveIndex: 1 },
    { repoUrl: 'c-2', appName: 'c-2', ecosystem: 'java-maven', waveIndex: 1 },
    { repoUrl: 'c-3', appName: 'c-3', ecosystem: 'java-maven', waveIndex: 1 }
  ];
  const edges = [
    { upstreamRepoUrl: 'p-clean', downstreamRepoUrl: 'c-1', artifactKey: 'com.bank:clean-parent' },
    { upstreamRepoUrl: 'p-clean', downstreamRepoUrl: 'c-2', artifactKey: 'com.bank:clean-parent' },
    { upstreamRepoUrl: 'p-clean', downstreamRepoUrl: 'c-3', artifactKey: 'com.bank:clean-parent' }
  ];
  const plan = makePlan(repos, edges);
  const itemsByRepoUrl = new Map(repos.map((r) => [r.repoUrl, { ...r, rows: [] }]));
  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 4,
    verifyBuild: false,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 14000, loadAvg1m: 0.5 })
  });

  let parentFinished = false;
  let childrenOverlappedParent = 0;
  let childrenWithPreWarm = 0;

  const out = await executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl,
    controller,
    verifyBuild: false,
    enableWatchdog: false,
    speculativeAcquireFn: async ({ job }) => ({ repoDir: null, clonedApp: job.appName }),
    speculativePreWarmFn: async ({ entry }) => {
      await new Promise((r) => setTimeout(r, 10));
      return { iqWarmed: true, codeGraphReady: true, app: entry.job.appName };
    },
    workerFn: async ({ job, preAcquired, onEarlyUpstreamOutcome }) => {
      if (job.appName === 'p-clean') {
        // Wait 30ms so Lane 1 Split-Phase Pre-Warm finishes on blocked children, then emit Early Triage Unblock!
        await new Promise((r) => setTimeout(r, 30));
        onEarlyUpstreamOutcome({
          repoUrl: job.repoUrl,
          appName: job.appName,
          status: 'COMPLETED',
          earlyUnblockedAtTriage: true,
          cves: []
        });
        // Continue slow parent build concurrently with unblocked children!
        await new Promise((r) => setTimeout(r, 80));
        parentFinished = true;
        return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
      }
      if (!parentFinished) childrenOverlappedParent += 1;
      if (preAcquired?.preWarmed?.iqWarmed && preAcquired?.preWarmed?.codeGraphReady) {
        childrenWithPreWarm += 1;
      }
      await new Promise((r) => setTimeout(r, 15));
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });

  assert.equal(out.results.length, 4);
  assert.equal(out.splitPhasePreWarmedCount, 3, 'All 3 blocked children must receive Split-Phase Pre-Warm while waiting for parent');
  assert.equal(childrenWithPreWarm, 3, 'All 3 children must receive preWarmed payload on handoff');
  assert.ok(childrenOverlappedParent >= 1, 'Early Triage Unblock must let children start concurrently before clean parent finishes full build');
});

test('v17-4: DynamicParentCohortGate executes live Flood-Release, Legacy-JDK Auto-Split, and Shared-Failure Circuit-Break', async () => {
  // 4A. Green Flood-Release + Non-Cohort Full Parallelism
  const floodRepos = [
    { repoUrl: 'indep-npm-1', appName: 'indep-npm-1', ecosystem: 'node-npm' },
    { repoUrl: 'indep-npm-2', appName: 'indep-npm-2', ecosystem: 'node-npm' },
    ...Array.from({ length: 7 }, (_, i) => ({
      repoUrl: `flood-svc-${i + 1}`,
      appName: `flood-svc-${i + 1}`,
      ecosystem: 'java-maven',
      parentKey: 'com.bank:shared-parent',
      parentVersion: '2.0.0',
      javaVersion: i === 0 ? 11 : 17
    }))
  ];
  const floodOut = await executeDagWithAdaptiveConcurrency({
    executionPlan: makePlan(floodRepos, []),
    itemsByRepoUrl: new Map(floodRepos.map((r) => [r.repoUrl, { ...r, rows: [] }])),
    controller: new AdaptiveConcurrencyController({
      maxConcurrency: 6,
      verifyBuild: false,
      systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 14000, loadAvg1m: 0.5 })
    }),
    verifyBuild: false,
    enableWatchdog: false,
    enableDynamicCohortGate: true,
    cohortCanaryThreshold: 4,
    cohortMaxCanaries: 3,
    workerFn: async ({ job }) => {
      await new Promise((r) => setTimeout(r, 10));
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });
  assert.equal(floodOut.results.length, 9);
  assert.equal(floodOut.cohortGateSummary.cohortsFloodReleased, 1);
  assert.ok(floodOut.dagMutations.some((m) => m.type === 'COHORT_CANARY_FLOOD_RELEASE'));

  // 4B. Dynamic Legacy-JDK Auto-Split (JDK 11 Canary fails, modern JDK 17 Canaries pass -> modern floods, legacy isolated!)
  const splitRepos = Array.from({ length: 8 }, (_, i) => ({
    repoUrl: `split-svc-${i + 1}`,
    appName: `split-svc-${i + 1}`,
    ecosystem: 'java-maven',
    parentKey: 'com.bank:split-parent',
    parentVersion: '3.0.0',
    javaVersion: i >= 5 ? 11 : 17 // 5 modern JDK-17 + 3 legacy JDK-11 -> guarantees >=2 modern Canaries + >=1 gated legacy member!
  }));
  const isolatedSeen = [];
  const splitOut = await executeDagWithAdaptiveConcurrency({
    executionPlan: makePlan(splitRepos, []),
    itemsByRepoUrl: new Map(splitRepos.map((r) => [r.repoUrl, { ...r, rows: [] }])),
    controller: new AdaptiveConcurrencyController({
      maxConcurrency: 4,
      verifyBuild: false,
      systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 14000, loadAvg1m: 0.5 })
    }),
    verifyBuild: false,
    enableWatchdog: false,
    enableDynamicCohortGate: true,
    cohortCanaryThreshold: 4,
    cohortMaxCanaries: 4,
    workerFn: async ({ job, planNode, workStealingLane }) => {
      if (workStealingLane === WORK_STEALING_LANES.RECOVERY_RETRY) isolatedSeen.push(job.appName);
      if (planNode.javaVersion === 11) {
        return { repoUrl: job.repoUrl, appName: job.appName, status: 'FAILED', buildStatus: 'BUILD_FAILED', error: 'UnsupportedClassVersionError JDK 11', cves: [] };
      }
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });
  assert.equal(splitOut.cohortGateSummary.cohortsSplit, 1);
  assert.ok(splitOut.dagMutations.some((m) => m.type === 'COHORT_CANARY_SPLIT_COHORT'));
  assert.ok(isolatedSeen.length >= 1, 'Remaining legacy JDK-11 repo must be isolated into RECOVERY_RETRY lane');

  // 4C. Dynamic Circuit-Break on Shared Failure (saves all doomed flood builds!)
  const brokenRepos = Array.from({ length: 8 }, (_, i) => ({
    repoUrl: `broken-svc-${i + 1}`,
    appName: `broken-svc-${i + 1}`,
    ecosystem: 'java-maven',
    parentKey: 'com.bank:broken-parent',
    parentVersion: '4.0.0',
    javaVersion: 17
  }));
  let executedCount = 0;
  const wakeEvents = [];
  const brokenOut = await executeDagWithAdaptiveConcurrency({
    executionPlan: makePlan(brokenRepos, []),
    itemsByRepoUrl: new Map(brokenRepos.map((r) => [r.repoUrl, { ...r, rows: [] }])),
    controller: new AdaptiveConcurrencyController({
      maxConcurrency: 4,
      verifyBuild: false,
      systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 14000, loadAvg1m: 0.5 })
    }),
    verifyBuild: false,
    enableWatchdog: false,
    enableDynamicCohortGate: true,
    cohortCanaryThreshold: 4,
    cohortMaxCanaries: 3,
    onAgentWakeEvent: (ev) => wakeEvents.push(ev),
    workerFn: async ({ job }) => {
      executedCount += 1;
      await new Promise((r) => setTimeout(r, 8));
      return {
        repoUrl: job.repoUrl,
        appName: job.appName,
        status: 'FAILED',
        buildStatus: 'BUILD_FAILED',
        error: 'NoSuchMethodError: com.fasterxml.jackson.databind.ObjectMapper.legacy()',
        cves: []
      };
    }
  });
  assert.equal(brokenOut.results.length, 8);
  assert.equal(executedCount, 3, `Circuit-break must run ONLY 3 Canaries and halt 5 doomed flood builds (ran ${executedCount})`);
  assert.equal(brokenOut.cohortGateSummary.cohortsCircuitBroken, 1);
  assert.equal(brokenOut.results.filter((r) => r.status === 'COHORT_CIRCUIT_BROKEN').length, 5);
  assert.ok(wakeEvents.some((e) => e.eventType === 'COHORT_CANARY_CIRCUIT_BROKEN'));
});

test('v17-5: Online EWMA Duration Re-Ranking, Anti-Starvation Aging & Watchdog WATCHDOG_OPT_ELASTIC_LANE_REBALANCE (0 LLM tokens)', async () => {
  // 5A. Online EWMA Duration + Anti-Starvation Priority Aging in WorkStealingQueuePool
  let fakeNow = 1_000_000;
  const pool = new WorkStealingQueuePool({ nowFn: () => fakeNow });
  const slowEntry = {
    planNode: { repoUrl: 'slow-a', appName: 'slow-a', ecosystem: 'java-maven', parentKey: 'com.bank:legacy-monolith', heftRankMs: 10_000 },
    job: { appName: 'slow-a' }
  };
  const oldEntry = {
    planNode: { repoUrl: 'old-b', appName: 'old-b', ecosystem: 'node-npm', heftRankMs: 5_000 },
    job: { appName: 'old-b' }
  };
  pool.push(oldEntry);
  fakeNow += 180_000; // 3 minutes elapsed -> oldEntry ages by 3 windows (+150 bonus)!
  pool.push(slowEntry);
  pool.recordCompletedDuration({ ecosystem: 'java-maven', parentKey: 'com.bank:legacy-monolith', durationMs: 240_000 });
  const rescore = pool.applyDynamicRescoring({ nowMs: fakeNow, agingWindowMs: 60_000 });
  assert.equal(rescore.aged, 1);
  assert.equal(oldEntry.planNode.agePriorityBonus, 150, 'Long-waiting entry must receive anti-starvation aging bonus');
  assert.equal(slowEntry.planNode.dynamicHeftRankMs, 240_000, 'Online cohort EWMA must dynamically boost slow cohort HEFT rank');

  // 5B. Watchdog WATCHDOG_OPT_ELASTIC_LANE_REBALANCE under pre-emptive disk pressure & post-scan drain surge!
  let wdNow = 20_000_000;
  let supervisorCalls = 0;
  let freeDiskMb = 3000; // < 2 * 2048MB -> pre-emptive disk pressure!
  const appliedPlans = [];
  let laneQueues = {
    specLimit: 12,
    maxBufferedClones: 18,
    bufferedClones: 10,
    postScanActive: 8,
    postScanQueued: 12,
    postScanLimit: 8,
    cleanupQueued: 6,
    cleanupLimit: 4,
    compressionActive: 1,
    compressionQueued: 3,
    compressionLimit: 2,
    codeGraphQueued: 4,
    codeGraphMaxWorkers: 2,
    blockedDagCount: 5,
    cohortGatedCount: 0
  };
  let activeCount = 1;
  let readyCount = 0;

  const wd = createSchedulerWatchdog({
    controlPlane: new SchedulerControlPlane({ nowFn: () => wdNow }),
    tickIntervalMs: 0,
    diskMinFreeMb: 2048,
    diskProbe: () => ({ freeDiskMb }),
    getSchedulerMetrics: () => ({
      activeCount,
      readyCount,
      waitingDagCount: laneQueues.blockedDagCount,
      distributedPendingCount: 0,
      laneQueues
    }),
    onElasticLaneRebalance: (plan) => {
      appliedPlans.push(plan);
      if (plan.maxBufferedClones != null) laneQueues.maxBufferedClones = plan.maxBufferedClones;
      if (plan.cleanupConcurrency != null) laneQueues.cleanupLimit = plan.cleanupConcurrency;
      if (plan.postScanLimit != null) laneQueues.postScanLimit = plan.postScanLimit;
      if (plan.compressionLimit != null) laneQueues.compressionLimit = plan.compressionLimit;
      return plan;
    },
    supervisorCallback: async () => {
      supervisorCalls += 1;
      return null;
    },
    nowFn: () => wdNow
  });

  const tick1 = await wd.evaluateTick();
  assert.ok(tick1.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_ELASTIC_LANE_REBALANCE'));
  assert.equal(appliedPlans[0].maxBufferedClones, 2, 'Pre-emptive disk pressure must shrink clone buffer to 2');
  assert.equal(appliedPlans[0].cleanupConcurrency, 12, 'Pre-emptive disk pressure must burst cleanup concurrency to 12');
  assert.ok(appliedPlans[0].postScanLimit > 8, 'Post-scan backlog surge must expand postScanLimit');
  assert.equal(appliedPlans[0].compressionLimit, 6, 'Tail drain must burst compression concurrency to 6');

  // Now heavy Lane 3 builds resume (activeCount=6) -> compression MUST throttle back to 2 to protect JVM builds!
  wdNow += 15_000;
  freeDiskMb = 25_000;
  activeCount = 6;
  readyCount = 10;
  laneQueues.postScanQueued = 0;
  laneQueues.compressionQueued = 0;
  const tick2 = await wd.evaluateTick();
  assert.ok(tick2.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_ELASTIC_LANE_REBALANCE'));
  assert.equal(appliedPlans[1].compressionLimit, 2, 'Heavy active builds must throttle compression back to 2');

  const summary = wd.stop();
  assert.equal(supervisorCalls, 0, 'Elastic lane rebalancing must cost 0 LLM tokens');
  assert.equal(summary.elasticLaneRebalances, 2);
});
