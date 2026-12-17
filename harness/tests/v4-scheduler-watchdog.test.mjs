import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { emitWakeUpEvent, formatCoalescedWakePrompt, readPendingWakeQueue } from '../lib/opencode-v1-wakeup.mjs';
import {
  AdaptiveConcurrencyController,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { FAILURE_PATTERNS } from '../lib/resilience.mjs';
import {
  PRIORITY_MODES,
  RETRY_PROFILES,
  SchedulerControlPlane,
  WATCHDOG_DIRECTIVES,
  createSchedulerWatchdog,
  validateControlPlanePatch
} from '../lib/scheduler-watchdog.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakePlan(apps = [], edges = []) {
  const byWave = new Map();
  const dsCount = new Map();
  for (const e of edges) {
    dsCount.set(e.upstreamRepoUrl, (dsCount.get(e.upstreamRepoUrl) || 0) + 1);
  }
  for (const a of apps) {
    const wi = a.waveIndex ?? 0;
    if (!byWave.has(wi)) byWave.set(wi, []);
    byWave.get(wi).push({
      repoUrl: a.repoUrl,
      appName: a.appName,
      ecosystem: a.ecosystem || 'java-maven',
      isParentOrBomRepo: Boolean(a.isParentOrBomRepo),
      produces: a.produces || [],
      upstreamDeps: [],
      downstreamCount: dsCount.get(a.repoUrl) || 0,
      criticalPathDepth: a.criticalPathDepth ?? (dsCount.get(a.repoUrl) ? 1 : 0),
      graphPriorityScore: a.graphPriorityScore ?? 0,
      estimatedMemoryMb: a.ecosystem === 'java-maven' ? 1536 : 512
    });
  }
  const waves = Array.from(byWave.entries())
    .sort((x, y) => x[0] - y[0])
    .map(([waveIndex, repos]) => ({
      waveIndex,
      label: `Wave ${waveIndex}`,
      recommendedConcurrency: 6,
      repos
    }));
  return {
    strategy: waves.length > 1 ? 'ADAPTIVE_DAG_WAVES' : 'PARALLEL_SINGLE_WAVE',
    totalRepos: apps.length,
    totalWaves: waves.length,
    totalDependencyEdges: edges.length,
    maxConcurrency: 6,
    edges,
    brokenCycleEdges: [],
    waves
  };
}

test('wd-1: Tier-1 deterministic watchdog damps AIMD sawtooth oscillation at 0 LLM tokens', async () => {
  let now = 1_000_000;
  let supervisorCalls = 0;
  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 8,
    systemProbe: () => ({ cpuCount: 16, totalMemMb: 32768, freeMemMb: 28000, loadAvg1m: 1 })
  });
  const cp = new SchedulerControlPlane({ nowFn: () => now });
  const wd = createSchedulerWatchdog({
    controlPlane: cp,
    controller,
    tickIntervalMs: 0,
    sawtoothWindowMs: 300_000,
    sawtoothMinFlips: 3,
    diskProbe: () => ({ freeDiskMb: 20_000 }),
    getSchedulerMetrics: () => ({ activeCount: 2, readyCount: 5, waitingDagCount: 0 }),
    supervisorCallback: async () => {
      supervisorCalls += 1;
      return null;
    },
    nowFn: () => now
  });

  // Record stable green completion at concurrency 4, then sawtooth flips 8->4->5->3->4
  wd.recordCompletion({ repoUrl: 'app-0', appName: 'app-0', currentLimit: 4 });
  now += 5_000;
  wd.recordConcurrencyFlip({ type: 'THROTTLE_DOWN', from: 8, to: 4 });
  now += 5_000;
  wd.recordConcurrencyFlip({ type: 'RAMP_UP', from: 4, to: 5 });
  now += 5_000;
  wd.recordConcurrencyFlip({ type: 'THROTTLE_DOWN', from: 5, to: 3 });
  now += 5_000;
  wd.recordConcurrencyFlip({ type: 'RAMP_UP', from: 3, to: 4 });

  const tick = await wd.evaluateTick();
  assert.ok(tick.tickEvents.some((e) => e.type === 'TIER1_SAWTOOTH_DAMPED'));
  assert.equal(cp.globalCeiling, 4, 'Must clamp globalCeiling to last stable green concurrency');
  assert.equal(supervisorCalls, 0, 'Tier-1 sawtooth damping must use 0 LLM tokens');
  wd.stop();
});

test('wd-2: Tier-1 correlated 503 storm pause-and-probe auto-resumes when healthy & 401 SSO storm emits 1 crisp alert', async () => {
  // 2A: Correlated 503 storm -> pauses launches, then health probe returns healthy -> auto-resumes!
  let now = 2_000_000;
  let healthy = false;
  let kicked = 0;
  const cp = new SchedulerControlPlane({ nowFn: () => now });
  const wd = createSchedulerWatchdog({
    controlPlane: cp,
    tickIntervalMs: 0,
    stormWindowMs: 120_000,
    stormMinApps: 3,
    diskProbe: () => ({ freeDiskMb: 20_000 }),
    getSchedulerMetrics: () => ({ activeCount: 0, readyCount: 10, waitingDagCount: 0 }),
    onHealthProbe: async () => ({ healthy }),
    onKickLaunch: () => {
      kicked += 1;
    },
    nowFn: () => now
  });

  for (let i = 1; i <= 3; i++) {
    wd.recordFailure({
      repoUrl: `repo-${i}`,
      appName: `app-${i}`,
      pattern: FAILURE_PATTERNS.UPSTREAM_5XX_BURST,
      category: 'INFRA_PRESSURE',
      error: 'HTTP 503 Service Unavailable from internal Nexus'
    });
  }

  const t1 = await wd.evaluateTick();
  assert.ok(t1.tickEvents.some((e) => e.type === 'TIER1_INFRA_STORM_PAUSED'));
  assert.equal(cp.isLaunchPaused(now), true, 'Must pause launches during correlated 503 storm');

  // Health probe turns healthy -> next tick automatically resumes launches!
  healthy = true;
  now += 5_000;
  const t2 = await wd.evaluateTick();
  assert.ok(t2.tickEvents.some((e) => e.type === 'TIER1_RESUMED_LAUNCHES'));
  assert.equal(cp.isLaunchPaused(now), false);
  assert.ok(kicked >= 1, 'Must kick launch() immediately upon auto-resume');
  wd.stop();

  // 2B: Correlated 401 SSO expiry across 3 apps -> pauses & emits ONE single human alert!
  const alerts = [];
  const cpAuth = new SchedulerControlPlane({ nowFn: () => now });
  const wdAuth = createSchedulerWatchdog({
    controlPlane: cpAuth,
    tickIntervalMs: 0,
    stormMinApps: 3,
    diskProbe: () => ({ freeDiskMb: 20_000 }),
    getSchedulerMetrics: () => ({ activeCount: 0, readyCount: 25, waitingDagCount: 0 }),
    onWakeAgent: (ev) => alerts.push(ev),
    nowFn: () => now
  });
  for (let i = 1; i <= 3; i++) {
    wdAuth.recordFailure({
      repoUrl: `sso-repo-${i}`,
      appName: `sso-app-${i}`,
      pattern: FAILURE_PATTERNS.POISON_PILL_DETERMINISTIC,
      error: 'HTTP 401 Unauthorized: corporate SSO token expired'
    });
  }
  const tAuth = await wdAuth.evaluateTick();
  assert.ok(tAuth.tickEvents.some((e) => e.type === 'TIER1_AUTH_STORM_SINGLE_ALERT'));
  assert.equal(cpAuth.humanEscalationActive, true);
  assert.equal(cpAuth.isLaunchPaused(now), true);
  assert.equal(alerts.length, 1, 'Must emit ONE single crisp SSO alert instead of flooding DLQ');
  assert.equal(alerts[0].failurePattern, 'AUTH_TOKEN_EXPIRED_401');
  wdAuth.stop();
});

test('wd-3: Tier-1 disk-space emergency drain disables prefetch, flushes cleanup, clamps concurrency=1, recovers, and kicks starved queue', async () => {
  let now = 3_000_000;
  let freeDiskMb = 900; // < 2048MB threshold!
  let cleanupFlushes = 0;
  let kicks = 0;

  const cp = new SchedulerControlPlane({ speculativePrefetchEnabled: true, nowFn: () => now });
  const wd = createSchedulerWatchdog({
    controlPlane: cp,
    tickIntervalMs: 0,
    diskMinFreeMb: 2048,
    diskProbe: () => ({ freeDiskMb }),
    getSchedulerMetrics: () => ({ activeCount: 0, readyCount: 4, waitingDagCount: 0 }),
    onFlushCleanup: () => {
      cleanupFlushes += 1;
    },
    onKickLaunch: () => {
      kicks += 1;
    },
    nowFn: () => now
  });

  const t1 = await wd.evaluateTick();
  assert.ok(t1.tickEvents.some((e) => e.type === 'TIER1_DISK_EMERGENCY_DRAIN'));
  assert.equal(cp.speculativePrefetchEnabled, false, 'Must disable speculative Git pre-cloning under low disk');
  assert.equal(cp.globalCeiling, 1, 'Must clamp concurrency to 1 under disk pressure');
  assert.ok(cleanupFlushes >= 1, 'Must trigger immediate workspace cleanup flush');
  assert.ok(kicks >= 1, 'Must also unstick starved readyQueue when activeCount === 0');

  // Disk recovers > 1.25x threshold -> prefetch & ceiling restore cleanly!
  freeDiskMb = 5000;
  now += 15_000;
  const t2 = await wd.evaluateTick();
  assert.ok(t2.tickEvents.some((e) => e.type === 'TIER1_DISK_RECOVERED'));
  assert.equal(cp.speculativePrefetchEnabled, true);
  assert.equal(cp.globalCeiling, null);
  wd.stop();
});

test('wd-4: Tier-2 supervisor enforces safety fence, applies per-ecosystem caps + FAST_NON_JVM_FIRST, and unblocks stalled Parent BOM live in DAG scheduler', async () => {
  // 4A: Deterministic Policy Fence hard-blocks any attempt to disable GR-001..GR-010 / verifyBuild / STOP-003!
  const evilPatch = validateControlPlanePatch(
    {
      directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
      globalCeiling: 99,
      verifyBuild: false,
      disableGr002: true
    },
    { headroomMax: 8 }
  );
  assert.equal(evilPatch.valid, false);
  assert.ok(evilPatch.violations.some((v) => /HARD SECURITY INVARIANT VIOLATION/.test(v)));

  // Valid patch clamps numeric bounds strictly into [1, headroomMax] & [1.0, 3.0]
  const clampedCap = validateControlPlanePatch(
    { directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP, globalCeiling: 99, ecosystemCaps: { 'java-maven': 2 } },
    { headroomMax: 6 }
  );
  assert.equal(clampedCap.valid, true);
  assert.equal(clampedCap.sanitized.globalCeiling, 6);
  assert.equal(clampedCap.sanitized.ecosystemCaps['java-maven'], 2);

  // 4B: Live DAG integration — Wave 0 Parent BOM stalls while blocking 3 Wave 1 consumers;
  // Tier-2 supervisor issues UNBLOCK_STALLED_DAG_NODE + ecosystemCaps + FAST_NON_JVM_FIRST live!
  const apps = [
    { repoUrl: 'https://git/corp-parent', appName: 'corp-parent', ecosystem: 'java-maven', waveIndex: 0, isParentOrBomRepo: true, produces: ['com.hkbank:corp-parent'] },
    { repoUrl: 'https://git/svc-java-1', appName: 'svc-java-1', ecosystem: 'java-maven', waveIndex: 1 },
    { repoUrl: 'https://git/svc-java-2', appName: 'svc-java-2', ecosystem: 'java-maven', waveIndex: 1 },
    { repoUrl: 'https://git/svc-py-1', appName: 'svc-py-1', ecosystem: 'python-pip', waveIndex: 1 }
  ];
  const edges = [
    { upstreamRepoUrl: 'https://git/corp-parent', downstreamRepoUrl: 'https://git/svc-java-1', artifactKey: 'com.hkbank:corp-parent' },
    { upstreamRepoUrl: 'https://git/corp-parent', downstreamRepoUrl: 'https://git/svc-java-2', artifactKey: 'com.hkbank:corp-parent' },
    { upstreamRepoUrl: 'https://git/corp-parent', downstreamRepoUrl: 'https://git/svc-py-1', artifactKey: 'com.hkbank:corp-parent' }
  ];
  const plan = makeFakePlan(apps, edges);
  const itemsByRepoUrl = new Map(apps.map((a) => [a.repoUrl, { ...a, rows: [] }]));
  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 4,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 32768, freeMemMb: 28000, loadAvg1m: 1 })
  });

  let releaseParent = null;
  let parentStartedResolve = null;
  const parentStarted = new Promise((r) => {
    parentStartedResolve = r;
  });
  let wdRef = null;
  let now = 5_000_000;
  let peakJavaActive = 0;
  let curJavaActive = 0;
  const downstreamOrder = [];
  let supervisorInvocations = 0;

  const execPromise = executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl,
    controller,
    verifyBuild: true,
    enableWatchdog: true,
    watchdogNowFn: () => now,
    watchdogDiskProbe: () => ({ freeDiskMb: 20_000 }),
    watchdogOptions: {
      tickIntervalMs: 0,
      upstreamStallMs: 10_000,
      supervisorCooldownMs: 60_000
    },
    onWatchdogReady: (wd) => {
      wdRef = wd;
    },
    watchdogSupervisor: async (packet) => {
      supervisorInvocations += 1;
      assert.equal(packet.anomalyType, 'CRITICAL_DAG_BOTTLENECK');
      return {
        patches: [
          // Adversarial unsafe patch mixed in -> MUST be rejected while valid patches apply!
          { directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP, globalCeiling: 4, skipTests: true },
          {
            directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
            ecosystemCaps: { 'java-maven': 2, 'python-pip': 4 },
            rationale: 'Cap heavy Java builds while letting Python finish fast'
          },
          {
            directive: WATCHDOG_DIRECTIVES.REORDER_EXECUTION_PLAN,
            priorityMode: PRIORITY_MODES.FAST_NON_JVM_FIRST,
            rationale: 'Run fast Python app before heavy Java monoliths'
          },
          {
            directive: WATCHDOG_DIRECTIVES.UNBLOCK_STALLED_DAG_NODE,
            upstreamRepoUrl: 'https://git/corp-parent',
            fallbackStatus: 'BLOCKED_UPSTREAM_TACTICAL_OVERRIDE',
            rationale: 'Release 3 waiting consumers under tactical override while corp-parent finishes'
          }
        ]
      };
    },
    workerFn: async ({ job, upstreamOutcomes }) => {
      if (job.appName === 'corp-parent') {
        curJavaActive += 1;
        peakJavaActive = Math.max(peakJavaActive, curJavaActive);
        parentStartedResolve();
        await new Promise((r) => {
          releaseParent = r;
        });
        curJavaActive -= 1;
        return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
      }
      downstreamOrder.push(job.appName);
      assert.ok(upstreamOutcomes['com.hkbank:corp-parent'], 'Downstream must receive synthesized tactical upstream outcome');
      if (job.ecosystem === 'java-maven') {
        curJavaActive += 1;
        peakJavaActive = Math.max(peakJavaActive, curJavaActive);
        await new Promise((r) => setTimeout(r, 25));
        curJavaActive -= 1;
      } else {
        await new Promise((r) => setTimeout(r, 5));
      }
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });

  // Wait until corp-parent is running, advance virtual clock past upstreamStallMs, and evaluate 1 watchdog tick!
  await parentStarted;
  now += 25_000;
  await wdRef.evaluateTick();

  // Wait briefly so downstream consumers launch WHILE corp-parent is still blocked!
  await new Promise((r) => setTimeout(r, 60));
  releaseParent();

  const out = await execPromise;
  assert.equal(out.results.length, 4);
  assert.equal(supervisorInvocations, 1);
  assert.equal(out.watchdogSummary.rejectedPatchesCount, 1, 'Must reject unsafe skipTests patch');
  assert.ok(out.watchdogSummary.tier2InterventionsCount >= 2);
  assert.equal(downstreamOrder[0], 'svc-py-1', 'FAST_NON_JVM_FIRST must launch Python consumer ahead of Java consumers');
  assert.ok(peakJavaActive <= 2, `java-maven ecosystem cap (2) must be enforced live (peak=${peakJavaActive})`);
});

test('wd-5: Tier-2 closed-loop auto-revert rolls back ineffective overrides & headless anomaly emits OpenCode v1.19.x wake-up packet', async () => {
  // 5A: Closed-loop effectiveness auto-revert!
  let now = 6_000_000;
  const cp = new SchedulerControlPlane({ nowFn: () => now });
  const wd = createSchedulerWatchdog({
    controlPlane: cp,
    tickIntervalMs: 0,
    stallThresholdMs: 60_000,
    effectivenessCheckTicks: 2,
    supervisorCooldownMs: 300_000,
    diskProbe: () => ({ freeDiskMb: 20_000 }),
    getSchedulerMetrics: () => ({ activeCount: 1, readyCount: 5, waitingDagCount: 0 }),
    supervisorCallback: async () => ({
      directive: WATCHDOG_DIRECTIVES.UPDATE_RETRY_POLICY,
      profile: RETRY_PROFILES.CONSERVATIVE,
      timeoutMultiplier: 2.0,
      rationale: 'Try conservative retry profile during stall'
    }),
    nowFn: () => now
  });

  // Stall past threshold -> Tier-2 applies CONSERVATIVE + 2.0x timeout
  now += 70_000;
  await wd.evaluateTick();
  assert.equal(cp.retryProfile, RETRY_PROFILES.CONSERVATIVE);
  assert.equal(cp.timeoutMultiplier, 2.0);

  // Simulate continued failure + 0 completions across 2 ticks -> MUST AUTO-REVERT!
  wd.recordFailure({ repoUrl: 'r1', appName: 'a1', pattern: FAILURE_PATTERNS.APP_TIMEOUT_HANG, category: 'INFRA_PRESSURE', error: 'timeout' });
  now += 30_000;
  await wd.evaluateTick();
  now += 30_000;
  const revTick = await wd.evaluateTick();

  assert.ok(revTick.tickEvents.some((e) => e.type === 'TIER2_PATCH_AUTO_REVERTED'));
  assert.equal(cp.retryProfile, RETRY_PROFILES.NORMAL, 'Ineffective Tier-2 override must auto-revert to NORMAL');
  assert.equal(cp.timeoutMultiplier, 1.0, 'Ineffective timeoutMultiplier must auto-revert to 1.0');
  assert.equal(wd.getSummary().autoRevertsCount, 1);
  wd.stop();

  // 5B: Headless batch mode (no inline supervisorCallback) -> emits bounded Turn-1 wake-up onto OpenCode v1.19.x wake bus!
  const wakeDir = mkTmp('foss-wd5-wake-');
  try {
    let wakeNow = 7_000_000;
    const cpHeadless = new SchedulerControlPlane({ nowFn: () => wakeNow });
    const wakeEvents = [];
    const wdHeadless = createSchedulerWatchdog({
      controlPlane: cpHeadless,
      tickIntervalMs: 0,
      stallThresholdMs: 30_000,
      diskProbe: () => ({ freeDiskMb: 20_000 }),
      getSchedulerMetrics: () => ({
        activeCount: 1,
        readyCount: 8,
        waitingDagCount: 0,
        readyByEcosystem: { 'java-maven': 6, 'python-pip': 2 }
      }),
      onWakeAgent: (ev) => wakeEvents.push(ev),
      nowFn: () => wakeNow
    });

    wakeNow += 40_000;
    await wdHeadless.evaluateTick();
    assert.equal(wakeEvents.length, 1);
    assert.equal(wakeEvents[0].eventType, 'WATCHDOG_INTERVENTION_NEEDED');
    assert.equal(wakeEvents[0].failurePattern, 'GLOBAL_STALL_DETECTED');

    await emitWakeUpEvent({ wakeDir, ...wakeEvents[0] });
    const pending = readPendingWakeQueue(wakeDir);
    const prompt = formatCoalescedWakePrompt(pending);
    assert.match(prompt, /SCHEDULER WATCHDOG ANOMALY/);
    assert.match(prompt, /GLOBAL_STALL_DETECTED/);
    assert.match(prompt, /java-maven/);
    wdHeadless.stop();
  } finally {
    fs.rmSync(wakeDir, { recursive: true, force: true });
  }
});
