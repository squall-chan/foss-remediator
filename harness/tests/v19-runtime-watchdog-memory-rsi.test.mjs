import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  listActiveSubprocesses,
  spawnAsync,
  terminateActiveSubprocess
} from '../lib/exec-async.mjs';
import {
  createSchedulerWatchdog,
  PRIORITY_MODES,
  RETRY_PROFILES,
  SchedulerControlPlane,
  WATCHDOG_DIRECTIVES
} from '../lib/scheduler-watchdog.mjs';
import { WorkStealingQueuePool } from '../lib/work-stealing-scheduler.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { runSleepConsolidation } from '../core/intelligence/memory-consolidator.mjs';
import { synthesizeRuntimeTuningOverlayFromLedger } from '../core/intelligence/rsi-evolver.mjs';
import {
  clearRsiOverlayCache,
  validateRuntimeTuningOverlay
} from '../core/intelligence/rsi-overlay-loader.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('spawnAsync detects real output livelock & Watchdog detects/kills real silent hung subprocess while recording trajectory into SQLite memory', async () => {
  // 1. Output livelock detection on a real child subprocess spinning on identical lines
  const livelockRes = await spawnAsync(
    process.execPath,
    ['-e', 'for (let i = 0; i < 60; i++) console.log("Waiting for maven artifact lock on repo-x...");'],
    {
      timeoutMs: 10_000,
      livelockRepeatThreshold: 12,
      processMeta: { appName: 'livelock-svc', ecosystem: 'java-maven', phase: 'build' }
    }
  );
  assert.equal(livelockRes.hungProcessDetected, true);
  assert.equal(livelockRes.hangKind, 'OUTPUT_LIVELOCK');
  assert.equal(livelockRes.status, 124);

  // 2. Live silent hung subprocess detected & killed by Watchdog -> persisted to SQLite memory_trajectories!
  const tmpDir = makeTmpDir('foss-hung-rsi-');
  const ledger = openCyberLedger(tmpDir);
  try {
    let fakeNow = Date.now();
    const events = [];
    const childPromise = spawnAsync(
      process.execPath,
      ['-e', 'setTimeout(() => {}, 30000);'],
      {
        timeoutMs: 30_000,
        processMeta: { appName: 'hung-maven-svc', repoUrl: 'https://git.corp/org/hung-maven-svc', ecosystem: 'java-maven', phase: 'build' }
      }
    );

    // Wait briefly for child PID to register in ActiveSubprocessRegistry
    let registered = null;
    for (let i = 0; i < 40; i++) {
      registered = listActiveSubprocesses().find((p) => p.appName === 'hung-maven-svc');
      if (registered) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(registered && registered.pid > 0, 'Active child process must be registered');

    const watchdog = createSchedulerWatchdog({
      ledger,
      orgUnit: 'payments-bu',
      runId: 'run-hung-1',
      hungProcessIdleMs: 120_000,
      tickIntervalMs: 0,
      nowFn: () => fakeNow,
      getSchedulerMetrics: () => ({
        activeCount: 1,
        readyCount: 0,
        waitingDagCount: 0,
        activeProcesses: listActiveSubprocesses({ nowMs: fakeNow }).filter((p) => p.appName === 'hung-maven-svc')
      }),
      onKillHungProcess: (proc) => terminateActiveSubprocess(proc.pid, { reason: proc.reason, hangKind: proc.hangKind }),
      onWatchdogEvent: (ev) => events.push(ev)
    });

    // Advance clock past hungProcessIdleMs -> Watchdog kills real child process tree!
    fakeNow = registered.startedAtMs + 135_000;
    await watchdog.evaluateTick();

    const childRes = await childPromise;
    assert.equal(childRes.hungProcessDetected, true);
    assert.equal(childRes.status, 124);
    assert.equal(listActiveSubprocesses().some((p) => p.pid === registered.pid), false, 'Killed PID must be deregistered');

    assert.ok(events.some((e) => e.type === 'WATCHDOG_HUNG_PROCESS_DETECTED' && e.hangKind === 'SILENT_HANG'));
    assert.ok(events.some((e) => e.type === 'WATCHDOG_HUNG_PROCESS_KILLED' && e.pid === registered.pid));

    const summary = watchdog.getSummary();
    assert.equal(summary.hungProcessIncidentsCount, 1);
    assert.ok(summary.runtimeTrajectoriesRecorded >= 1);

    const rtStats = ledger.memory.getRuntimeIncidentSummary();
    assert.equal(rtStats.byType.RUNTIME_HUNG_PROCESS?.total, 1);
    assert.equal(rtStats.byType.RUNTIME_HUNG_PROCESS?.recovered, 1);
  } finally {
    ledger.close();
  }
});

test('Watchdog detects imbalanced/starved queues & JVM monopoly, rebalances, verifies recovery next tick, and records trajectory memory', async () => {
  const tmpDir = makeTmpDir('foss-queue-rsi-');
  const ledger = openCyberLedger(tmpDir);
  try {
    let fakeNow = 1_700_000_000_000;
    const pool = new WorkStealingQueuePool({ nowFn: () => fakeNow });
    // Queue 4 JVM items and 3 lightweight Node items at t=0
    for (let i = 0; i < 4; i++) {
      pool.push({ planNode: { repoUrl: `https://git.corp/jvm-${i}`, ecosystem: 'java-maven' }, job: { appName: `jvm-${i}` } });
    }
    for (let i = 0; i < 3; i++) {
      pool.push({ planNode: { repoUrl: `https://git.corp/node-${i}`, ecosystem: 'node-npm' }, job: { appName: `node-${i}` } });
    }

    // Advance clock by 150s so queued entries enter starvation window!
    fakeNow += 150_000;
    let rebalancedCalls = 0;
    let simulatedImproved = false;
    const events = [];

    const cp = new SchedulerControlPlane({ nowFn: () => fakeNow });
    const watchdog = createSchedulerWatchdog({
      controlPlane: cp,
      ledger,
      orgUnit: 'payments-bu',
      runId: 'run-queue-1',
      queueStarvationMs: 120_000,
      maxJvmConcurrencyShare: 0.75,
      tickIntervalMs: 0,
      nowFn: () => fakeNow,
      getSchedulerMetrics: () => ({
        activeCount: 4,
        readyCount: simulatedImproved ? 0 : pool.size,
        waitingDagCount: 0,
        activeByEcosystem: { 'java-maven': 4 },
        readyByEcosystem: simulatedImproved ? {} : pool.getReadyByEcosystem(),
        workStealing: simulatedImproved
          ? { totalReady: 0, imbalanceRatio: 1, starvedCount: 0, maxQueueWaitMs: 0, overloadedLanes: [], idleLanes: [] }
          : pool.getMetrics({ activeByLane: { JVM_HEAVY: 4 }, nowMs: fakeNow, starvationThresholdMs: 120_000 })
      }),
      onWorkStealRebalance: () => {
        rebalancedCalls += 1;
        return pool.rebalance();
      },
      onWatchdogEvent: (ev) => events.push(ev)
    });

    // Tick 1: detects starvation + JVM monopoly -> switches to FAST_NON_JVM_FIRST & rebalances
    await watchdog.evaluateTick();
    assert.ok(rebalancedCalls >= 1);
    assert.equal(cp.priorityMode, PRIORITY_MODES.FAST_NON_JVM_FIRST);
    assert.ok(events.some((e) => e.type === 'WATCHDOG_QUEUE_IMBALANCE_DETECTED' && e.jvmMonopolyDetected === true));

    // Tick 2: queue drained -> closed-loop verification records verified recovery trajectory!
    simulatedImproved = true;
    fakeNow += 15_000;
    await watchdog.evaluateTick();

    const rtSummary = ledger.memory.getRuntimeIncidentSummary();
    assert.equal(rtSummary.byType.RUNTIME_QUEUE_STARVATION?.total, 1);
    assert.equal(rtSummary.byType.RUNTIME_QUEUE_STARVATION?.recovered, 1);
  } finally {
    ledger.close();
  }
});

test('Watchdog detects faulty runtime handling (handler exceptions, retry thrash loops, wedged dispatcher, auto-reverted directives), consolidates into contrastive memory, and feeds Level-3 RSI runtime tuning overlay', async () => {
  const tmpDir = makeTmpDir('foss-fault-rsi-');
  const overlayDir = path.join(tmpDir, 'rsi-overlays');
  fs.mkdirSync(overlayDir, { recursive: true });
  const ledger = openCyberLedger(tmpDir);
  try {
    let fakeNow = 1_700_100_000_000;
    const events = [];
    let activeWorkers = 0;
    let readyWorkers = 4;

    const cp = new SchedulerControlPlane({ nowFn: () => fakeNow });
    const watchdog = createSchedulerWatchdog({
      controlPlane: cp,
      ledger,
      orgUnit: 'core-banking',
      runId: 'run-fault-1',
      tickIntervalMs: 0,
      effectivenessCheckTicks: 1,
      stallThresholdMs: 60_000,
      nowFn: () => fakeNow,
      getSchedulerMetrics: () => ({
        activeCount: activeWorkers,
        readyCount: readyWorkers,
        waitingDagCount: 0
      }),
      onWatchdogEvent: (ev) => events.push(ev)
    });

    // 1. Trigger identical-signature RETRY_THRASH_LOOP + HANDLER_EXCEPTION via recordFailure / recordRuntimeFault
    watchdog.recordFailure({
      repoUrl: 'https://git.corp/org/svc-a',
      appName: 'svc-a',
      ecosystem: 'java-maven',
      pattern: 'UNKNOWN',
      category: 'APP_DETERMINISTIC',
      error: 'TypeError: Cannot read properties of undefined (reading "version")'
    });
    watchdog.recordFailure({
      repoUrl: 'https://git.corp/org/svc-a',
      appName: 'svc-a',
      ecosystem: 'java-maven',
      pattern: 'UNKNOWN',
      category: 'APP_DETERMINISTIC',
      error: 'TypeError: Cannot read properties of undefined (reading "version")'
    });

    // 2. Run 2 ticks with wedged dispatcher (active=0, ready=4) -> detects RETRY_THRASH_LOOP, HANDLER_EXCEPTION, and SCHEDULER_INVARIANT_FAULT!
    await watchdog.evaluateTick();
    fakeNow += 15_000;
    await watchdog.evaluateTick();

    assert.ok(events.some((e) => e.type === 'WATCHDOG_FAULTY_HANDLING_DETECTED' && e.faultType === 'RETRY_THRASH_LOOP'));
    assert.ok(events.some((e) => e.type === 'WATCHDOG_FAULTY_HANDLING_DETECTED' && e.faultType === 'HANDLER_EXCEPTION'));
    assert.ok(events.some((e) => e.type === 'WATCHDOG_FAULTY_HANDLING_DETECTED' && e.faultType === 'SCHEDULER_INVARIANT_FAULT'));
    assert.ok([RETRY_PROFILES.FAST_FAIL, RETRY_PROFILES.CONSERVATIVE].includes(cp.retryProfile));

    // Dispatcher recovers on tick 3
    activeWorkers = 2;
    readyWorkers = 2;
    fakeNow += 15_000;
    await watchdog.evaluateTick();

    // 3. Seed additional failed & recovered runtime trajectories (simulating an ineffective arm vs winning arm)
    for (let i = 0; i < 3; i++) {
      ledger.memory.recordRuntimeIncidentTrajectory({
        runId: `run-hist-${i}`,
        orgUnit: 'core-banking',
        ecosystem: 'java-maven',
        incidentType: 'HUNG_PROCESS',
        mitigationAction: 'KILL_AND_EXTEND_TIMEOUT_RETRY',
        failedMitigations: ['KILL_HUNG_PROCESS_TREE_AND_REQUEUE'],
        recovered: true,
        durationMs: 45_000,
        detail: 'Killed hung process and extended timeout 1.5x -> green build'
      });
      ledger.memory.recordRuntimeIncidentTrajectory({
        runId: `run-hist-fail-${i}`,
        orgUnit: 'core-banking',
        ecosystem: 'java-maven',
        incidentType: 'HUNG_PROCESS',
        mitigationAction: 'KILL_HUNG_PROCESS_TREE_AND_REQUEUE',
        recovered: false,
        durationMs: 90_000,
        detail: 'Immediate retry without timeout extension hung again'
      });
    }
    for (let i = 0; i < 2; i++) {
      ledger.memory.recordRuntimeIncidentTrajectory({
        runId: `run-imb-${i}`,
        orgUnit: 'core-banking',
        ecosystem: 'java-maven',
        incidentType: 'QUEUE_IMBALANCE',
        mitigationAction: 'REORDER_FAST_NON_JVM_FIRST',
        recovered: true,
        durationMs: 12_000,
        detail: 'Reordered non-JVM queues ahead of heavy JVM batch'
      });
    }

    // 4. Run Sleep Consolidation -> distills Contrastive Runtime Strategy Cards (`ORG_UNIT` scoped, NEVER GLOBAL_LIB!)
    const cons = await runSleepConsolidation(ledger, { promoteGlobalThreshold: 1 });
    assert.equal(cons.consolidated, true);
    assert.ok(cons.strategiesCreated >= 1);
    assert.equal(cons.promotedToGlobal, 0, 'Operational runtime cards must stay strictly ORG_UNIT scoped');

    // 5. Verify Level-2 memory recall ranks proven winning arm #1 and flags failed decoy arm in avoidActions!
    const recalled = ledger.memory.recallRuntimeMitigationPrior({
      incidentType: 'HUNG_PROCESS',
      ecosystem: 'java-maven',
      orgUnit: 'core-banking',
      candidateArms: ['KILL_HUNG_PROCESS_TREE_AND_REQUEUE', 'KILL_AND_EXTEND_TIMEOUT_RETRY']
    });
    assert.equal(recalled.recommendedArm, 'KILL_AND_EXTEND_TIMEOUT_RETRY');
    assert.ok(recalled.avoidActions.includes('KILL_HUNG_PROCESS_TREE_AND_REQUEUE'));
    assert.ok(recalled.recommendedCards.length >= 1);

    // 6. Synthesize Level-3 RSI `runtime-tuning-overlay.json` directly from runtime trajectories!
    const synth = synthesizeRuntimeTuningOverlayFromLedger(ledger, { minSamples: 5 });
    assert.ok(synth.overlayPayload, 'Must synthesize bounded runtime tuning overlay from runtime trajectories');
    assert.ok(synth.telemetry.runtimeIncidents.hungProcessCount >= 3);
    assert.ok(synth.telemetry.runtimeIncidents.queueImbalanceCount >= 2);
    assert.ok(synth.telemetry.runtimeIncidents.faultyHandlingCount >= 2);

    const fence = validateRuntimeTuningOverlay(synth.overlayPayload);
    assert.equal(fence.valid, true, `Overlay must pass Policy Fence: ${fence.violations.join('; ')}`);
    assert.equal(fence.sanitizedTuning.hungProcessIdleMs, 180_000);
    assert.equal(fence.sanitizedTuning.queueImbalanceThreshold, 1.6);
    assert.equal(fence.sanitizedTuning.watchdogIntervalMs, 10_000);
    assert.equal(fence.sanitizedTuning.maxJvmConcurrencyShare, 0.65);

    // 7. Write human-approved overlay and prove a new Watchdog automatically loads the RSI-learned knobs!
    clearRsiOverlayCache();
    fs.writeFileSync(
      path.join(overlayDir, 'runtime-tuning-overlay.json'),
      JSON.stringify(synth.overlayPayload, null, 2),
      'utf8'
    );
    const tunedWatchdog = createSchedulerWatchdog({
      ledger,
      orgUnit: 'core-banking',
      rsiOverlayDir: overlayDir
    });
    const tunedSummary = tunedWatchdog.getSummary();
    assert.equal(tunedSummary.hungProcessIdleMs, 180_000);
    assert.equal(tunedSummary.queueImbalanceThreshold, 1.6);
    assert.equal(tunedSummary.tickIntervalMs, 10_000);
  } finally {
    clearRsiOverlayCache();
    ledger.close();
  }
});
