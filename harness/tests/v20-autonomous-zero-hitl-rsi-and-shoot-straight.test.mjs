import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { openCyberLedger } from '../lib/ledger-store.mjs';
import { RECOVERY_ACTIONS, validateRecoveryHypothesis } from '../lib/build-failure-recovery.mjs';
import { DYNAMIC_PIVOTS, validateStrategyPivotDirective } from '../lib/dynamic-remediation-loop.mjs';
import { createSchedulerWatchdog, SchedulerControlPlane } from '../lib/scheduler-watchdog.mjs';
import {
  rollbackAutoPromotedOverlaysIfRegressed,
  runAutonomousRsiCycle,
  runOfflineRsiEvolution
} from '../core/intelligence/rsi-evolver.mjs';
import {
  clearRsiOverlayCache,
  loadRsiRuntimeTuningOverlay
} from '../core/intelligence/rsi-overlay-loader.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('v20-1: buildAntiRepeatFailureBlocklist & resolveOptimalTrajectoryFastPath skip failed/quarantined versions (ignoring transient infra) and shoot straight to best verified trajectory at 0 tokens', () => {
  const dir = makeTmpDir('foss-v20-fastpath-');
  const ledger = openCyberLedger(dir);
  try {
    const pkg = 'com.fasterxml.jackson.core:jackson-databind';

    // 1. Seed a real deterministic failed version (MUST be blocked) + a transient infra blip (MUST NOT be blocked)
    ledger.recordNegativeRepairAttempt({
      applicationId: 'payments-api',
      ecosystem: 'java-maven',
      errorSignatureId: 'sig-jackson-bincompat',
      packageKey: pkg,
      attemptedVersion: '2.15.1',
      attemptedAction: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
      rejectionReason: 'NoSuchMethodError on JsonMapper',
      outcomeType: 'BUILD_FAILED',
      isTransientInfra: false
    });
    ledger.recordNegativeRepairAttempt({
      applicationId: 'payments-api',
      ecosystem: 'java-maven',
      errorSignatureId: 'sig-jackson-bincompat',
      packageKey: pkg,
      attemptedVersion: '2.15.2',
      attemptedAction: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
      rejectionReason: 'HTTP 503 Nexus restart',
      outcomeType: 'TRANSIENT_INFRA',
      isTransientInfra: true
    });

    // 2. Seed a QUARANTINED strategy (MUST be blocked) and an ACTIVE oracle-verified winning strategy (MUST be chosen)
    ledger.memory.upsertStrategyCard({
      strategyId: 'strat-bad-2150',
      ecosystem: 'java-maven',
      packageKey: pkg,
      errorArchetype: 'COMPANION_VERSION_SKEW',
      errorSignatureId: 'sig-jackson-bincompat',
      scope: 'ORG_UNIT',
      orgUnit: 'retail-banking',
      title: 'Broken 2.15.0 alignment',
      winningPattern: 'Avoid 2.15.0',
      antiPatternWarning: 'Fails tests',
      executableRecipe: {
        action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
        changes: [{ packageKey: pkg, targetVersion: '2.15.0' }]
      },
      oracleProof: { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true }
    });
    ledger.db.prepare(`UPDATE memory_strategies SET status = 'QUARANTINED', consecutive_failures = 3 WHERE strategy_id = 'strat-bad-2150'`).run();

    ledger.memory.upsertStrategyCard({
      strategyId: 'strat-win-2154',
      ecosystem: 'java-maven',
      packageKey: pkg,
      errorArchetype: 'COMPANION_VERSION_SKEW',
      errorSignatureId: 'sig-jackson-bincompat',
      scope: 'ORG_UNIT',
      orgUnit: 'retail-banking',
      title: 'Align jackson-databind + annotations to 2.15.4',
      winningPattern: 'Bump jackson-databind & jackson-annotations atomically to 2.15.4',
      antiPatternWarning: 'Avoid 2.15.1 companion skew',
      executableRecipe: {
        action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
        changes: [
          { packageKey: pkg, targetVersion: '2.15.4' },
          { packageKey: 'com.fasterxml.jackson.core:jackson-annotations', targetVersion: '2.15.4' }
        ]
      },
      oracleProof: { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true }
    });
    ledger.db.prepare(`UPDATE memory_strategies SET success_count = 5, alpha = 6, beta = 1, status = 'ACTIVE' WHERE strategy_id = 'strat-win-2154'`).run();

    // 3. Seed Bandit stats: 1 winning pivot arm + 1 chronically failing arm (0/4 -> 0% <= 25%)
    for (let i = 0; i < 4; i++) {
      ledger.memory.recordBanditOutcome({
        contextBucket: 'java-maven|COMPANION_VERSION_SKEW',
        armType: 'OODA_PIVOT',
        armId: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
        succeeded: true,
        durationMs: 25_000
      });
      ledger.memory.recordBanditOutcome({
        contextBucket: 'java-maven|COMPANION_VERSION_SKEW',
        armType: 'OODA_PIVOT',
        armId: DYNAMIC_PIVOTS.PIVOT_SPLIT_BATCH,
        succeeded: false,
        durationMs: 60_000
      });
    }

    // 4. Seed Repo DNA profile
    ledger.memory.updateRepoProfile('payments-api', {
      orgUnit: 'retail-banking',
      ecosystem: 'java-maven',
      learnedRuntime: { runtimeKind: 'jdk', version: '21' },
      buildDurationMs: 22_000,
      buildPassed: true
    });

    const blocklist = ledger.memory.buildAntiRepeatFailureBlocklist({
      ecosystem: 'java-maven',
      packageKey: pkg,
      errorSignatureId: 'sig-jackson-bincompat',
      orgUnit: 'retail-banking',
      priorPasses: [{ passNumber: 1, pivotDirective: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT, errorSignatureId: 'sig-jackson-bincompat', reverted: true }]
    });
    assert.ok(blocklist.blockedVersionPairs.includes(`${pkg}@2.15.1`), 'failed 2.15.1 must be blocked');
    assert.ok(blocklist.blockedVersionPairs.includes(`${pkg}@2.15.0`), 'quarantined 2.15.0 must be blocked');
    assert.ok(!blocklist.blockedVersionPairs.includes(`${pkg}@2.15.2`), 'transient infra 2.15.2 must NOT be permanently blocked');
    assert.ok(blocklist.blockedPivots.includes(DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT), 'failed session pivot must be blocked');

    const fastPath = ledger.memory.resolveOptimalTrajectoryFastPath({
      ecosystem: 'java-maven',
      packageKey: pkg,
      errorArchetype: 'COMPANION_VERSION_SKEW',
      errorSignatureId: 'sig-jackson-bincompat',
      orgUnit: 'retail-banking',
      applicationId: 'payments-api',
      candidateArms: [
        DYNAMIC_PIVOTS.PIVOT_SPLIT_BATCH,
        DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
        DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT
      ],
      priorPasses: [{ passNumber: 1, pivotDirective: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT, errorSignatureId: 'sig-jackson-bincompat', reverted: true }]
    });

    assert.equal(fastPath.shootStraight, true);
    assert.equal(fastPath.bestStrategy?.strategyId, 'strat-win-2154');
    assert.equal(fastPath.rankedArms[0]?.armId, DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT);
    assert.ok(!fastPath.rankedArms.some((a) => a.armId === DYNAMIC_PIVOTS.PIVOT_SPLIT_BATCH), 'chronically failing 0/4 arm must be pruned');
    assert.ok(!fastPath.rankedArms.some((a) => a.armId === DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT), 'session-failed pivot must be pruned');
    assert.equal(fastPath.repoDna?.learnedRuntime?.runtimeKind, 'jdk');
    assert.equal(fastPath.repoDna?.learnedRuntime?.version, '21');
  } finally {
    ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v20-2: validateRecoveryHypothesis & validateStrategyPivotDirective deterministically enforce ANTI_REPEAT_FAILURE_BLOCKED while allowing new candidates & transient infra retries', () => {
  const pkg = 'org.apache.commons:commons-text';
  const menu = {
    [pkg]: {
      installedVersion: '1.9.0',
      minSafeFixFloor: '1.10.0',
      minFixFloor: '1.10.0',
      sameMajorCandidateLadder: ['1.10.0', '1.11.0', '1.12.0'],
      quarantinedVersions: []
    }
  };
  const basePacket = {
    errorSignatureId: 'sig-test-fail-01',
    verifiedCandidateMenu: menu,
    appliedCves: [{ cveId: 'CVE-2022-42889', packageKey: pkg, installedVersion: '1.9.0', minSameMajorFixFloor: '1.10.0' }],
    negativeRepairMemory: [
      {
        packageKey: pkg,
        attemptedVersion: '1.10.0',
        attemptedAction: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR,
        outcomeType: 'BUILD_FAILED',
        rejectionReason: 'Binary incompatibility in StringSubstitutor',
        isTransientInfra: false
      },
      {
        packageKey: pkg,
        attemptedVersion: '1.11.0',
        attemptedAction: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR,
        outcomeType: 'TRANSIENT_INFRA',
        rejectionReason: 'Temporary 503',
        isTransientInfra: true
      }
    ],
    priorPassesSummary: [
      {
        passNumber: 2,
        pivotDirective: DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER,
        errorSignatureId: 'sig-test-fail-01',
        buildStatus: 'BUILD_FAILED',
        reverted: true
      }
    ]
  };

  // 1. Recovery Hypothesis: repeating failed 1.10.0 -> HARD BLOCKED
  const repeatRec = validateRecoveryHypothesis({
    hypothesis: { action: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR, changes: [{ packageKey: pkg, targetVersion: '1.10.0' }] },
    packet: basePacket
  });
  assert.equal(repeatRec.valid, false);
  assert.ok(repeatRec.violations.some((v) => v.includes('ANTI_REPEAT_FAILURE_BLOCKED')));

  // 2. Recovery Hypothesis: transient infra 1.11.0 and brand-new 1.12.0 -> ALLOWED
  const transientRec = validateRecoveryHypothesis({
    hypothesis: { action: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR, changes: [{ packageKey: pkg, targetVersion: '1.11.0' }] },
    packet: basePacket
  });
  assert.equal(transientRec.valid, true);
  const freshRec = validateRecoveryHypothesis({
    hypothesis: { action: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR, changes: [{ packageKey: pkg, targetVersion: '1.12.0' }] },
    packet: basePacket
  });
  assert.equal(freshRec.valid, true);

  // 3. Recovery Hypothesis: antiRepeatBlocklist blocks repeated non-version action, but NEVER blocks STOP_AND_ESCALATE
  const blockedRecAction = validateRecoveryHypothesis({
    hypothesis: {
      action: RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX,
      fileEdits: [{ path: 'src/App.java', target: 'a()', replacement: 'b()' }]
    },
    packet: basePacket,
    antiRepeatBlocklist: { blockedActions: [RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX], reasons: { SURGICAL_CALLSITE_FIX: 'already failed' } }
  });
  assert.equal(blockedRecAction.valid, false);
  assert.ok(blockedRecAction.violations.some((v) => v.includes('ANTI_REPEAT_FAILURE_BLOCKED')));
  const stopRec = validateRecoveryHypothesis({
    hypothesis: { action: RECOVERY_ACTIONS.STOP_AND_ESCALATE },
    packet: basePacket,
    antiRepeatBlocklist: { blockedActions: [RECOVERY_ACTIONS.STOP_AND_ESCALATE] }
  });
  assert.equal(stopRec.valid, true);

  // 4. OODA Strategy Pivot: repeating failed version 1.10.0 -> HARD BLOCKED
  const repeatPivotVer = validateStrategyPivotDirective({
    directive: {
      pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
      changes: [{ packageKey: pkg, targetVersion: '1.10.0' }]
    },
    packet: basePacket
  });
  assert.equal(repeatPivotVer.valid, false);
  assert.ok(repeatPivotVer.violations.some((v) => v.includes('ANTI_REPEAT_FAILURE_BLOCKED')));

  // 5. OODA Strategy Pivot: repeating identical parameterless pivot under identical errorSignatureId -> HARD BLOCKED
  const repeatPivotNoChg = validateStrategyPivotDirective({
    directive: { pivot: DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER },
    packet: basePacket
  });
  assert.equal(repeatPivotNoChg.valid, false);
  assert.ok(repeatPivotNoChg.violations.some((v) => v.includes('ANTI_REPEAT_FAILURE_BLOCKED')));

  // 6. OODA Strategy Pivot: NEW candidate version 1.12.0 & terminal TERMINATE_PARTIAL_OR_ESCALATE -> ALLOWED
  const freshPivotVer = validateStrategyPivotDirective({
    directive: {
      pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
      changes: [{ packageKey: pkg, targetVersion: '1.12.0' }]
    },
    packet: basePacket
  });
  assert.equal(freshPivotVer.valid, true);
  const termPivot = validateStrategyPivotDirective({
    directive: { pivot: DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE },
    packet: basePacket,
    antiRepeatBlocklist: { blockedPivots: [DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE] }
  });
  assert.equal(termPivot.valid, true);
});

test('v20-3: Watchdog skips previously failed/avoided mitigation arms AND autonomously recovers from 401 auth escalation via health probe with zero human intervention', async () => {
  const dir = makeTmpDir('foss-v20-watchdog-');
  const ledger = openCyberLedger(dir);
  try {
    // Seed failed SWITCH_RETRY_CONSERVATIVE (0/3) and winning CLAMP_CONCURRENCY_AND_KICK_DISPATCHER (3/3) for HANDLER_EXCEPTION
    for (let i = 0; i < 3; i++) {
      ledger.memory.recordRuntimeIncidentTrajectory({
        orgUnit: 'ops-unit',
        ecosystem: 'java-maven',
        incidentType: 'HANDLER_EXCEPTION',
        signature: 'TypeError',
        mitigationAction: 'SWITCH_RETRY_CONSERVATIVE',
        failedMitigations: ['SWITCH_RETRY_CONSERVATIVE'],
        recovered: false
      });
      ledger.memory.recordRuntimeIncidentTrajectory({
        orgUnit: 'ops-unit',
        ecosystem: 'java-maven',
        incidentType: 'HANDLER_EXCEPTION',
        signature: 'TypeError',
        mitigationAction: 'CLAMP_CONCURRENCY_AND_KICK_DISPATCHER',
        recovered: true
      });
    }

    let fakeNow = 1_700_000_000_000;
    let authHealthy = false;
    const cp = new SchedulerControlPlane({ nowFn: () => fakeNow });
    const wd = createSchedulerWatchdog({
      controlPlane: cp,
      controller: { currentLimit: 4, maxConcurrency: 8, refreshFromHeadroom: () => ({ computedConcurrency: 8 }) },
      ledger,
      orgUnit: 'ops-unit',
      getSchedulerMetrics: () => ({ activeCount: 2, readyCount: 3, waitingDagCount: 0 }),
      onHealthProbe: async () => ({ healthy: authHealthy }),
      diskProbe: () => ({ freeDiskMb: 20_000, totalDiskMb: 50_000 }),
      nowFn: () => fakeNow
    });

    // Trigger 2 HANDLER_EXCEPTION runtime faults -> Watchdog MUST avoid SWITCH_RETRY_CONSERVATIVE!
    wd.recordRuntimeFault({ faultType: 'HANDLER_EXCEPTION', ecosystem: 'java-maven', signature: 'TypeError', detail: 'crash #1' });
    wd.recordRuntimeFault({ faultType: 'HANDLER_EXCEPTION', ecosystem: 'java-maven', signature: 'TypeError', detail: 'crash #2' });
    const tick1 = await wd.evaluateTick();
    const faultEv = tick1.tickEvents.find((e) => e.type === 'WATCHDOG_FAULTY_HANDLING_DETECTED');
    assert.ok(faultEv, 'expected WATCHDOG_FAULTY_HANDLING_DETECTED');
    assert.notEqual(faultEv.mitigationAction, 'SWITCH_RETRY_CONSERVATIVE', 'must NEVER repeat failed mitigation arm');
    assert.equal(faultEv.mitigationAction, 'CLAMP_CONCURRENCY_AND_KICK_DISPATCHER');

    // Trigger correlated 401 auth storm across 3 apps -> pauses with humanEscalationActive=true
    wd.recordFailure({ repoUrl: 'https://git/a', appName: 'a', ecosystem: 'java-maven', error: 'HTTP 401 Unauthorized' });
    wd.recordFailure({ repoUrl: 'https://git/b', appName: 'b', ecosystem: 'java-maven', error: 'HTTP 401 Unauthorized' });
    wd.recordFailure({ repoUrl: 'https://git/c', appName: 'c', ecosystem: 'java-maven', error: 'HTTP 401 Unauthorized' });
    fakeNow += 5_000;
    await wd.evaluateTick();
    assert.equal(cp.humanEscalationActive, true);
    assert.equal(cp.isLaunchPaused(fakeNow), true);

    // Token refreshes automatically in background -> onHealthProbe returns healthy=true -> ZERO-HITL autonomous resume!
    authHealthy = true;
    fakeNow += 15_000;
    const tickRecover = await wd.evaluateTick();
    assert.ok(
      tickRecover.tickEvents.some((e) => e.type === 'TIER1_AUTONOMOUS_AUTH_RECOVERED'),
      'expected TIER1_AUTONOMOUS_AUTH_RECOVERED'
    );
    assert.equal(cp.humanEscalationActive, false);
    assert.equal(cp.isLaunchPaused(fakeNow), false);
    wd.stop();
  } finally {
    ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v20-4: Zero-HITL runAutonomousRsiCycle auto-promotes bounded JSON overlays live with Constitutional lock + .bak.json & rollbackAutoPromotedOverlaysIfRegressed auto-restores on regression', async () => {
  const dir = makeTmpDir('foss-v20-autorsi-');
  const overlayDir = path.join(dir, 'rsi-overlays');
  fs.mkdirSync(overlayDir, { recursive: true });
  // Seed pre-existing baseline tuning overlay so we verify exact backup & restore
  const initialTuningPath = path.join(overlayDir, 'runtime-tuning-overlay.json');
  fs.writeFileSync(
    initialTuningPath,
    JSON.stringify({ schemaVersion: '1.0', tuning: { watchdogIntervalMs: 15000, hungProcessIdleMs: 300000 } }, null, 2),
    'utf8'
  );
  clearRsiOverlayCache();

  const ledger = openCyberLedger(dir);
  try {
    // Seed realistic repo profiles + runtime hung-process & queue-imbalance incidents + failed trajectory
    for (let i = 1; i <= 5; i++) {
      ledger.memory.updateRepoProfile(`svc-${i}`, {
        orgUnit: 'core-banking',
        ecosystem: 'java-maven',
        buildDurationMs: 40_000 + i * 2_000,
        buildPassed: true
      });
    }
    for (let i = 1; i <= 3; i++) {
      ledger.memory.recordRuntimeIncidentTrajectory({
        applicationId: `hung-svc-${i}`,
        orgUnit: 'core-banking',
        ecosystem: 'java-maven',
        incidentType: 'HUNG_PROCESS',
        signature: 'SILENT_HANG:mvn',
        mitigationAction: 'KILL_HUNG_PROCESS_TREE_AND_REQUEUE',
        recovered: true,
        durationMs: 190_000
      });
      ledger.memory.recordRuntimeIncidentTrajectory({
        applicationId: `skew-svc-${i}`,
        orgUnit: 'core-banking',
        ecosystem: 'java-maven',
        incidentType: 'QUEUE_IMBALANCE',
        signature: 'QUEUE_IMBALANCE:REBALANCE_WORK_STEALING_LANES',
        mitigationAction: 'REBALANCE_WORK_STEALING_LANES',
        recovered: true,
        durationMs: 1_200
      });
    }
    ledger.memory.recordTrajectory({
      snapshotDate: '2026-12-26',
      applicationId: 'svc-miss-1',
      orgUnit: 'core-banking',
      ecosystem: 'java-maven',
      packageKey: 'org.yaml:snakeyaml',
      fromMajor: 1,
      toMajor: 2,
      errorArchetype: 'API_REMOVED',
      errorSignatureId: 'sig-snakeyaml-ctor',
      steps: [{ pass: 1, action: 'DIRECT_VERSION_BUMP', succeeded: false }],
      finalOutcome: 'FAILED',
      oracleProof: { oracleVerified: false, buildVerified: false },
      failedActions: ['DIRECT_VERSION_BUMP']
    });

    const cycle = await runAutonomousRsiCycle({
      repoRoot: process.cwd(),
      ledger,
      overlayDir,
      minSamples: 3
    });

    assert.equal(cycle.autonomous, true);
    assert.equal(cycle.humanInterventionRequired, false);
    assert.equal(cycle.evolution.constitutionalIntact, true);
    assert.equal(cycle.evolution.autoPromoted, true);
    assert.equal(cycle.evolution.humanApprovalRequired, false);
    assert.equal(cycle.evolution.status, 'AUTO_PROMOTED_LIVE');
    assert.ok(cycle.evolution.promotedFiles.length >= 1);
    assert.ok(fs.existsSync(path.join(overlayDir, 'overlay-promotion-manifest.json')));
    assert.ok(fs.existsSync(path.join(cycle.evolution.backupDir, 'runtime-tuning-overlay.json.bak.json')));

    // Live overlay loader immediately picks up auto-promoted bounded knobs!
    const liveTuning = loadRsiRuntimeTuningOverlay({ overlayDir });
    assert.equal(liveTuning.watchdogIntervalMs, 10_000);
    assert.equal(liveTuning.hungProcessIdleMs, 180_000);
    assert.equal(liveTuning.queueImbalanceThreshold, 1.6);

    // Simulate regression after promotion (>10% pass-rate drop / incident spike) -> automatic zero-HITL rollback!
    const rb = rollbackAutoPromotedOverlaysIfRegressed({
      overlayDir,
      currentTelemetry: { passRate: 0.4, runtimeIncidentCount: 20 },
      ledger
    });
    assert.equal(rb.rolledBack, true);
    assert.ok(rb.restoredFiles.includes('runtime-tuning-overlay.json'));

    // Restored overlay matches original pre-promotion baseline!
    const restoredTuning = loadRsiRuntimeTuningOverlay({ overlayDir });
    assert.equal(restoredTuning.watchdogIntervalMs, 15_000);
    assert.equal(restoredTuning.hungProcessIdleMs, 300_000);

    const runRow = ledger.db
      .prepare(`SELECT status FROM rsi_evolution_runs WHERE evolution_id = ?`)
      .get(cycle.evolution.evolutionId);
    assert.equal(runRow?.status, 'AUTO_ROLLED_BACK_REGRESSION');

    const regTraj = ledger.db
      .prepare(`SELECT error_archetype FROM memory_trajectories WHERE error_archetype = 'RUNTIME_RSI_OVERLAY_REGRESSION'`)
      .get();
    assert.equal(regTraj?.error_archetype, 'RUNTIME_RSI_OVERLAY_REGRESSION');

    // Level-4 code mutation MUST STILL BE HARD-BLOCKED even when autoApplyOverlays=true!
    const evilEval = await runOfflineRsiEvolution({
      repoRoot: process.cwd(),
      ledger,
      overlayDir,
      autoApplyOverlays: true,
      proposerCallback: async () => ({
        evolutionId: 'evil-level4',
        mutations: [{ targetPath: 'harness/lib/policy-engine.mjs', payload: { hack: true } }]
      })
    });
    assert.equal(evilEval.validation.valid, false);
    assert.equal(evilEval.autoPromoted, false);
    assert.equal(evilEval.status, 'REJECTED_POLICY_FENCE');
  } finally {
    clearRsiOverlayCache();
    ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
