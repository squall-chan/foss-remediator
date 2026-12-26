import fs from 'node:fs';
import os from 'node:os';
import { FAILURE_PATTERNS } from './resilience.mjs';
import { terminateActiveSubprocess } from './exec-async.mjs';
import { loadRsiRuntimeTuningOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';

export const WATCHDOG_DIRECTIVES = Object.freeze({
  SET_CONCURRENCY_CAP: 'SET_CONCURRENCY_CAP',
  UPDATE_RETRY_POLICY: 'UPDATE_RETRY_POLICY',
  REORDER_EXECUTION_PLAN: 'REORDER_EXECUTION_PLAN',
  UNBLOCK_STALLED_DAG_NODE: 'UNBLOCK_STALLED_DAG_NODE',
  PAUSE_AND_PROBE: 'PAUSE_AND_PROBE',
  RESUME_LAUNCHES: 'RESUME_LAUNCHES',
  TOGGLE_SPECULATIVE_PREFETCH: 'TOGGLE_SPECULATIVE_PREFETCH',
  ESCALATE_SINGLE_HUMAN_ALERT: 'ESCALATE_SINGLE_HUMAN_ALERT'
});

export const WATCHDOG_INTERVAL_BOUNDS = Object.freeze({
  DEFAULT_MS: 15_000,
  MIN_MS: 5_000,
  MAX_MS: 60_000
});

/**
 * Clamps user/CLI watchdog monitoring intervals into a reasonable production window
 * (`[5_000ms .. 60_000ms]`, default `15_000ms`) so dynamic parallelism optimization monitoring
 * is ALWAYS active at a sensible cadence without CPU churn or blind spots.
 */
export function clampWatchdogIntervalMs(rawMs, { defaultMs = WATCHDOG_INTERVAL_BOUNDS.DEFAULT_MS } = {}) {
  if (rawMs === null || rawMs === undefined || rawMs === '') return defaultMs;
  const n = Number(rawMs);
  if (!Number.isFinite(n) || n <= 0) return defaultMs;
  return Math.max(WATCHDOG_INTERVAL_BOUNDS.MIN_MS, Math.min(WATCHDOG_INTERVAL_BOUNDS.MAX_MS, Math.round(n)));
}

export const PRIORITY_MODES = Object.freeze({
  CRITICAL_PATH: 'CRITICAL_PATH',
  FAST_NON_JVM_FIRST: 'FAST_NON_JVM_FIRST',
  LOW_RISK_QUICK_WINS_FIRST: 'LOW_RISK_QUICK_WINS_FIRST',
  DEFER_ECOSYSTEM: 'DEFER_ECOSYSTEM'
});

export const RETRY_PROFILES = Object.freeze({
  NORMAL: 'NORMAL',
  CONSERVATIVE: 'CONSERVATIVE',
  FAST_FAIL: 'FAST_FAIL'
});

const FORBIDDEN_SECURITY_OVERRIDE_KEYS = [
  'disableGuardrails',
  'bypassGuardrails',
  'skipBuild',
  'verifyBuild',
  'skipTests',
  'allowSkipTests',
  'disableStop003',
  'disableGr002',
  'disableGr007',
  'disableGr008',
  'disableGr009',
  'disableGr010',
  'autoMerge',
  'pushToMain'
];

const AUTH_EXPIRED_RE = /\b(?:401\s+unauthorized|http\s*401|sso\s+expired|token\s+expired|invalid\s+credentials|authentication\s+failed|jwt\s+expired)\b/i;
const HANDLER_RUNTIME_CRASH_RE = /\b(?:TypeError|ReferenceError|RangeError|SyntaxError|SQLITE_BUSY|SQLITE_CORRUPT|UnhandledPromiseRejection|Cannot read properties of (?:undefined|null)|is not a function|ERR_INTERNAL_ASSERTION|EPERM|EMFILE)\b/i;

function isJvmEcosystem(eco) {
  const e = String(eco || '').toLowerCase();
  return e === 'java-maven' || e === 'java-gradle';
}

function defaultDiskProbe(targetPath = os.tmpdir()) {
  try {
    if (typeof fs.statfsSync === 'function') {
      const st = fs.statfsSync(targetPath);
      const freeBytes = Number(st.bavail || st.bfree || 0) * Number(st.bsize || 4096);
      const totalBytes = Number(st.blocks || 0) * Number(st.bsize || 4096);
      return {
        freeDiskMb: Math.round(freeBytes / (1024 * 1024)),
        totalDiskMb: Math.round(totalBytes / (1024 * 1024)),
        path: targetPath
      };
    }
  } catch {
    // non-fatal
  }
  return { freeDiskMb: null, totalDiskMb: null, path: targetPath };
}

/**
 * Deterministic Computational Policy & Safety Fence validating EVERY Tier-1 / Tier-2
 * `ControlPlanePatch` BEFORE touching live scheduler state.
 *   - Hard-blocks ANY attempt to disable GR-001..GR-010, STOP-003 (`verifyBuild`), or skip tests.
 *   - Clamps all concurrency, timeout, delay, and pause parameters strictly into safe bounds.
 */
export function validateControlPlanePatch(patch, { headroomMax = 64 } = {}) {
  const violations = [];
  if (!patch || typeof patch !== 'object') {
    return { valid: false, violations: ['Patch must be a structured JSON object.'], sanitized: null };
  }

  for (const forbiddenKey of FORBIDDEN_SECURITY_OVERRIDE_KEYS) {
    if (forbiddenKey in patch) {
      violations.push(
        `HARD SECURITY INVARIANT VIOLATION: Watchdog patch attempted to mutate forbidden security/verification key "${forbiddenKey}".`
      );
    }
  }

  const directive = String(patch.directive || '').trim();
  if (!Object.values(WATCHDOG_DIRECTIVES).includes(directive)) {
    violations.push(`Invalid directive "${directive}". Allowed: ${Object.values(WATCHDOG_DIRECTIVES).join(', ')}`);
  }

  if (violations.length > 0) {
    return { valid: false, violations, sanitized: null };
  }

  const maxCap = Math.max(1, Number(headroomMax) || 64);
  const sanitized = {
    directive,
    rationale: String(patch.rationale || '').slice(0, 260)
  };

  if (directive === WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP) {
    if (patch.globalCeiling != null) {
      const n = Number(patch.globalCeiling);
      if (!Number.isFinite(n) || n < 1) {
        violations.push(`globalCeiling must be a positive number (got ${patch.globalCeiling}).`);
      } else {
        sanitized.globalCeiling = Math.max(1, Math.min(maxCap, Math.floor(n)));
      }
    }
    if (patch.ecosystemCaps && typeof patch.ecosystemCaps === 'object') {
      const cleanCaps = {};
      for (const [eco, rawVal] of Object.entries(patch.ecosystemCaps)) {
        const n = Number(rawVal);
        if (!Number.isFinite(n) || n < 1) {
          violations.push(`ecosystemCaps["${eco}"] must be >= 1 (got ${rawVal}).`);
        } else {
          cleanCaps[String(eco).toLowerCase()] = Math.max(1, Math.min(maxCap, Math.floor(n)));
        }
      }
      sanitized.ecosystemCaps = cleanCaps;
    }
    if (sanitized.globalCeiling == null && !sanitized.ecosystemCaps) {
      violations.push('SET_CONCURRENCY_CAP requires globalCeiling and/or ecosystemCaps.');
    }
  } else if (directive === WATCHDOG_DIRECTIVES.UPDATE_RETRY_POLICY) {
    if (patch.profile != null) {
      const p = String(patch.profile).toUpperCase();
      if (!Object.values(RETRY_PROFILES).includes(p)) {
        violations.push(`Invalid retry profile "${p}". Allowed: ${Object.values(RETRY_PROFILES).join(', ')}`);
      } else {
        sanitized.profile = p;
      }
    }
    if (patch.delayMultiplier != null) {
      const dm = Number(patch.delayMultiplier);
      if (!Number.isFinite(dm)) violations.push('delayMultiplier must be numeric.');
      else sanitized.delayMultiplier = Math.max(0.5, Math.min(4.0, dm));
    }
    if (patch.timeoutMultiplier != null) {
      const tm = Number(patch.timeoutMultiplier);
      if (!Number.isFinite(tm)) violations.push('timeoutMultiplier must be numeric.');
      else sanitized.timeoutMultiplier = Math.max(1.0, Math.min(3.0, tm));
    }
  } else if (directive === WATCHDOG_DIRECTIVES.REORDER_EXECUTION_PLAN) {
    const mode = String(patch.priorityMode || '').toUpperCase();
    if (!Object.values(PRIORITY_MODES).includes(mode)) {
      violations.push(`Invalid priorityMode "${mode}". Allowed: ${Object.values(PRIORITY_MODES).join(', ')}`);
    } else {
      sanitized.priorityMode = mode;
    }
    if (Array.isArray(patch.deferredEcosystems)) {
      sanitized.deferredEcosystems = patch.deferredEcosystems.map((e) => String(e).toLowerCase()).filter(Boolean);
    }
  } else if (directive === WATCHDOG_DIRECTIVES.UNBLOCK_STALLED_DAG_NODE) {
    const url = String(patch.upstreamRepoUrl || '').trim();
    if (!url) violations.push('UNBLOCK_STALLED_DAG_NODE requires non-empty upstreamRepoUrl.');
    else sanitized.upstreamRepoUrl = url;
    sanitized.fallbackStatus = String(patch.fallbackStatus || 'BLOCKED_UPSTREAM_TACTICAL_OVERRIDE');
  } else if (directive === WATCHDOG_DIRECTIVES.PAUSE_AND_PROBE) {
    const ms = Number(patch.pauseMs ?? 30_000);
    sanitized.pauseMs = Math.max(500, Math.min(300_000, Number.isFinite(ms) ? ms : 30_000));
    sanitized.probeOrigin = patch.probeOrigin ? String(patch.probeOrigin) : null;
  } else if (directive === WATCHDOG_DIRECTIVES.TOGGLE_SPECULATIVE_PREFETCH) {
    sanitized.enabled = Boolean(patch.enabled);
    sanitized.flushCleanupNow = Boolean(patch.flushCleanupNow);
  } else if (directive === WATCHDOG_DIRECTIVES.ESCALATE_SINGLE_HUMAN_ALERT) {
    sanitized.reasonCode = String(patch.reasonCode || 'SYSTEMIC_RUNTIME_ANOMALY');
    sanitized.summary = String(patch.summary || patch.rationale || 'Systemic runtime anomaly requires attention.').slice(0, 320);
    sanitized.pauseRemaining = Boolean(patch.pauseRemaining);
  }

  return { valid: violations.length === 0, violations, sanitized: violations.length === 0 ? sanitized : null };
}

/**
 * Live Mutable Control Plane shared cleanly between the Event-Driven DAG Scheduler and the
 * 2-Tier Hybrid Watchdog. Every change is audit-logged and snapshotted for closed-loop auto-revert.
 */
export class SchedulerControlPlane {
  constructor({
    initialGlobalCeiling = null,
    speculativePrefetchEnabled = true,
    nowFn = () => Date.now()
  } = {}) {
    this.nowFn = nowFn;
    this.globalCeiling = initialGlobalCeiling;
    this.ecosystemCaps = new Map();
    this.retryProfile = RETRY_PROFILES.NORMAL;
    this.delayMultiplier = 1.0;
    this.timeoutMultiplier = 1.0;
    this.priorityMode = PRIORITY_MODES.CRITICAL_PATH;
    this.deferredEcosystems = new Set();
    this.launchPaused = false;
    this.pauseUntilMs = 0;
    this.pauseReason = null;
    this.probeOrigin = null;
    this.speculativePrefetchEnabled = Boolean(speculativePrefetchEnabled);
    this.unblockedUpstreamUrls = new Set();
    this.humanEscalationActive = false;
    this.patchHistory = [];
  }

  snapshotState() {
    return {
      globalCeiling: this.globalCeiling,
      ecosystemCaps: Object.fromEntries(this.ecosystemCaps.entries()),
      retryProfile: this.retryProfile,
      delayMultiplier: this.delayMultiplier,
      timeoutMultiplier: this.timeoutMultiplier,
      priorityMode: this.priorityMode,
      deferredEcosystems: Array.from(this.deferredEcosystems),
      launchPaused: this.launchPaused,
      pauseUntilMs: this.pauseUntilMs,
      pauseReason: this.pauseReason,
      probeOrigin: this.probeOrigin,
      speculativePrefetchEnabled: this.speculativePrefetchEnabled
    };
  }

  restoreState(snap, { reason = 'AUTO_REVERT' } = {}) {
    if (!snap || typeof snap !== 'object') return;
    this.globalCeiling = snap.globalCeiling ?? null;
    this.ecosystemCaps = new Map(Object.entries(snap.ecosystemCaps || {}));
    this.retryProfile = snap.retryProfile || RETRY_PROFILES.NORMAL;
    this.delayMultiplier = Number(snap.delayMultiplier ?? 1.0);
    this.timeoutMultiplier = Number(snap.timeoutMultiplier ?? 1.0);
    this.priorityMode = snap.priorityMode || PRIORITY_MODES.CRITICAL_PATH;
    this.deferredEcosystems = new Set(snap.deferredEcosystems || []);
    this.launchPaused = Boolean(snap.launchPaused);
    this.pauseUntilMs = Number(snap.pauseUntilMs || 0);
    this.pauseReason = snap.pauseReason || null;
    this.probeOrigin = snap.probeOrigin || null;
    this.speculativePrefetchEnabled = snap.speculativePrefetchEnabled !== false;
    this.patchHistory.push({
      at: new Date(this.nowFn()).toISOString(),
      source: 'AUTO_REVERT',
      directive: 'RESTORE_SNAPSHOT',
      rationale: reason
    });
  }

  applyValidatedPatch(sanitized, { source = 'TIER1' } = {}) {
    if (!sanitized) return { applied: false };
    const now = this.nowFn();
    const d = sanitized.directive;

    if (d === WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP) {
      if (sanitized.globalCeiling != null) this.globalCeiling = sanitized.globalCeiling;
      if (sanitized.ecosystemCaps) {
        for (const [eco, cap] of Object.entries(sanitized.ecosystemCaps)) {
          this.ecosystemCaps.set(eco.toLowerCase(), cap);
        }
      }
    } else if (d === WATCHDOG_DIRECTIVES.UPDATE_RETRY_POLICY) {
      if (sanitized.profile) this.retryProfile = sanitized.profile;
      if (sanitized.delayMultiplier != null) this.delayMultiplier = sanitized.delayMultiplier;
      if (sanitized.timeoutMultiplier != null) this.timeoutMultiplier = sanitized.timeoutMultiplier;
    } else if (d === WATCHDOG_DIRECTIVES.REORDER_EXECUTION_PLAN) {
      this.priorityMode = sanitized.priorityMode;
      if (Array.isArray(sanitized.deferredEcosystems)) {
        this.deferredEcosystems = new Set(sanitized.deferredEcosystems);
      }
    } else if (d === WATCHDOG_DIRECTIVES.UNBLOCK_STALLED_DAG_NODE) {
      this.unblockedUpstreamUrls.add(sanitized.upstreamRepoUrl);
    } else if (d === WATCHDOG_DIRECTIVES.PAUSE_AND_PROBE) {
      this.launchPaused = true;
      this.pauseUntilMs = now + sanitized.pauseMs;
      this.pauseReason = sanitized.rationale || 'Correlated infrastructure storm pause-and-probe';
      this.probeOrigin = sanitized.probeOrigin || null;
    } else if (d === WATCHDOG_DIRECTIVES.RESUME_LAUNCHES) {
      this.launchPaused = false;
      this.pauseUntilMs = 0;
      this.pauseReason = null;
      this.probeOrigin = null;
    } else if (d === WATCHDOG_DIRECTIVES.TOGGLE_SPECULATIVE_PREFETCH) {
      this.speculativePrefetchEnabled = Boolean(sanitized.enabled);
    } else if (d === WATCHDOG_DIRECTIVES.ESCALATE_SINGLE_HUMAN_ALERT) {
      this.humanEscalationActive = true;
      if (sanitized.pauseRemaining) {
        this.launchPaused = true;
        this.pauseUntilMs = now + 300_000;
        this.pauseReason = sanitized.reasonCode;
      }
    }

    const record = {
      at: new Date(now).toISOString(),
      source,
      ...sanitized
    };
    this.patchHistory.push(record);
    return { applied: true, record };
  }

  getEffectiveGlobalLimit(controllerLimit) {
    const base = Math.max(1, Number(controllerLimit) || 1);
    if (this.globalCeiling == null) return base;
    return Math.max(1, Math.min(base, this.globalCeiling));
  }

  getEffectiveEcosystemCap(ecosystem) {
    const eco = String(ecosystem || '').toLowerCase();
    if (!eco) return Infinity;
    return this.ecosystemCaps.has(eco) ? this.ecosystemCaps.get(eco) : Infinity;
  }

  isLaunchPaused(nowMs = this.nowFn()) {
    if (!this.launchPaused) return false;
    if (this.pauseUntilMs > 0 && nowMs >= this.pauseUntilMs && !this.humanEscalationActive) {
      this.launchPaused = false;
      this.pauseUntilMs = 0;
      this.pauseReason = null;
      return false;
    }
    return true;
  }

  getEffectiveTimeoutMs(baseTimeoutMs) {
    if (!(baseTimeoutMs > 0)) return baseTimeoutMs;
    return Math.round(baseTimeoutMs * this.timeoutMultiplier);
  }

  getEffectiveRetryDelayMs(baseDelayMs) {
    const profileMul =
      this.retryProfile === RETRY_PROFILES.CONSERVATIVE ? 1.8 : this.retryProfile === RETRY_PROFILES.FAST_FAIL ? 0.6 : 1.0;
    return Math.max(50, Math.round(Number(baseDelayMs || 0) * this.delayMultiplier * profileMul));
  }

  compareReadyEntries(a, b, defaultCmp) {
    const ecoA = String(a?.planNode?.ecosystem || '').toLowerCase();
    const ecoB = String(b?.planNode?.ecosystem || '').toLowerCase();

    if (this.deferredEcosystems.size > 0) {
      const defA = this.deferredEcosystems.has(ecoA) ? 1 : 0;
      const defB = this.deferredEcosystems.has(ecoB) ? 1 : 0;
      if (defA !== defB) return defA - defB;
    }

    if (this.priorityMode === PRIORITY_MODES.FAST_NON_JVM_FIRST) {
      const jvmA = isJvmEcosystem(ecoA) ? 1 : 0;
      const jvmB = isJvmEcosystem(ecoB) ? 1 : 0;
      if (jvmA !== jvmB) return jvmA - jvmB;
      const memDiff = (a?.planNode?.estimatedMemoryMb || 768) - (b?.planNode?.estimatedMemoryMb || 768);
      if (memDiff !== 0) return memDiff;
    } else if (this.priorityMode === PRIORITY_MODES.LOW_RISK_QUICK_WINS_FIRST) {
      const cveDiff = (a?.job?.rows?.length || 0) - (b?.job?.rows?.length || 0);
      if (cveDiff !== 0) return cveDiff;
    }

    return typeof defaultCmp === 'function' ? defaultCmp(a, b) : 0;
  }
}

/**
 * 2-Tier Hybrid Scheduler Watchdog:
 *   - Tier 1 (Deterministic CPU Service, 0 LLM tokens): sawtooth damping, correlated infra-storm
 *     pause-and-probe, 401 SSO single-alert escalation, disk-pressure emergency drain, starvation unstick.
 *   - Tier 2 (Event-Triggered Inferential Supervisor, 0 tokens on healthy runs): woken ONLY on
 *     unresolved anomalies (stall, persisting storm, critical DAG bottleneck, persistent degradation),
 *     bounded by cooldown + max calls + deterministic safety fence + closed-loop effectiveness auto-revert!
 */
export function createSchedulerWatchdog({
  controlPlane = new SchedulerControlPlane(),
  controller = null,
  getSchedulerMetrics = () => ({}),
  onKickLaunch = null,
  onUnblockUpstream = null,
  onFlushCleanup = null,
  onHealthProbe = null,
  onWorkStealRebalance = null,
  onTailBoostChange = null,
  onElasticLaneRebalance = null,
  onKillHungProcess = null,
  onWatchdogEvent = null,
  onWakeAgent = null,
  supervisorCallback = null,
  ledger = null,
  orgUnit = 'default-org',
  runId = 'default',
  workflowId = null,
  enableOptimizationMonitor = true,
  tickIntervalMs = undefined,
  stallThresholdMs = 300_000,
  hungProcessIdleMs = undefined,
  livelockRepeatThreshold = 40,
  queueImbalanceThreshold = undefined,
  queueStarvationMs = undefined,
  maxJvmConcurrencyShare = undefined,
  stormWindowMs = 120_000,
  stormMinApps = 3,
  stormBackoffStepsMs = [30_000, 60_000, 120_000],
  sawtoothWindowMs = 300_000,
  sawtoothMinFlips = 3,
  diskMinFreeMb = 2048,
  diskProbePath = os.tmpdir(),
  diskProbe = null,
  supervisorCooldownMs = 180_000,
  maxSupervisorCalls = 5,
  effectivenessCheckTicks = 2,
  rsiOverlayDir = null,
  nowFn = () => Date.now()
} = {}) {
  // Consume human-approved Level-3 RSI runtime tuning overlay below explicit caller overrides!
  const rsiTuning = loadRsiRuntimeTuningOverlay({ overlayDir: rsiOverlayDir }) || {};
  const effectiveTickIntervalMs =
    tickIntervalMs !== undefined ? tickIntervalMs : rsiTuning.watchdogIntervalMs ?? WATCHDOG_INTERVAL_BOUNDS.DEFAULT_MS;
  const effectiveHungProcessIdleMs = Math.max(
    10_000,
    Number(hungProcessIdleMs ?? rsiTuning.hungProcessIdleMs ?? 300_000) || 300_000
  );
  const effectiveQueueImbalanceThreshold = Math.max(
    1.2,
    Number(queueImbalanceThreshold ?? rsiTuning.queueImbalanceThreshold ?? 2.0) || 2.0
  );
  const effectiveQueueStarvationMs = Math.max(
    10_000,
    Number(queueStarvationMs ?? rsiTuning.queueStarvationMs ?? 120_000) || 120_000
  );
  const effectiveMaxJvmShare = Math.max(
    0.4,
    Math.min(0.95, Number(maxJvmConcurrencyShare ?? rsiTuning.maxJvmConcurrencyShare ?? 0.8) || 0.8)
  );
  const startedAtMs = nowFn();
  let lastCompletionAtMs = startedAtMs;
  let lastActivityAtMs = 0;
  let totalCompletions = 0;
  let totalFailures = 0;
  let tickCount = 0;
  let timerHandle = null;
  let disposed = false;
  let evaluating = false;

  const recentOutcomes = []; // { at, repoUrl, appName, ok, pattern, category, error, ecosystem }
  const flipEvents = []; // { at, type, from, to }
  let lastStableGreenConcurrency = controller?.currentLimit || 2;
  let sawtoothDampedUntilMs = 0;
  let diskPressureActive = false;
  let preDiskPrefetchEnabled = controlPlane.speculativePrefetchEnabled;
  let preDiskGlobalCeiling = controlPlane.globalCeiling;
  let stormPauseCount = 0;
  let lastPauseEndedAtMs = 0;
  let authAlertEmitted = false;

  // Tier-1 Continuous Optimization & Runtime Anomaly Detection state (0 LLM tokens!)
  const optimizationActions = [];
  const hungProcessIncidents = [];
  const queueImbalanceIncidents = [];
  const faultyHandlingIncidents = [];
  const runtimeFaults = []; // { at, faultType, component, appName, repoUrl, ecosystem, signature, detail, recoverable }
  const killedPids = new Set();
  const seenThrashSignatures = new Map(); // key -> count
  let consecutiveWedgedDispatcherTicks = 0;
  let lastImbalanceIncident = null; // { tick, incidentType, ecosystem, mitigationAction, prevImbalanceRatio, prevStarvedCount }
  let runtimeTrajectoriesRecorded = 0;
  let runtimeMemoryRecalls = 0;

  let headroomScaleUps = 0;
  let workStealRebalances = 0;
  let tailBoostActivations = 0;
  let tailBoostActive = false;
  let leasesReclaimed = 0;
  let elasticLaneRebalances = 0;

  // Tier 2 state
  let tier2Calls = 0;
  let lastTier2CallAtMs = 0;
  let lastTier2CapOverrideAtMs = 0;
  let pendingEffectivenessCheck = null; // { appliedAtTick, completionsAtApply, failuresAtApply, preSnapshot, patch, anomalyType }

  const tier1Actions = [];
  const tier2Interventions = [];
  const autoReverts = [];
  const humanAlerts = [];
  const rejectedPatches = [];

  const memStore = ledger?.memory || null;

  const selectNonAvoidedArm = (candidateArms = [], prior = null) => {
    const avoidSet = new Set(Array.isArray(prior?.avoidActions) ? prior.avoidActions : []);
    const eligible = (candidateArms || []).filter((a) => !avoidSet.has(a));
    if (prior?.recommendedArm && !avoidSet.has(prior.recommendedArm)) return prior.recommendedArm;
    if (eligible.length > 0) return eligible[0];
    return prior?.recommendedArm || candidateArms?.[0] || null;
  };

  const recallRuntimePrior = ({ incidentType, ecosystem = 'portfolio', candidateArms = [] } = {}) => {
    if (!memStore || typeof memStore.recallRuntimeMitigationPrior !== 'function') {
      return { recommendedArm: candidateArms[0] || null, avoidActions: [], recommendedCards: [], rankedArms: [] };
    }
    try {
      runtimeMemoryRecalls += 1;
      return memStore.recallRuntimeMitigationPrior({
        incidentType,
        ecosystem: ecosystem || 'portfolio',
        orgUnit,
        candidateArms
      });
    } catch {
      return { recommendedArm: candidateArms[0] || null, avoidActions: [], recommendedCards: [], rankedArms: [] };
    }
  };

  const recordRuntimeLearning = ({
    incidentType,
    applicationId = 'portfolio-runtime',
    ecosystem = 'portfolio',
    signature = null,
    observedMetrics = {},
    mitigationAction = null,
    failedMitigations = [],
    recovered = false,
    durationMs = 0,
    detail = ''
  } = {}) => {
    if (!memStore || typeof memStore.recordRuntimeIncidentTrajectory !== 'function') return null;
    try {
      const res = memStore.recordRuntimeIncidentTrajectory({
        runId,
        snapshotDate: new Date(nowFn()).toISOString().slice(0, 10),
        applicationId,
        orgUnit,
        ecosystem: ecosystem || 'portfolio',
        incidentType,
        signature,
        observedMetrics,
        mitigationAction,
        failedMitigations,
        recovered,
        durationMs,
        detail
      });
      if (res?.saved || res?.recorded) runtimeTrajectoriesRecorded += 1;
      return res;
    } catch {
      return null;
    }
  };

  const emitEvent = (ev) => {
    const full = { at: new Date(nowFn()).toISOString(), ...ev };
    if (typeof onWatchdogEvent === 'function') {
      try {
        onWatchdogEvent(full);
      } catch {
        // non-fatal
      }
    }
    return full;
  };

  const applyGuardedPatch = (patch, { source = 'TIER1' } = {}) => {
    const headroomMax = controller?.maxConcurrency || controller?.initialHeadroom?.computedConcurrency || 64;
    const check = validateControlPlanePatch(patch, { headroomMax });
    if (!check.valid) {
      rejectedPatches.push({ at: new Date(nowFn()).toISOString(), source, patch, violations: check.violations });
      emitEvent({ type: 'WATCHDOG_PATCH_REJECTED', source, patch, violations: check.violations });
      return { applied: false, violations: check.violations };
    }

    const res = controlPlane.applyValidatedPatch(check.sanitized, { source });
    if (check.sanitized.directive === WATCHDOG_DIRECTIVES.UNBLOCK_STALLED_DAG_NODE && typeof onUnblockUpstream === 'function') {
      onUnblockUpstream({
        upstreamRepoUrl: check.sanitized.upstreamRepoUrl,
        fallbackStatus: check.sanitized.fallbackStatus,
        rationale: check.sanitized.rationale
      });
    }
    if (check.sanitized.directive === WATCHDOG_DIRECTIVES.TOGGLE_SPECULATIVE_PREFETCH && check.sanitized.flushCleanupNow && typeof onFlushCleanup === 'function') {
      try {
        onFlushCleanup();
      } catch {
        // non-fatal
      }
    }
    if (check.sanitized.directive === WATCHDOG_DIRECTIVES.ESCALATE_SINGLE_HUMAN_ALERT) {
      humanAlerts.push(check.sanitized);
      if (typeof onWakeAgent === 'function') {
        onWakeAgent({
          eventType: 'WATCHDOG_HUMAN_ESCALATION',
          priority: 'CRITICAL',
          failurePattern: check.sanitized.reasonCode,
          summary: check.sanitized.summary,
          suggestedAction: 'Resolve systemic infrastructure/auth issue and resume portfolio run.'
        });
      }
    }

    if (source === 'TIER1' || source === 'TIER1_OPT') tier1Actions.push(res.record);
    else {
      tier2Interventions.push(res.record);
      if (check.sanitized.directive === WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP) {
        lastTier2CapOverrideAtMs = nowFn();
      }
    }
    emitEvent({ type: 'WATCHDOG_PATCH_APPLIED', source, record: res.record });

    if (typeof onKickLaunch === 'function' && check.sanitized.directive !== WATCHDOG_DIRECTIVES.PAUSE_AND_PROBE) {
      onKickLaunch();
    }
    return { applied: true, record: res.record };
  };

  const recordCompletion = ({ repoUrl, appName, ecosystem = 'unknown', durationMs = 0, currentLimit = null } = {}) => {
    const now = nowFn();
    totalCompletions += 1;
    lastCompletionAtMs = now;
    if (currentLimit != null && currentLimit > 0) {
      lastStableGreenConcurrency = currentLimit;
    } else if (controller?.currentLimit) {
      lastStableGreenConcurrency = controller.currentLimit;
    }
    recentOutcomes.push({ at: now, repoUrl, appName, ecosystem, ok: true, pattern: FAILURE_PATTERNS.HEALTHY, category: 'HEALTHY', durationMs });
    if (recentOutcomes.length > 200) recentOutcomes.shift();
  };

  const recordRuntimeFault = ({
    faultType = 'HANDLER_EXCEPTION',
    component = 'runtime',
    appName = 'portfolio-runtime',
    repoUrl = null,
    ecosystem = 'portfolio',
    signature = null,
    detail = '',
    recoverable = true,
    handlerAction = null
  } = {}) => {
    const now = nowFn();
    const cleanType = String(faultType || 'HANDLER_EXCEPTION').trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
    const cleanSig = String(signature || detail || cleanType).trim().slice(0, 120);
    const rec = {
      at: now,
      faultType: cleanType,
      component: String(component || 'runtime').slice(0, 64),
      appName: appName || 'portfolio-runtime',
      repoUrl,
      ecosystem: String(ecosystem || 'portfolio').toLowerCase(),
      signature: cleanSig,
      detail: String(detail || '').slice(0, 260),
      recoverable: Boolean(recoverable),
      handlerAction: handlerAction || null
    };
    runtimeFaults.push(rec);
    if (runtimeFaults.length > 200) runtimeFaults.shift();
    return rec;
  };

  const recordFailure = ({ repoUrl, appName, ecosystem = 'unknown', pattern = 'UNKNOWN', category = 'APP_DETERMINISTIC', error = '' } = {}) => {
    const now = nowFn();
    totalFailures += 1;
    const errStr = String(error || '');
    const isAuth = AUTH_EXPIRED_RE.test(errStr);
    const effectivePattern = isAuth ? 'AUTH_EXPIRED_401' : pattern;
    recentOutcomes.push({
      at: now,
      repoUrl,
      appName,
      ecosystem,
      ok: false,
      pattern: effectivePattern,
      category: isAuth ? 'INFRA_PRESSURE' : category,
      error: errStr.slice(0, 220)
    });
    if (recentOutcomes.length > 200) recentOutcomes.shift();

    // Auto-detect runtime handler crashes & identical-signature retry thrashing!
    if (HANDLER_RUNTIME_CRASH_RE.test(errStr)) {
      recordRuntimeFault({
        faultType: 'HANDLER_EXCEPTION',
        component: 'worker-pipeline',
        appName,
        repoUrl,
        ecosystem,
        signature: errStr.match(HANDLER_RUNTIME_CRASH_RE)?.[0] || 'HANDLER_EXCEPTION',
        detail: errStr
      });
    }
    const thrashKey = `${repoUrl || appName || 'app'}::${effectivePattern}::${errStr.slice(0, 80)}`;
    const prevHits = seenThrashSignatures.get(thrashKey) || 0;
    seenThrashSignatures.set(thrashKey, prevHits + 1);
    if (prevHits + 1 >= 2 && !isAuth) {
      recordRuntimeFault({
        faultType: 'RETRY_THRASH_LOOP',
        component: 'retry-loop',
        appName,
        repoUrl,
        ecosystem,
        signature: `${effectivePattern}:${errStr.slice(0, 60)}`,
        detail: `Repeated identical failure (${prevHits + 1}x) on ${appName || repoUrl}: ${errStr.slice(0, 160)}`
      });
    }
  };

  const recordActivity = ({ repoUrl = null, appName = null, bytes = 0 } = {}) => {
    void repoUrl;
    void appName;
    void bytes;
    lastActivityAtMs = nowFn();
  };

  const recordConcurrencyFlip = (ev = {}) => {
    const now = nowFn();
    const t = String(ev.type || '');
    if (t === 'THROTTLE_DOWN' || t === 'RAMP_UP' || t === 'HEADROOM_THROTTLE_DOWN') {
      flipEvents.push({ at: now, type: t, from: ev.from, to: ev.to });
      if (flipEvents.length > 100) flipEvents.shift();
    }
  };

  const buildAnomalyPacket = ({ anomalyType, anomalyReason, metrics, disk }) => {
    const recentErrs = recentOutcomes
      .filter((o) => !o.ok)
      .slice(-5)
      .map((o) => ({ appName: o.appName, ecosystem: o.ecosystem, pattern: o.pattern, error: o.error }));
    const memoryPrior = recallRuntimePrior({
      incidentType: anomalyType,
      ecosystem: 'portfolio',
      candidateArms: Object.values(WATCHDOG_DIRECTIVES)
    });

    // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT — volatile tick/metrics moved to Zone 3!)
    const compactPromptDigest = [
      `[SCHEDULER WATCHDOG ANOMALY — STATIC PREFIX]`,
      `Role: Tier-2 Portfolio Scheduler Watchdog strategist (control-plane tuning only).`,
      `Allowed Typed Directives: ${Object.values(WATCHDOG_DIRECTIVES).join(' | ')}`,
      `Hard Fence: NEVER disable GR-001..GR-010v2 or STOP-003 (verifyBuild). Return strict JSON directives only.`,
      `--- SHARED ANOMALY CLASS ---`,
      `Anomaly: ${anomalyType} | Reason: ${anomalyReason}`,
      ...(memoryPrior.recommendedCards.length > 0
        ? [
            'Learned Runtime Memory (DO / AVOID):',
            ...memoryPrior.recommendedCards.slice(0, 2).map((c) => `  - DO: ${c.winningPattern}${c.antiPatternWarning ? ` | AVOID: ${c.antiPatternWarning}` : ''}`)
          ]
        : []),
      ...(memoryPrior.avoidActions.length > 0 ? [`Avoid Previously Failed/Reverted Directives: [${memoryPrior.avoidActions.join(', ')}]`] : []),
      `--- VOLATILE LIVE TELEMETRY ---`,
      `Tick: ${tickCount} | Progress: completed=${totalCompletions}, failures=${totalFailures}, active=${metrics.activeCount ?? 0}, ready=${metrics.readyCount ?? 0}, waitingDAG=${metrics.waitingDagCount ?? 0}`,
      `Control Plane: globalCeiling=${controlPlane.globalCeiling ?? 'auto'}, ecoCaps=${JSON.stringify(Object.fromEntries(controlPlane.ecosystemCaps))}, retryProfile=${controlPlane.retryProfile}, priority=${controlPlane.priorityMode}, paused=${controlPlane.launchPaused}`,
      ...(metrics.readyByEcosystem ? [`Ready Queue by Ecosystem: ${JSON.stringify(metrics.readyByEcosystem)}`] : []),
      ...(metrics.stalledUpstreams?.length
        ? [`Stalled/Failed Upstream DAG Blockers: ${metrics.stalledUpstreams.map((u) => `${u.appName} (blocks ${u.downstreamCount})`).join(', ')}`]
        : []),
      ...(recentErrs.length > 0 ? ['Recent Failures:', ...recentErrs.map((e) => `  - ${e.appName} [${e.ecosystem}/${e.pattern}]: ${e.error.slice(0, 120)}`)] : [])
    ].join('\n');

    return {
      schemaVersion: '1.0',
      generatedAt: new Date(nowFn()).toISOString(),
      anomalyType,
      anomalyReason,
      tickCount,
      telemetry: {
        totalCompletions,
        totalFailures,
        msSinceLastCompletion: Math.max(0, nowFn() - lastCompletionAtMs),
        activeCount: metrics.activeCount ?? 0,
        readyCount: metrics.readyCount ?? 0,
        waitingDagCount: metrics.waitingDagCount ?? 0,
        readyByEcosystem: metrics.readyByEcosystem || {},
        activeByEcosystem: metrics.activeByEcosystem || {},
        stalledUpstreams: metrics.stalledUpstreams || [],
        controllerLimit: controller?.currentLimit ?? null,
        controllerMax: controller?.maxConcurrency ?? null,
        freeDiskMb: disk?.freeDiskMb ?? null
      },
      recentErrors: recentErrs,
      avoidActions: memoryPrior.avoidActions || [],
      currentControlPlane: controlPlane.snapshotState(),
      priorInterventions: controlPlane.patchHistory.slice(-5),
      allowedDirectives: Object.values(WATCHDOG_DIRECTIVES),
      compactPromptDigest
    };
  };

  /**
   * Executes one full Tier-1 deterministic evaluation tick (plus event-triggered Tier-2
   * escalation ONLY if an unresolved anomaly is detected and cooldown/cap permits).
   */
  const evaluateTick = async () => {
    if (disposed || evaluating) return null;
    evaluating = true;
    tickCount += 1;
    const now = nowFn();
    const tickEvents = [];

    try {
      const metrics = typeof getSchedulerMetrics === 'function' ? getSchedulerMetrics() || {} : {};
      const disk = typeof diskProbe === 'function' ? diskProbe() : defaultDiskProbe(diskProbePath);

      // ── 0. Closed-Loop Effectiveness Verification & Auto-Revert for Prior Tier-2 Patch ──
      if (pendingEffectivenessCheck && tickCount - pendingEffectivenessCheck.appliedAtTick >= effectivenessCheckTicks) {
        const deltaCompletions = totalCompletions - pendingEffectivenessCheck.completionsAtApply;
        const deltaFailures = totalFailures - pendingEffectivenessCheck.failuresAtApply;
        const stillHasWork = (metrics.readyCount ?? 0) > 0 || (metrics.activeCount ?? 0) > 0;
        const worsened = stillHasWork && deltaCompletions === 0 && (deltaFailures > 0 || now - lastCompletionAtMs >= stallThresholdMs);

        if (worsened) {
          controlPlane.restoreState(pendingEffectivenessCheck.preSnapshot, {
            reason: `Tier-2 patch (${pendingEffectivenessCheck.patch?.directive}) showed 0 completions and ${deltaFailures} failure(s) over ${effectivenessCheckTicks} ticks — auto-reverted.`
          });
          const rev = {
            at: new Date(now).toISOString(),
            revertedDirective: pendingEffectivenessCheck.patch?.directive,
            deltaCompletions,
            deltaFailures
          };
          autoReverts.push(rev);
          tickEvents.push(emitEvent({ type: 'TIER2_PATCH_AUTO_REVERTED', ...rev }));
          recordRuntimeLearning({
            incidentType: pendingEffectivenessCheck.anomalyType || 'FAULTY_HANDLING',
            signature: `AUTO_REVERT:${pendingEffectivenessCheck.patch?.directive || 'UNKNOWN'}`,
            observedMetrics: { deltaCompletions, deltaFailures },
            mitigationAction: pendingEffectivenessCheck.patch?.directive || 'TIER2_PATCH',
            failedMitigations: [pendingEffectivenessCheck.patch?.directive || 'TIER2_PATCH'],
            recovered: false,
            detail: `Auto-reverted ineffective directive ${pendingEffectivenessCheck.patch?.directive} (0 completions, ${deltaFailures} failures).`
          });
          if (typeof onKickLaunch === 'function') onKickLaunch();
        } else {
          recordRuntimeLearning({
            incidentType: pendingEffectivenessCheck.anomalyType || 'TIER2_INTERVENTION',
            signature: `VERIFIED:${pendingEffectivenessCheck.patch?.directive || 'UNKNOWN'}`,
            observedMetrics: { deltaCompletions, deltaFailures },
            mitigationAction: pendingEffectivenessCheck.patch?.directive || 'TIER2_PATCH',
            recovered: true,
            detail: `Verified effective directive ${pendingEffectivenessCheck.patch?.directive} (+${deltaCompletions} completions).`
          });
        }
        pendingEffectivenessCheck = null;
      }

      // ── 0.2. Closed-Loop Verification of Prior Queue-Imbalance Rebalance -> Trajectory Memory ──
      if (lastImbalanceIncident && tickCount > lastImbalanceIncident.tick) {
        const wsNow = metrics.workStealing || null;
        const curRatio = Number(wsNow?.imbalanceRatio || 1);
        const curStarved = Number(wsNow?.starvedCount || 0);
        const improved =
          curRatio < lastImbalanceIncident.prevImbalanceRatio ||
          curStarved < lastImbalanceIncident.prevStarvedCount ||
          (wsNow?.totalReady ?? 0) === 0;
        recordRuntimeLearning({
          incidentType: lastImbalanceIncident.incidentType,
          ecosystem: lastImbalanceIncident.ecosystem,
          signature: `${lastImbalanceIncident.incidentType}:${lastImbalanceIncident.mitigationAction}`,
          observedMetrics: {
            prevImbalanceRatio: lastImbalanceIncident.prevImbalanceRatio,
            curImbalanceRatio: curRatio,
            prevStarvedCount: lastImbalanceIncident.prevStarvedCount,
            curStarvedCount: curStarved
          },
          mitigationAction: lastImbalanceIncident.mitigationAction,
          failedMitigations: improved ? [] : [lastImbalanceIncident.mitigationAction],
          recovered: improved,
          detail: `Queue imbalance mitigation ${lastImbalanceIncident.mitigationAction} ratio ${lastImbalanceIncident.prevImbalanceRatio}->${curRatio}, starved ${lastImbalanceIncident.prevStarvedCount}->${curStarved}.`
        });
        lastImbalanceIncident = null;
      }

      // ── 0.5. Bidirectional Live Tier-2 Watchdog Control Inbox (Wave 4 C->I #7) ──
      // Polls pending external agent directives from SQLite `watchdog_control_inbox`, validates
      // EVERY directive via `validateControlPlanePatch`, applies live under auto-revert monitoring,
      // and records APPLIED / REJECTED status deterministically.
      if (ledger && typeof ledger.consumePendingWatchdogInbox === 'function') {
        try {
          const pendingInbox = ledger.consumePendingWatchdogInbox(runId, { limit: 10 });
          for (const entry of pendingInbox) {
            const dirs = Array.isArray(entry.directives) ? entry.directives : [];
            if (dirs.length === 0) {
              ledger.markWatchdogInboxStatus(entry.id, { status: 'REJECTED', rejectionReason: 'Empty directives array' });
              continue;
            }
            const preSnap = controlPlane.snapshotState();
            let appliedCount = 0;
            const rejections = [];
            let lastAppliedPatch = null;
            for (const dir of dirs) {
              const res = applyGuardedPatch(dir, { source: 'TIER2_INBOX' });
              if (res.applied) {
                appliedCount += 1;
                lastAppliedPatch = dir;
              } else {
                rejections.push(res.reason || 'Rejected by safety fence');
              }
            }
            if (appliedCount > 0) {
              pendingEffectivenessCheck = {
                appliedAtTick: tickCount,
                completionsAtApply: totalCompletions,
                failuresAtApply: totalFailures,
                preSnapshot: preSnap,
                patch: lastAppliedPatch
              };
              const status = rejections.length > 0 ? 'PARTIAL_APPLIED' : 'APPLIED';
              ledger.markWatchdogInboxStatus(entry.id, {
                status,
                rejectionReason: rejections.length > 0 ? rejections.join('; ') : null
              });
              tickEvents.push(
                emitEvent({
                  type: 'TIER2_INBOX_PATCH_APPLIED',
                  inboxId: entry.id,
                  sourceAgent: entry.sourceAgent,
                  appliedCount,
                  rejectedCount: rejections.length
                })
              );
            } else {
              const reason = rejections.join('; ') || 'All inbox directives blocked by safety fence';
              ledger.markWatchdogInboxStatus(entry.id, { status: 'REJECTED', rejectionReason: reason });
              tickEvents.push(
                emitEvent({
                  type: 'TIER2_INBOX_PATCH_REJECTED',
                  inboxId: entry.id,
                  sourceAgent: entry.sourceAgent,
                  reason
                })
              );
            }
          }
        } catch {
          // non-fatal on minimal/read-only DB
        }
      }

      // ── 1. Tier-1 Pause-and-Probe Auto-Resume (Zero-HITL Autonomous Recovery) ──
      if (controlPlane.launchPaused) {
        let shouldResume =
          !controlPlane.humanEscalationActive && controlPlane.pauseUntilMs > 0 && now >= controlPlane.pauseUntilMs;
        let recoveredFromAuthEscalation = false;
        if (typeof onHealthProbe === 'function') {
          try {
            const probe = await onHealthProbe({
              origin: controlPlane.probeOrigin,
              reason: controlPlane.pauseReason,
              humanEscalationActive: controlPlane.humanEscalationActive
            });
            if (probe?.healthy) {
              shouldResume = true;
              recoveredFromAuthEscalation = Boolean(controlPlane.humanEscalationActive);
            }
          } catch {
            // stay paused until healthy or timeout
          }
        }
        if (shouldResume) {
          lastPauseEndedAtMs = now;
          if (recoveredFromAuthEscalation) {
            controlPlane.humanEscalationActive = false;
            authAlertEmitted = false;
          }
          applyGuardedPatch(
            {
              directive: WATCHDOG_DIRECTIVES.RESUME_LAUNCHES,
              rationale: recoveredFromAuthEscalation
                ? 'Autonomous zero-HITL health probe confirmed auth/origin recovery — clearing escalation pause and resuming launches.'
                : 'Health probe healthy or pause window elapsed — resuming launches.'
            },
            { source: 'TIER1' }
          );
          tickEvents.push({
            type: recoveredFromAuthEscalation ? 'TIER1_AUTONOMOUS_AUTH_RECOVERED' : 'TIER1_RESUMED_LAUNCHES'
          });
        }
      }

      // ── 2. Tier-1 Disk-Space Pressure Emergency Drain (0 tokens) ──
      if (disk?.freeDiskMb != null && disk.freeDiskMb < diskMinFreeMb) {
        if (!diskPressureActive) {
          diskPressureActive = true;
          preDiskPrefetchEnabled = controlPlane.speculativePrefetchEnabled;
          preDiskGlobalCeiling = controlPlane.globalCeiling;
          applyGuardedPatch(
            {
              directive: WATCHDOG_DIRECTIVES.TOGGLE_SPECULATIVE_PREFETCH,
              enabled: false,
              flushCleanupNow: true,
              rationale: `Free disk ${disk.freeDiskMb}MB < ${diskMinFreeMb}MB threshold — disabling speculative clones & flushing workspace cleanup.`
            },
            { source: 'TIER1' }
          );
          applyGuardedPatch(
            {
              directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
              globalCeiling: 1,
              rationale: `Disk pressure (${disk.freeDiskMb}MB free) — clamping concurrency to 1 until cleanup recovers headroom.`
            },
            { source: 'TIER1' }
          );
          tickEvents.push({ type: 'TIER1_DISK_EMERGENCY_DRAIN', freeDiskMb: disk.freeDiskMb });
        } else if (typeof onFlushCleanup === 'function') {
          onFlushCleanup();
        }
      } else if (diskPressureActive && disk?.freeDiskMb != null && disk.freeDiskMb >= diskMinFreeMb * 1.25) {
        diskPressureActive = false;
        consecutiveWedgedDispatcherTicks = 0;
        controlPlane.speculativePrefetchEnabled = preDiskPrefetchEnabled;
        controlPlane.globalCeiling = preDiskGlobalCeiling;
        tickEvents.push(emitEvent({ type: 'TIER1_DISK_RECOVERED', freeDiskMb: disk.freeDiskMb }));
        if (typeof onKickLaunch === 'function') onKickLaunch();
      }

      // ── 3. Tier-1 AIMD Sawtooth Oscillation Damping (0 tokens) ──
      const recentFlips = flipEvents.filter((f) => now - f.at <= sawtoothWindowMs);
      let reversalCount = 0;
      for (let i = 1; i < recentFlips.length; i++) {
        const prevIsDown = recentFlips[i - 1].type !== 'RAMP_UP';
        const currIsDown = recentFlips[i].type !== 'RAMP_UP';
        if (prevIsDown !== currIsDown) reversalCount += 1;
      }
      if (reversalCount >= sawtoothMinFlips && now >= sawtoothDampedUntilMs) {
        const stableTarget = Math.max(1, Math.min(lastStableGreenConcurrency, (controller?.maxConcurrency || 4) - 1));
        sawtoothDampedUntilMs = now + sawtoothWindowMs;
        applyGuardedPatch(
          {
            directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
            globalCeiling: stableTarget,
            rationale: `Detected ${reversalCount} AIMD sawtooth oscillation flips in ${Math.round(sawtoothWindowMs / 1000)}s — holding stable concurrency ceiling at ${stableTarget}.`
          },
          { source: 'TIER1' }
        );
        tickEvents.push({ type: 'TIER1_SAWTOOTH_DAMPED', stableTarget, reversalCount });
      }

      // ── 4. Tier-1 Correlated Fleet-Wide Failure Storm & 401 SSO Single-Alert (0 tokens) ──
      // Ignore pre-pause errors (o.at <= lastPauseEndedAtMs) so resuming from a Tier-1 pause NEVER immediately false-triggers Tier-2!
      const windowFailures = recentOutcomes.filter((o) => !o.ok && o.at > lastPauseEndedAtMs && now - o.at <= stormWindowMs);
      const appsByPattern = new Map();
      for (const f of windowFailures) {
        if (!appsByPattern.has(f.pattern)) appsByPattern.set(f.pattern, new Set());
        appsByPattern.get(f.pattern).add(f.repoUrl || f.appName);
      }

      // 4A: Correlated 401 / SSO Token Expiry -> 1 crisp alert instead of flooding DLQ!
      const authApps = appsByPattern.get('AUTH_EXPIRED_401');
      if (authApps && authApps.size >= stormMinApps && !authAlertEmitted) {
        authAlertEmitted = true;
        applyGuardedPatch(
          {
            directive: WATCHDOG_DIRECTIVES.ESCALATE_SINGLE_HUMAN_ALERT,
            reasonCode: 'AUTH_TOKEN_EXPIRED_401',
            pauseRemaining: true,
            summary: `Correlated 401/SSO authentication failures across ${authApps.size} distinct apps — paused remaining launches to prevent DLQ storm. Refresh credentials and resume.`
          },
          { source: 'TIER1' }
        );
        tickEvents.push({ type: 'TIER1_AUTH_STORM_SINGLE_ALERT', affectedApps: authApps.size });
      }

      // 4B: Correlated Infra Storm (503 / 429 / socket reset) -> Multi-Step Tier-1 Backoff (30s -> 60s -> 120s)!
      let activeStormPattern = null;
      let activeStormApps = 0;
      for (const [pat, appSet] of appsByPattern.entries()) {
        if (
          appSet.size >= stormMinApps &&
          [FAILURE_PATTERNS.RATE_LIMITED_429, FAILURE_PATTERNS.UPSTREAM_5XX_BURST, FAILURE_PATTERNS.TRANSIENT_SOCKET_RESET].includes(pat)
        ) {
          activeStormPattern = pat;
          activeStormApps = appSet.size;
          break;
        }
      }
      const backoffSteps =
        Array.isArray(stormBackoffStepsMs) && stormBackoffStepsMs.length > 0 ? stormBackoffStepsMs : [30_000, 60_000, 120_000];
      if (activeStormPattern && !controlPlane.launchPaused && stormPauseCount < backoffSteps.length) {
        const pauseDurationMs = backoffSteps[stormPauseCount] || 30_000;
        stormPauseCount += 1;
        applyGuardedPatch(
          {
            directive: WATCHDOG_DIRECTIVES.PAUSE_AND_PROBE,
            pauseMs: pauseDurationMs,
            probeOrigin: activeStormPattern,
            rationale: `Correlated ${activeStormPattern} storm across ${activeStormApps} distinct apps — Tier-1 backoff #${stormPauseCount}/${backoffSteps.length} pausing launches for ${Math.round(pauseDurationMs / 1000)}s.`
          },
          { source: 'TIER1' }
        );
        tickEvents.push({
          type: 'TIER1_INFRA_STORM_PAUSED',
          pattern: activeStormPattern,
          affectedApps: activeStormApps,
          backoffStep: stormPauseCount,
          pauseMs: pauseDurationMs
        });
      }

      // 4C: Tier-1 Deterministic Unblock for Retry-Exhausted / Dead-Lettered Upstream DAG Blockers (0 tokens)
      const allBlockedUpstreams = (metrics.stalledUpstreams || []).filter(
        (u) => u.downstreamCount >= 2 && !controlPlane.unblockedUpstreamUrls.has(u.repoUrl)
      );
      for (const u of allBlockedUpstreams) {
        if (u.retryExhausted || u.deadLettered) {
          applyGuardedPatch(
            {
              directive: WATCHDOG_DIRECTIVES.UNBLOCK_STALLED_DAG_NODE,
              upstreamRepoUrl: u.repoUrl,
              fallbackStatus: 'BLOCKED_UPSTREAM_TACTICAL_OVERRIDE',
              rationale: `Tier-1 deterministic DAG unblock: upstream ${u.appName} exhausted retries while blocking ${u.downstreamCount} downstream consumer(s).`
            },
            { source: 'TIER1' }
          );
          lastCompletionAtMs = now;
          tickEvents.push({ type: 'TIER1_DETERMINISTIC_DAG_UNBLOCK', upstreamRepoUrl: u.repoUrl, downstreamCount: u.downstreamCount });
        }
      }

      // ── 5. Tier-1 Memory-Starvation / Queue Unstick Kick & Wedged Dispatcher Invariant Check (0 tokens) ──
      if ((metrics.readyCount ?? 0) > 0 && (metrics.activeCount ?? 0) === 0 && !controlPlane.isLaunchPaused(now)) {
        if (!diskPressureActive) consecutiveWedgedDispatcherTicks += 1;
        if (typeof controller?.refreshFromHeadroom === 'function') controller.refreshFromHeadroom();
        if (typeof onKickLaunch === 'function') onKickLaunch();
        tickEvents.push({ type: 'TIER1_STARVATION_KICK', readyCount: metrics.readyCount });
        if (consecutiveWedgedDispatcherTicks >= 2) {
          recordRuntimeFault({
            faultType: 'SCHEDULER_INVARIANT_FAULT',
            component: 'dispatcher',
            signature: 'WEDGED_DISPATCHER_ZERO_ACTIVE_WITH_READY',
            detail: `Dispatcher remained at active=0 with ready=${metrics.readyCount} for ${consecutiveWedgedDispatcherTicks} consecutive ticks despite not paused.`
          });
        }
      } else {
        if (consecutiveWedgedDispatcherTicks >= 2 && (metrics.activeCount ?? 0) > 0) {
          recordRuntimeLearning({
            incidentType: 'SCHEDULER_INVARIANT_FAULT',
            signature: 'WEDGED_DISPATCHER_ZERO_ACTIVE_WITH_READY',
            observedMetrics: { wedgedTicks: consecutiveWedgedDispatcherTicks, activeCount: metrics.activeCount },
            mitigationAction: 'KICK_DISPATCHER_AND_REFRESH_HEADROOM',
            recovered: true,
            detail: `Recovered wedged dispatcher back to active=${metrics.activeCount}.`
          });
        }
        consecutiveWedgedDispatcherTicks = 0;
      }

      // ── 5.2. Tier-1 Hung-Process & Output-Livelock Detection + Tree-Kill Recovery (0 LLM tokens!) ──
      // Detects individual hung/livelocked build/test subprocesses EVEN while sibling workers keep completing!
      if (Array.isArray(metrics.activeProcesses) && metrics.activeProcesses.length > 0) {
        const hungFound = [];
        for (const proc of metrics.activeProcesses) {
          if (!proc || proc.pid == null || killedPids.has(proc.pid)) continue;
          const silentForMs = proc.silentForMs != null ? Number(proc.silentForMs) : Math.max(0, now - Number(proc.lastOutputAtMs || proc.startedAtMs || now));
          const elapsedMs = proc.elapsedMs != null ? Number(proc.elapsedMs) : Math.max(0, now - Number(proc.startedAtMs || now));
          const procIdleCap =
            proc.hungIdleThresholdMs > 0 ? Math.min(Number(proc.hungIdleThresholdMs), effectiveHungProcessIdleMs) : effectiveHungProcessIdleMs;
          let hangKind = null;
          if (proc.livelockDetected || (livelockRepeatThreshold > 0 && Number(proc.repeatLineCount || 0) >= livelockRepeatThreshold)) {
            hangKind = 'OUTPUT_LIVELOCK';
          } else if (silentForMs >= procIdleCap) {
            hangKind = 'SILENT_HANG';
          } else if (proc.maxDurationMs > 0 && elapsedMs >= Number(proc.maxDurationMs)) {
            hangKind = 'DEADLINE_OVERRUN';
          }
          if (hangKind) {
            hungFound.push({ ...proc, hangKind, silentForMs, elapsedMs, thresholdMs: procIdleCap });
          }
        }

        for (const hp of hungFound) {
          killedPids.add(hp.pid);
          const incidentType = hp.hangKind === 'OUTPUT_LIVELOCK' ? 'OUTPUT_LIVELOCK' : 'HUNG_PROCESS';
          const hungArms = ['KILL_HUNG_PROCESS_TREE_AND_REQUEUE', 'KILL_AND_EXTEND_TIMEOUT_RETRY'];
          const prior = recallRuntimePrior({
            incidentType,
            ecosystem: hp.ecosystem || 'portfolio',
            candidateArms: hungArms
          });
          const chosenArm = selectNonAvoidedArm(hungArms, prior) || 'KILL_HUNG_PROCESS_TREE_AND_REQUEUE';
          const reason = `Watchdog detected ${hp.hangKind} on pid=${hp.pid} (${hp.appName || hp.command}, silent=${Math.round(hp.silentForMs / 1000)}s, elapsed=${Math.round(hp.elapsedMs / 1000)}s)`;
          const detEv = emitEvent({
            type: 'WATCHDOG_HUNG_PROCESS_DETECTED',
            pid: hp.pid,
            appName: hp.appName || null,
            ecosystem: hp.ecosystem || 'unknown',
            hangKind: hp.hangKind,
            silentForMs: hp.silentForMs,
            elapsedMs: hp.elapsedMs,
            mitigationAction: chosenArm
          });
          tickEvents.push(detEv);

          let killRes = { killed: false };
          try {
            killRes =
              typeof onKillHungProcess === 'function'
                ? (await onKillHungProcess({ ...hp, reason })) || { killed: true }
                : terminateActiveSubprocess(hp.pid, { reason, hangKind: hp.hangKind });
          } catch {
            killRes = { killed: false };
          }
          const killed = Boolean(killRes?.killed !== false);
          hungProcessIncidents.push({
            at: new Date(now).toISOString(),
            pid: hp.pid,
            appName: hp.appName || null,
            ecosystem: hp.ecosystem || 'unknown',
            hangKind: hp.hangKind,
            silentForMs: hp.silentForMs,
            elapsedMs: hp.elapsedMs,
            killed,
            mitigationAction: chosenArm
          });
          if (killed) {
            tickEvents.push(emitEvent({ type: 'WATCHDOG_HUNG_PROCESS_KILLED', pid: hp.pid, appName: hp.appName || null, hangKind: hp.hangKind }));
            if (chosenArm === 'KILL_AND_EXTEND_TIMEOUT_RETRY' && controlPlane.timeoutMultiplier < 1.5) {
              applyGuardedPatch(
                {
                  directive: WATCHDOG_DIRECTIVES.UPDATE_RETRY_POLICY,
                  timeoutMultiplier: 1.5,
                  rationale: `Learned RSI prior (${chosenArm}): extending build timeout 1.5x after ${hp.hangKind} on ${hp.ecosystem || 'portfolio'}.`
                },
                { source: 'TIER1' }
              );
            }
            if (typeof onKickLaunch === 'function' && !controlPlane.isLaunchPaused(now)) onKickLaunch();
          }
          recordRuntimeLearning({
            incidentType,
            applicationId: hp.appName || 'portfolio-runtime',
            ecosystem: hp.ecosystem || 'portfolio',
            signature: `${hp.hangKind}:${hp.command || 'proc'}`,
            observedMetrics: { pid: hp.pid, silentForMs: hp.silentForMs, elapsedMs: hp.elapsedMs, repeatLineCount: hp.repeatLineCount || 0 },
            mitigationAction: chosenArm,
            failedMitigations: killed ? [] : [chosenArm],
            recovered: killed,
            durationMs: hp.elapsedMs,
            detail: reason
          });
        }
      }

      // ── 5.3. Tier-1 Runtime Faulty-Handling Detection & Self-Healing Containment (0 LLM tokens!) ──
      // Detects handler exceptions, identical-signature retry thrashing, payload fault spikes,
      // scheduler invariant violations, and timeout churn — then applies learned mitigation & records trajectory!
      const recentFaults = runtimeFaults.filter((f) => now - f.at <= stormWindowMs);
      if (recentFaults.length > 0) {
        const faultsByType = new Map();
        for (const f of recentFaults) {
          if (!faultsByType.has(f.faultType)) faultsByType.set(f.faultType, []);
          faultsByType.get(f.faultType).push(f);
        }
        for (const [faultType, group] of faultsByType.entries()) {
          const alreadyHandledRecent = faultyHandlingIncidents.some(
            (inc) => inc.faultType === faultType && now - Date.parse(inc.at) <= Math.max(effectiveTickIntervalMs * 2, 10_000)
          );
          if (alreadyHandledRecent) continue;
          const threshold = faultType === 'RETRY_THRASH_LOOP' || faultType === 'SCHEDULER_INVARIANT_FAULT' ? 1 : 2;
          if (group.length < threshold) continue;

          const sample = group[group.length - 1];
          const candidateArms =
            faultType === 'RETRY_THRASH_LOOP'
              ? ['SWITCH_RETRY_FAST_FAIL', 'SWITCH_RETRY_CONSERVATIVE', 'CLAMP_CONCURRENCY_AND_KICK_DISPATCHER']
              : faultType === 'SCHEDULER_INVARIANT_FAULT'
                ? ['KICK_DISPATCHER_AND_REFRESH_HEADROOM', 'SWITCH_RETRY_CONSERVATIVE']
                : ['SWITCH_RETRY_CONSERVATIVE', 'CLAMP_CONCURRENCY_AND_KICK_DISPATCHER', 'SWITCH_RETRY_FAST_FAIL'];
          const prior = recallRuntimePrior({
            incidentType: faultType,
            ecosystem: sample.ecosystem || 'portfolio',
            candidateArms
          });
          const chosenArm = selectNonAvoidedArm(candidateArms, prior) || candidateArms[0];
          let mitigationApplied = false;

          if (chosenArm === 'KICK_DISPATCHER_AND_REFRESH_HEADROOM') {
            if (typeof controller?.refreshFromHeadroom === 'function') controller.refreshFromHeadroom();
            if (typeof onKickLaunch === 'function') onKickLaunch();
            mitigationApplied = true;
          } else if (chosenArm === 'SWITCH_RETRY_FAST_FAIL') {
            mitigationApplied = applyGuardedPatch(
              {
                directive: WATCHDOG_DIRECTIVES.UPDATE_RETRY_POLICY,
                profile: RETRY_PROFILES.FAST_FAIL,
                rationale: `Faulty runtime handling (${faultType} x${group.length} on ${sample.component}): switching retry profile to FAST_FAIL to stop thrashing.`
              },
              { source: 'TIER1' }
            ).applied;
          } else if (chosenArm === 'SWITCH_RETRY_CONSERVATIVE') {
            mitigationApplied = applyGuardedPatch(
              {
                directive: WATCHDOG_DIRECTIVES.UPDATE_RETRY_POLICY,
                profile: RETRY_PROFILES.CONSERVATIVE,
                delayMultiplier: 1.5,
                rationale: `Faulty runtime handling (${faultType} x${group.length} on ${sample.component}): switching to CONSERVATIVE backoff.`
              },
              { source: 'TIER1' }
            ).applied;
          } else if (chosenArm === 'CLAMP_CONCURRENCY_AND_KICK_DISPATCHER') {
            const safeCap = Math.max(1, Math.min(lastStableGreenConcurrency, (controller?.currentLimit || 2) - 1));
            mitigationApplied = applyGuardedPatch(
              {
                directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
                globalCeiling: safeCap,
                rationale: `Faulty runtime handling (${faultType} x${group.length}): clamping concurrency to ${safeCap} and kicking dispatcher.`
              },
              { source: 'TIER1' }
            ).applied;
            if (typeof onKickLaunch === 'function') onKickLaunch();
          }

          const faultEv = emitEvent({
            type: 'WATCHDOG_FAULTY_HANDLING_DETECTED',
            faultType,
            count: group.length,
            component: sample.component,
            ecosystem: sample.ecosystem,
            signature: sample.signature,
            mitigationAction: chosenArm,
            mitigationApplied
          });
          faultyHandlingIncidents.push({
            at: faultEv.at,
            faultType,
            count: group.length,
            component: sample.component,
            ecosystem: sample.ecosystem,
            signature: sample.signature,
            mitigationAction: chosenArm,
            mitigationApplied
          });
          tickEvents.push(faultEv);
          recordRuntimeLearning({
            incidentType: faultType,
            applicationId: sample.appName || 'portfolio-runtime',
            ecosystem: sample.ecosystem || 'portfolio',
            signature: sample.signature,
            observedMetrics: { count: group.length, component: sample.component },
            mitigationAction: chosenArm,
            failedMitigations: mitigationApplied ? [] : [chosenArm],
            recovered: mitigationApplied,
            detail: `${faultType} (${group.length}x): ${sample.detail}`
          });
        }
      }

      // ── 5.5. Tier-1 Continuous Optimization Opportunity Monitor (0 LLM tokens!) ──
      // Proactively exploits idle CPU/RAM headroom, rebalances skewed work-stealing lanes,
      // boosts long-tail stragglers onto full CPU cores, and steals expired distributed leases.
      if (enableOptimizationMonitor) {
        const reclaimFn =
          typeof ledger?.reclaimExpiredDynamicWorkLeases === 'function'
            ? (wf, opts) => ledger.reclaimExpiredDynamicWorkLeases(wf, opts)
            : typeof ledger?.durable?.reclaimExpiredDynamicWorkLeases === 'function'
              ? (wf, opts) => ledger.durable.reclaimExpiredDynamicWorkLeases(wf, opts)
              : null;

        // 5.5A: Distributed SQLite stale-lease stealing so crashed/stalled peers never stall the fleet
        if (reclaimFn && workflowId) {
          try {
            const reclaimed = Number(reclaimFn(workflowId, { nowIso: new Date(now).toISOString() }) || 0);
            if (reclaimed > 0) {
              leasesReclaimed += reclaimed;
              const optEv = {
                at: new Date(now).toISOString(),
                type: 'WATCHDOG_OPT_STALE_LEASE_STEAL',
                workflowId,
                reclaimedCount: reclaimed
              };
              optimizationActions.push(optEv);
              tickEvents.push(emitEvent(optEv));
              if (typeof onKickLaunch === 'function' && !controlPlane.isLaunchPaused(now)) onKickLaunch();
            }
          } catch {
            // non-fatal on readonly/mock ledgers
          }
        }

        if (!controlPlane.isLaunchPaused(now) && !diskPressureActive && !controlPlane.humanEscalationActive) {
          const hasRecentInfraFailures = windowFailures.some((f) => f.category === 'INFRA_PRESSURE');

          // 5.5B: Idle CPU/RAM Headroom Scale-Up when backlog exists & system is healthy
          // Never override an active Tier-2/Inbox SET_CONCURRENCY_CAP or pending effectiveness window!
          const tier2CapProtected =
            Boolean(pendingEffectivenessCheck) ||
            (lastTier2CapOverrideAtMs > 0 && now - lastTier2CapOverrideAtMs < supervisorCooldownMs);
          if (
            (metrics.readyCount ?? 0) > 0 &&
            !hasRecentInfraFailures &&
            !tier2CapProtected &&
            now >= sawtoothDampedUntilMs &&
            controller
          ) {
            const freshHeadroom =
              typeof controller.refreshFromHeadroom === 'function' ? controller.refreshFromHeadroom() : null;
            const headroomCap = Math.min(
              controller.maxConcurrency || 64,
              freshHeadroom?.computedConcurrency ?? controller.maxConcurrency ?? 1
            );
            const curEffective = controlPlane.getEffectiveGlobalLimit(controller.currentLimit);
            if (headroomCap > curEffective) {
              const prevCeiling = controlPlane.globalCeiling;
              const prevLimit = controller.currentLimit;
              if (controlPlane.globalCeiling != null && controlPlane.globalCeiling < headroomCap) {
                const nextCeiling = Math.min(
                  headroomCap,
                  controlPlane.globalCeiling + Math.max(1, Math.ceil((headroomCap - controlPlane.globalCeiling) / 2))
                );
                applyGuardedPatch(
                  {
                    directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
                    globalCeiling: nextCeiling,
                    rationale: `Watchdog headroom monitor: lifting stale ceiling ${prevCeiling} -> ${nextCeiling} (headroom=${headroomCap}, ready=${metrics.readyCount}, 0 recent infra errors).`
                  },
                  { source: 'TIER1_OPT' }
                );
              }
              if (controller.currentLimit < headroomCap) {
                controller.currentLimit = Math.min(headroomCap, controller.currentLimit + 1);
              }
              const nextEffective = controlPlane.getEffectiveGlobalLimit(controller.currentLimit);
              if (nextEffective > curEffective) {
                headroomScaleUps += 1;
                const optEv = {
                  at: new Date(now).toISOString(),
                  type: 'WATCHDOG_OPT_HEADROOM_SCALE_UP',
                  fromEffectiveLimit: curEffective,
                  toEffectiveLimit: nextEffective,
                  prevControllerLimit: prevLimit,
                  newControllerLimit: controller.currentLimit,
                  headroomCap,
                  readyCount: metrics.readyCount
                };
                optimizationActions.push(optEv);
                tickEvents.push(emitEvent(optEv));
                if (typeof onKickLaunch === 'function') onKickLaunch();
              }
            }
          }

          // 5.5C: Comprehensive Imbalanced & Starved Queue Detection + Memory-Guided Rebalancing (0 LLM tokens!)
          // Detects: (1) lane depth skew >= threshold, (2) head-of-line queue starvation,
          // (3) single-ecosystem slot monopoly starving lightweight ecosystems!
          const ws = metrics.workStealing || null;
          const curActive = Number(metrics.activeCount ?? 0);
          const readyByEco = metrics.readyByEcosystem || {};
          const activeByEco = metrics.activeByEcosystem || {};
          const jvmActive = Object.entries(activeByEco)
            .filter(([eco]) => isJvmEcosystem(eco))
            .reduce((acc, [, n]) => acc + (Number(n) || 0), 0);
          const nonJvmReady = Object.entries(readyByEco)
            .filter(([eco]) => !isJvmEcosystem(eco))
            .reduce((acc, [, n]) => acc + (Number(n) || 0), 0);
          const jvmMonopolyDetected =
            curActive >= 3 && nonJvmReady >= 2 && jvmActive / Math.max(1, curActive) >= effectiveMaxJvmShare;
          const starvationDetected = Boolean(
            ws &&
              (Number(ws.starvedCount || 0) > 0 || Number(ws.maxQueueWaitMs || 0) >= effectiveQueueStarvationMs)
          );
          const wsSkewed = Boolean(
            ws &&
              (ws.totalReady ?? 0) >= 2 &&
              (ws.overloadedLanes?.length || 0) > 0 &&
              (Number(ws.imbalanceRatio || 1) >= effectiveQueueImbalanceThreshold || (ws.idleLanes?.length || 0) > 0)
          );

          if (wsSkewed || starvationDetected || jvmMonopolyDetected) {
            const incidentType = starvationDetected ? 'QUEUE_STARVATION' : 'QUEUE_IMBALANCE';
            const candidateArms = jvmMonopolyDetected
              ? ['REORDER_FAST_NON_JVM_FIRST', 'CAP_MONOPOLIZING_ECOSYSTEM', 'REBALANCE_WORK_STEALING_LANES']
              : ['REBALANCE_WORK_STEALING_LANES', 'RELAX_ECOSYSTEM_CAPS', 'REORDER_FAST_NON_JVM_FIRST'];
            const prior = recallRuntimePrior({
              incidentType,
              ecosystem: ws?.oldestQueuedEntry?.ecosystem || 'portfolio',
              candidateArms
            });
            const chosenArm = selectNonAvoidedArm(candidateArms, prior) || candidateArms[0];
            const tier2CapCooling = lastTier2CallAtMs > 0 && now - lastTier2CallAtMs < supervisorCooldownMs;
            const relaxedCaps = {};
            if (!hasRecentInfraFailures && !tier2CapCooling && controlPlane.ecosystemCaps.size > 0) {
              const headroomMax = controller?.maxConcurrency || 64;
              for (const [eco, cap] of controlPlane.ecosystemCaps.entries()) {
                const queuedForEco = Number(readyByEco[eco] || 0);
                if (queuedForEco >= 2 && cap < headroomMax) {
                  relaxedCaps[eco] = Math.min(headroomMax, cap + 1);
                }
              }
              if (Object.keys(relaxedCaps).length > 0) {
                applyGuardedPatch(
                  {
                    directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
                    ecosystemCaps: relaxedCaps,
                    rationale: `Watchdog work-stealing rebalance: relaxing ecosystem cap(s) ${JSON.stringify(relaxedCaps)} under healthy load.`
                  },
                  { source: 'TIER1_OPT' }
                );
              }
            }
            if ((jvmMonopolyDetected || chosenArm === 'REORDER_FAST_NON_JVM_FIRST') && controlPlane.priorityMode !== PRIORITY_MODES.FAST_NON_JVM_FIRST) {
              applyGuardedPatch(
                {
                  directive: WATCHDOG_DIRECTIVES.REORDER_EXECUTION_PLAN,
                  priorityMode: PRIORITY_MODES.FAST_NON_JVM_FIRST,
                  rationale: `Queue imbalance/monopoly detected (jvmActive=${jvmActive}/${curActive}, nonJvmReady=${nonJvmReady}, maxWaitMs=${ws?.maxQueueWaitMs ?? 0}) — prioritizing fast non-JVM queues.`
                },
                { source: 'TIER1_OPT' }
              );
            }
            if (jvmMonopolyDetected && chosenArm === 'CAP_MONOPOLIZING_ECOSYSTEM' && !tier2CapCooling) {
              const jvmCap = Math.max(1, Math.floor(curActive * effectiveMaxJvmShare));
              applyGuardedPatch(
                {
                  directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP,
                  ecosystemCaps: { 'java-maven': jvmCap, 'java-gradle': jvmCap },
                  rationale: `JVM monopoly detected (${jvmActive}/${curActive} slots) while ${nonJvmReady} lightweight repo(s) wait — capping JVM share at ${jvmCap}.`
                },
                { source: 'TIER1_OPT' }
              );
            }
            const rebalanceInfo =
              typeof onWorkStealRebalance === 'function' ? onWorkStealRebalance(ws) : null;
            workStealRebalances += 1;
            const imbalanceEv = emitEvent({
              type: 'WATCHDOG_QUEUE_IMBALANCE_DETECTED',
              incidentType,
              imbalanceRatio: ws?.imbalanceRatio ?? 1,
              maxQueueWaitMs: ws?.maxQueueWaitMs ?? 0,
              starvedCount: ws?.starvedCount ?? 0,
              jvmMonopolyDetected,
              mitigationAction: chosenArm
            });
            queueImbalanceIncidents.push({
              at: imbalanceEv.at,
              incidentType,
              imbalanceRatio: ws?.imbalanceRatio ?? 1,
              maxQueueWaitMs: ws?.maxQueueWaitMs ?? 0,
              starvedCount: ws?.starvedCount ?? 0,
              jvmMonopolyDetected,
              mitigationAction: chosenArm
            });
            tickEvents.push(imbalanceEv);
            const optEv = {
              at: new Date(now).toISOString(),
              type: 'WATCHDOG_OPT_WORK_STEAL_REBALANCE',
              imbalanceRatio: ws?.imbalanceRatio ?? 1,
              overloadedLanes: ws?.overloadedLanes || [],
              idleLanes: ws?.idleLanes || [],
              relaxedCaps,
              mitigationAction: chosenArm,
              rebalanceInfo
            };
            optimizationActions.push(optEv);
            tickEvents.push(emitEvent(optEv));
            lastImbalanceIncident = {
              tick: tickCount,
              incidentType,
              ecosystem: ws?.oldestQueuedEntry?.ecosystem || 'portfolio',
              mitigationAction: chosenArm,
              prevImbalanceRatio: Number(ws?.imbalanceRatio || 1),
              prevStarvedCount: Number(ws?.starvedCount || 0)
            };
            if (typeof onKickLaunch === 'function') onKickLaunch();
          }

          // 5.5D: Long-Tail Straggler Core Boost (last 1-2 repos get full inner build CPU thread budget!)
          const inTailPhase =
            (metrics.activeCount ?? 0) > 0 &&
            (metrics.activeCount ?? 0) <= 2 &&
            (metrics.readyCount ?? 0) === 0 &&
            (metrics.waitingDagCount ?? 0) === 0 &&
            (metrics.distributedPendingCount ?? 0) === 0;
          if (inTailPhase && !tailBoostActive) {
            tailBoostActive = true;
            tailBoostActivations += 1;
            if (typeof onTailBoostChange === 'function') {
              onTailBoostChange(true, { activeCount: metrics.activeCount });
            }
            const optEv = {
              at: new Date(now).toISOString(),
              type: 'WATCHDOG_OPT_TAIL_STRAGGLER_BOOST',
              activeCount: metrics.activeCount,
              rationale: `Portfolio entered long-tail (${metrics.activeCount} active, 0 queued/waiting) — granting full host CPU thread budget to stragglers.`
            };
            optimizationActions.push(optEv);
            tickEvents.push(emitEvent(optEv));
          } else if (!inTailPhase && tailBoostActive) {
            tailBoostActive = false;
            if (typeof onTailBoostChange === 'function') {
              onTailBoostChange(false, { activeCount: metrics.activeCount });
            }
            tickEvents.push(
              emitEvent({
                type: 'WATCHDOG_OPT_TAIL_STRAGGLER_BOOST_CLEARED',
                activeCount: metrics.activeCount,
                readyCount: metrics.readyCount
              })
            );
          }

          // 5.5E: Unified Elastic 5-Lane Queue Budget Rebalancing (0 LLM tokens!)
          // Shifts permits between Lane 1 (Git IO lookahead), Lane 4 (Post-Scan & Compression),
          // Lane 5 (Background Cleanup), and Code-Graph worker threads based on live queue backpressure!
          const lq = metrics.laneQueues || null;
          if (lq && typeof onElasticLaneRebalance === 'function') {
            const plan = {};
            const curActive = metrics.activeCount ?? 0;
            const curReady = metrics.readyCount ?? 0;
            const freeDisk = disk?.freeDiskMb ?? null;
            const preEmptiveDiskLow = freeDisk != null && freeDisk < diskMinFreeMb * 2;

            if (preEmptiveDiskLow) {
              if ((lq.maxBufferedClones ?? 0) > 2) plan.maxBufferedClones = 2;
              if ((lq.specLimit ?? 0) > 4) plan.specLimit = 4;
              if ((lq.cleanupLimit ?? 0) < 12) plan.cleanupConcurrency = 12;
            }
            if (
              (lq.postScanQueued ?? 0) >= Math.max(2, lq.postScanLimit ?? 4) ||
              (curActive <= 2 && curReady === 0 && ((lq.postScanQueued ?? 0) > 0 || (lq.compressionQueued ?? 0) > 0))
            ) {
              const curPs = Math.max(1, Number(lq.postScanLimit) || 8);
              const targetPs = Math.min(32, Math.max(curPs + 4, Math.ceil(curPs * 1.5)));
              if (targetPs > curPs) plan.postScanLimit = targetPs;
              if (curActive <= 2 && (lq.compressionLimit ?? 2) < 6) {
                plan.compressionLimit = 6;
              }
            } else if (curActive >= 4 && (lq.compressionLimit ?? 2) > 2) {
              // Protect heavy Lane 3 builds from compression CPU contention
              plan.compressionLimit = 2;
            }
            if ((lq.blockedDagCount ?? 0) > 0 && curActive <= 2 && (lq.codeGraphMaxWorkers ?? 2) < 4) {
              plan.codeGraphWorkers = 4;
            }

            if (Object.keys(plan).length > 0) {
              const applied = onElasticLaneRebalance(plan) || plan;
              elasticLaneRebalances += 1;
              const optEv = {
                at: new Date(now).toISOString(),
                type: 'WATCHDOG_OPT_ELASTIC_LANE_REBALANCE',
                adjustments: applied,
                laneQueues: lq
              };
              optimizationActions.push(optEv);
              tickEvents.push(emitEvent(optEv));
              if (typeof onKickLaunch === 'function') onKickLaunch();
            }
          }
        }
      }

      // ── 6. Tier-2 Event-Triggered Inferential Supervisor (0 tokens on healthy runs!) ──
      let anomalyType = null;
      let anomalyReason = null;

      const hasRemainingWork = (metrics.readyCount ?? 0) > 0 || (metrics.activeCount ?? 0) > 0 || (metrics.waitingDagCount ?? 0) > 0;
      const msStalled = now - lastCompletionAtMs;
      const effectiveStallThresholdMs = Math.max(
        stallThresholdMs,
        Math.round((Number(metrics.maxActiveExpectedDurationMs) || 0) * 1.5)
      );
      const hasLiveBuildActivity =
        (metrics.activeCount ?? 0) > 0 &&
        lastActivityAtMs > 0 &&
        now - lastActivityAtMs < Math.min(effectiveStallThresholdMs, 60_000);
      const blockedUpstreams = allBlockedUpstreams.filter(
        (u) => !u.retryExhausted && !u.deadLettered && !controlPlane.unblockedUpstreamUrls.has(u.repoUrl)
      );

      if (blockedUpstreams.length > 0) {
        anomalyType = 'CRITICAL_DAG_BOTTLENECK';
        anomalyReason = `Upstream Parent BOM(s) [${blockedUpstreams.map((u) => `${u.appName} (blocks ${u.downstreamCount})`).join(', ')}] failed/stalled and are blocking downstream consumers.`;
      } else if (activeStormPattern && !controlPlane.launchPaused && stormPauseCount >= backoffSteps.length) {
        anomalyType = 'CORRELATED_FAILURE_STORM_PERSISTING';
        anomalyReason = `Correlated ${activeStormPattern} failures across ${activeStormApps} apps persisted after all ${backoffSteps.length} Tier-1 backoff pauses.`;
      } else if (hasRemainingWork && msStalled >= effectiveStallThresholdMs && !hasLiveBuildActivity) {
        anomalyType = 'GLOBAL_STALL_DETECTED';
        anomalyReason = `0 application completions for ${Math.round(msStalled / 1000)}s (threshold ${Math.round(effectiveStallThresholdMs / 1000)}s) while ${metrics.readyCount ?? 0} queued / ${metrics.activeCount ?? 0} active.`;
      } else if (!controlPlane.isLaunchPaused(now)) {
        const postPauseTail = recentOutcomes.filter((o) => o.at > lastPauseEndedAtMs).slice(-8);
        // Filter PERSISTENT_DEGRADATION strictly to post-pause INFRA_PRESSURE (scheduler tuning cannot fix APP_DETERMINISTIC compile/test bugs!)
        if (postPauseTail.length >= 4) {
          const infraFailRate = postPauseTail.filter((o) => !o.ok && o.category === 'INFRA_PRESSURE').length / postPauseTail.length;
          if (infraFailRate >= 0.4 && hasRemainingWork) {
            anomalyType = 'PERSISTENT_DEGRADATION';
            anomalyReason = `High rolling infrastructure failure rate (${Math.round(infraFailRate * 100)}% INFRA_PRESSURE over last ${postPauseTail.length} post-pause outcomes).`;
          }
        }
      }

      const cooldownOk = lastTier2CallAtMs === 0 || now - lastTier2CallAtMs >= supervisorCooldownMs;
      if (anomalyType && cooldownOk && tier2Calls < maxSupervisorCalls && !controlPlane.humanEscalationActive) {
        const packet = buildAnomalyPacket({ anomalyType, anomalyReason, metrics, disk });
        tier2Calls += 1;
        lastTier2CallAtMs = now;

        if (typeof supervisorCallback === 'function') {
          const preSnapshot = controlPlane.snapshotState();
          let response = null;
          try {
            response = await supervisorCallback(packet);
          } catch (err) {
            emitEvent({ type: 'TIER2_SUPERVISOR_ERROR', anomalyType, error: err.message });
          }

          const patches = Array.isArray(response?.patches)
            ? response.patches
            : response?.directive
              ? [response]
              : [];

          let appliedFirst = null;
          let appliedCount = 0;
          const avoidDirs = new Set(Array.isArray(packet.avoidActions) ? packet.avoidActions : []);
          const nonAvoidedPatches = patches.filter((p) => p && !avoidDirs.has(String(p.directive || '').trim()));
          const orderedPatches = nonAvoidedPatches.length > 0 ? nonAvoidedPatches : patches;
          for (const p of orderedPatches.slice(0, 8)) {
            if (appliedCount >= 4) break;
            const res = applyGuardedPatch(p, { source: 'TIER2_SUPERVISOR' });
            if (res.applied) {
              appliedCount += 1;
              if (!appliedFirst) appliedFirst = res.record;
            }
          }

          if (appliedFirst && appliedFirst.directive !== WATCHDOG_DIRECTIVES.ESCALATE_SINGLE_HUMAN_ALERT) {
            pendingEffectivenessCheck = {
              appliedAtTick: tickCount,
              completionsAtApply: totalCompletions,
              failuresAtApply: totalFailures,
              preSnapshot,
              patch: appliedFirst,
              anomalyType
            };
          }
          tickEvents.push({ type: 'TIER2_SUPERVISOR_INVOKED', anomalyType, patchesCount: patches.length });
        } else if (typeof onWakeAgent === 'function') {
          // Headless batch mode -> emit bounded Turn-1 anomaly packet onto OpenCode v1.19.x wake-up bus!
          onWakeAgent({
            eventType: 'WATCHDOG_INTERVENTION_NEEDED',
            priority: 'HIGH',
            failurePattern: anomalyType,
            summary: `Scheduler Watchdog detected ${anomalyType}: ${anomalyReason}`,
            suggestedAction: 'Review anomaly packet and issue bounded concurrency, retry, or DAG unblock directive.',
            compactPromptDigest: packet.compactPromptDigest
          });
          tickEvents.push({ type: 'TIER2_WAKE_AGENT_EMITTED', anomalyType });
        }
      }

      return { tickCount, tickEvents, controlPlane: controlPlane.snapshotState() };
    } finally {
      evaluating = false;
    }
  };

  const start = () => {
    if (timerHandle || disposed || !(effectiveTickIntervalMs > 0)) return;
    timerHandle = setInterval(() => {
      evaluateTick().catch(() => {});
    }, effectiveTickIntervalMs);
    if (typeof timerHandle.unref === 'function') timerHandle.unref();
  };

  const stop = () => {
    disposed = true;
    if (timerHandle) {
      clearInterval(timerHandle);
      timerHandle = null;
    }
    return getSummary();
  };

  const getSummary = () => ({
    ticksExecuted: tickCount,
    tickIntervalMs: effectiveTickIntervalMs,
    hungProcessIdleMs: effectiveHungProcessIdleMs,
    queueImbalanceThreshold: effectiveQueueImbalanceThreshold,
    queueStarvationMs: effectiveQueueStarvationMs,
    optimizationMonitorEnabled: Boolean(enableOptimizationMonitor),
    totalCompletions,
    totalFailures,
    tier1ActionsCount: tier1Actions.length,
    optimizationActionsCount: optimizationActions.length,
    hungProcessIncidentsCount: hungProcessIncidents.length,
    queueImbalanceIncidentsCount: queueImbalanceIncidents.length,
    faultyHandlingIncidentsCount: faultyHandlingIncidents.length,
    runtimeTrajectoriesRecorded,
    runtimeMemoryRecalls,
    headroomScaleUps,
    workStealRebalances,
    tailBoostActivations,
    tailBoostActive,
    leasesReclaimed,
    elasticLaneRebalances,
    tier2SupervisorCalls: tier2Calls,
    tier2InterventionsCount: tier2Interventions.length,
    autoRevertsCount: autoReverts.length,
    rejectedPatchesCount: rejectedPatches.length,
    humanAlertsCount: humanAlerts.length,
    tier1Actions,
    optimizationActions,
    hungProcessIncidents,
    queueImbalanceIncidents,
    faultyHandlingIncidents,
    tier2Interventions,
    autoReverts,
    rejectedPatches,
    humanAlerts,
    finalControlPlane: controlPlane.snapshotState()
  });

  return {
    controlPlane,
    start,
    stop,
    evaluateTick,
    recordCompletion,
    recordFailure,
    recordRuntimeFault,
    recordActivity,
    recordConcurrencyFlip,
    getSummary
  };
}
