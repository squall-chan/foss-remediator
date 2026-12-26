import fs from 'node:fs';
import os from 'node:os';
import { FAILURE_PATTERNS } from './resilience.mjs';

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
  onWatchdogEvent = null,
  onWakeAgent = null,
  supervisorCallback = null,
  ledger = null,
  runId = 'default',
  workflowId = null,
  enableOptimizationMonitor = true,
  tickIntervalMs = WATCHDOG_INTERVAL_BOUNDS.DEFAULT_MS,
  stallThresholdMs = 300_000,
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
  nowFn = () => Date.now()
} = {}) {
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

  // Tier-1 Continuous Optimization Monitor state (0 LLM tokens!)
  const optimizationActions = [];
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
  let pendingEffectivenessCheck = null; // { appliedAtTick, completionsAtApply, failuresAtApply, preSnapshot, patch }

  const tier1Actions = [];
  const tier2Interventions = [];
  const autoReverts = [];
  const humanAlerts = [];
  const rejectedPatches = [];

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

  const recordFailure = ({ repoUrl, appName, ecosystem = 'unknown', pattern = 'UNKNOWN', category = 'APP_DETERMINISTIC', error = '' } = {}) => {
    const now = nowFn();
    totalFailures += 1;
    const isAuth = AUTH_EXPIRED_RE.test(String(error || ''));
    recentOutcomes.push({
      at: now,
      repoUrl,
      appName,
      ecosystem,
      ok: false,
      pattern: isAuth ? 'AUTH_EXPIRED_401' : pattern,
      category: isAuth ? 'INFRA_PRESSURE' : category,
      error: String(error || '').slice(0, 220)
    });
    if (recentOutcomes.length > 200) recentOutcomes.shift();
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

    // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT — volatile tick/metrics moved to Zone 3!)
    const compactPromptDigest = [
      `[SCHEDULER WATCHDOG ANOMALY — STATIC PREFIX]`,
      `Role: Tier-2 Portfolio Scheduler Watchdog strategist (control-plane tuning only).`,
      `Allowed Typed Directives: ${Object.values(WATCHDOG_DIRECTIVES).join(' | ')}`,
      `Hard Fence: NEVER disable GR-001..GR-010v2 or STOP-003 (verifyBuild). Return strict JSON directives only.`,
      `--- SHARED ANOMALY CLASS ---`,
      `Anomaly: ${anomalyType} | Reason: ${anomalyReason}`,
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
          if (typeof onKickLaunch === 'function') onKickLaunch();
        }
        pendingEffectivenessCheck = null;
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

      // ── 1. Tier-1 Pause-and-Probe Auto-Resume ──
      if (controlPlane.launchPaused && !controlPlane.humanEscalationActive) {
        let shouldResume = controlPlane.pauseUntilMs > 0 && now >= controlPlane.pauseUntilMs;
        if (typeof onHealthProbe === 'function') {
          try {
            const probe = await onHealthProbe({ origin: controlPlane.probeOrigin, reason: controlPlane.pauseReason });
            if (probe?.healthy) shouldResume = true;
          } catch {
            // stay paused until healthy or timeout
          }
        }
        if (shouldResume) {
          lastPauseEndedAtMs = now;
          applyGuardedPatch(
            { directive: WATCHDOG_DIRECTIVES.RESUME_LAUNCHES, rationale: 'Health probe healthy or pause window elapsed — resuming launches.' },
            { source: 'TIER1' }
          );
          tickEvents.push({ type: 'TIER1_RESUMED_LAUNCHES' });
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

      // ── 5. Tier-1 Memory-Starvation / Queue Unstick Kick (0 tokens) ──
      if ((metrics.readyCount ?? 0) > 0 && (metrics.activeCount ?? 0) === 0 && !controlPlane.isLaunchPaused(now)) {
        if (typeof controller?.refreshFromHeadroom === 'function') controller.refreshFromHeadroom();
        if (typeof onKickLaunch === 'function') onKickLaunch();
        tickEvents.push({ type: 'TIER1_STARVATION_KICK', readyCount: metrics.readyCount });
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

          // 5.5C: Work-Stealing Lane Imbalance Rebalance & Over-Restrictive Ecosystem Cap Relaxation
          const ws = metrics.workStealing || null;
          const wsSkewed =
            ws &&
            (ws.totalReady ?? 0) >= 2 &&
            (ws.overloadedLanes?.length || 0) > 0 &&
            (Number(ws.imbalanceRatio || 1) >= 2.0 || (ws.idleLanes?.length || 0) > 0);
          if (wsSkewed) {
            const tier2CapCooling = lastTier2CallAtMs > 0 && now - lastTier2CallAtMs < supervisorCooldownMs;
            const relaxedCaps = {};
            if (!hasRecentInfraFailures && !tier2CapCooling && controlPlane.ecosystemCaps.size > 0) {
              const headroomMax = controller?.maxConcurrency || 64;
              for (const [eco, cap] of controlPlane.ecosystemCaps.entries()) {
                const queuedForEco = Number(metrics.readyByEcosystem?.[eco] || 0);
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
            const rebalanceInfo =
              typeof onWorkStealRebalance === 'function' ? onWorkStealRebalance(ws) : null;
            workStealRebalances += 1;
            const optEv = {
              at: new Date(now).toISOString(),
              type: 'WATCHDOG_OPT_WORK_STEAL_REBALANCE',
              imbalanceRatio: ws.imbalanceRatio,
              overloadedLanes: ws.overloadedLanes,
              idleLanes: ws.idleLanes,
              relaxedCaps,
              rebalanceInfo
            };
            optimizationActions.push(optEv);
            tickEvents.push(emitEvent(optEv));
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
          for (const p of patches.slice(0, 8)) {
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
              patch: appliedFirst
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
    if (timerHandle || disposed || !(tickIntervalMs > 0)) return;
    timerHandle = setInterval(() => {
      evaluateTick().catch(() => {});
    }, tickIntervalMs);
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
    tickIntervalMs,
    optimizationMonitorEnabled: Boolean(enableOptimizationMonitor),
    totalCompletions,
    totalFailures,
    tier1ActionsCount: tier1Actions.length,
    optimizationActionsCount: optimizationActions.length,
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
    recordActivity,
    recordConcurrencyFlip,
    getSummary
  };
}
