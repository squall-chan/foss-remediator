/**
 * SOTA Multi-Lane Priority Work-Stealing Scheduler (Chase-Lev Inspired + Heterogeneous RAM Bin-Packing)
 *
 * Replaces flat FIFO queues and static upfront modulo sharding with dynamic work-stealing:
 *  - Dynamically classifies every ready repository into specialized priority lanes:
 *      1. CRITICAL_BOM         — Upstream Parent POM / shared BOM producers blocking downstream repos
 *      2. LIGHTWEIGHT_POLYGLOT — Fast non-JVM ecosystems (Node, Python, Go, Rust, .NET, Ruby, PHP)
 *      3. JVM_HEAVY            — Heavy JVM repos (Maven / Gradle / unknown)
 *      4. RECOVERY_RETRY       — Deferred transient retries isolated from starving fresh critical work
 *  - Whenever a worker slot finishes in its affinity lane and that lane is empty OR blocked by RAM/ecosystem
 *    caps, `popOrSteal()` dynamically steals the best feasible task from the most overloaded sibling lane
 *    (prioritizing CRITICAL_BOM first, then highest backlog depth, with tail memory-fit stealing for RAM pockets).
 *  - Exposes live imbalance & steal telemetry to the Periodic Optimization Watchdog so Watchdog can trigger
 *    proactive lane rebalancing and ecosystem-cap relaxation at 0 LLM tokens.
 */

export const WORK_STEALING_LANES = Object.freeze({
  CRITICAL_BOM: 'CRITICAL_BOM',
  LIGHTWEIGHT_POLYGLOT: 'LIGHTWEIGHT_POLYGLOT',
  JVM_HEAVY: 'JVM_HEAVY',
  RECOVERY_RETRY: 'RECOVERY_RETRY'
});

export const WORK_STEALING_LANE_ORDER = Object.freeze([
  WORK_STEALING_LANES.CRITICAL_BOM,
  WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT,
  WORK_STEALING_LANES.JVM_HEAVY,
  WORK_STEALING_LANES.RECOVERY_RETRY
]);

const JVM_ECOSYSTEMS = new Set(['java-maven', 'java-gradle']);
const LIGHTWEIGHT_ECOSYSTEMS = new Set([
  'node-npm',
  'python-pip',
  'go-mod',
  'rust-cargo',
  'dotnet-nuget',
  'ruby-bundler',
  'php-composer'
]);

/**
 * Dynamically classifies a scheduler entry into its optimal work-stealing lane.
 * Never treated as a static shard — entries can migrate lanes at runtime when speculative
 * clone reveals the actual ecosystem (e.g. unknown -> node-npm).
 */
export function classifyEntryLane(entry, { isRetry = false } = {}) {
  const planNode = entry?.planNode || entry || {};
  if (isRetry) return WORK_STEALING_LANES.RECOVERY_RETRY;
  if ((Number(planNode.downstreamCount) || 0) > 0 || Boolean(planNode.isParentOrBomRepo)) {
    return WORK_STEALING_LANES.CRITICAL_BOM;
  }
  const eco = String(planNode.ecosystem || 'unknown').toLowerCase();
  if (LIGHTWEIGHT_ECOSYSTEMS.has(eco)) {
    return WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT;
  }
  if (JVM_ECOSYSTEMS.has(eco)) {
    return WORK_STEALING_LANES.JVM_HEAVY;
  }
  const estMb = Number(planNode.estimatedMemoryMb || 0);
  if (estMb > 0 && estMb <= 768) {
    return WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT;
  }
  return WORK_STEALING_LANES.JVM_HEAVY;
}

/**
 * Normalizes distributed worker configuration and migrates legacy static `--shard i/N` flags
 * to dynamic pull-based work-stealing (NEVER static upfront modulo sharding!).
 */
export function normalizeDynamicWorkerSpec({
  shard = null,
  workerId = null,
  distributedWorkStealing = false,
  pid = process.pid
} = {}) {
  const trimmedWorker = workerId ? String(workerId).trim() : '';
  let legacyShardSpec = null;
  let warning = null;

  if (shard != null && String(shard).trim() !== '') {
    const m = String(shard).trim().match(/^(\d+)\s*\/\s*(\d+)$/);
    if (m) {
      const index = Number.parseInt(m[1], 10);
      const total = Number.parseInt(m[2], 10);
      if (index >= 1 && total >= 1 && index <= total) {
        legacyShardSpec = { index, total };
      }
    }
    const derivedWorkerId =
      trimmedWorker ||
      (legacyShardSpec ? `worker-${legacyShardSpec.index}-of-${legacyShardSpec.total}` : `worker-dyn-${pid}`);
    warning =
      `Static upfront sharding (--shard ${String(shard).trim()}) is prohibited and has been converted automatically ` +
      `into dynamic SQLite pull-based work-stealing (workerId=${derivedWorkerId}). All workers pull & steal dynamically from the shared queue.`;
    return {
      enabled: true,
      workerId: derivedWorkerId,
      legacyShardConverted: true,
      legacyShardSpec,
      warning
    };
  }

  if (Boolean(distributedWorkStealing) || Boolean(trimmedWorker)) {
    return {
      enabled: true,
      workerId: trimmedWorker || `worker-${pid}-${Math.random().toString(36).slice(2, 6)}`,
      legacyShardConverted: false,
      legacyShardSpec: null,
      warning: null
    };
  }

  return {
    enabled: false,
    workerId: null,
    legacyShardConverted: false,
    legacyShardSpec: null,
    warning: null
  };
}

/**
 * Multi-Lane Priority Work-Stealing Queue Pool.
 * Supports dynamic work-stealing across lanes, RAM-aware tail stealing, and live Watchdog rebalancing.
 */
export class WorkStealingQueuePool {
  constructor({ nowFn = () => Date.now() } = {}) {
    this.nowFn = typeof nowFn === 'function' ? nowFn : () => Date.now();
    this.lanes = new Map();
    for (const laneName of WORK_STEALING_LANE_ORDER) {
      this.lanes.set(laneName, []);
    }
    this.popsExecuted = 0;
    this.stealsExecuted = 0;
    this.rebalancesExecuted = 0;
    this.agingBoostsApplied = 0;
    this.ecosystemDurationEwma = new Map(); // ecoLower -> ewmaMs
    this.parentCohortDurationEwma = new Map(); // parentKeyLower -> ewmaMs
    this.popsByLane = Object.fromEntries(WORK_STEALING_LANE_ORDER.map((l) => [l, 0]));
    this.stealsBySourceLane = Object.fromEntries(WORK_STEALING_LANE_ORDER.map((l) => [l, 0]));
    this.stealsByTargetLane = Object.fromEntries(WORK_STEALING_LANE_ORDER.map((l) => [l, 0]));
  }

  get size() {
    let total = 0;
    for (const arr of this.lanes.values()) total += arr.length;
    return total;
  }

  push(entry, { isRetry = false, lane = null } = {}) {
    const resolvedLane = lane && this.lanes.has(lane) ? lane : classifyEntryLane(entry, { isRetry });
    entry._workStealingLane = resolvedLane;
    entry._isRetryEntry = Boolean(isRetry);
    if (!entry._queuedAtMs) entry._queuedAtMs = this.nowFn();
    this.lanes.get(resolvedLane).push(entry);
    return resolvedLane;
  }

  pushMany(entries = [], opts = {}) {
    for (const entry of entries || []) {
      this.push(entry, opts);
    }
  }

  /**
   * Removes an unstarted queued entry by `repoUrl` (used by Mid-Flight Dynamic DAG Edge Discovery
   * when speculative cloning reveals a previously unknown upstream parent dependency!).
   */
  removeByRepoUrl(repoUrl) {
    for (const arr of this.lanes.values()) {
      const idx = arr.findIndex((e) => e?.planNode?.repoUrl === repoUrl);
      if (idx !== -1) {
        return arr.splice(idx, 1)[0];
      }
    }
    return null;
  }

  /**
   * Promotes an unstarted queued producer repo into the `CRITICAL_BOM` lane the instant
   * a mid-flight downstream consumer dependency is discovered!
   */
  promoteToCriticalBom(repoUrl) {
    for (const [laneName, arr] of this.lanes.entries()) {
      const idx = arr.findIndex((e) => e?.planNode?.repoUrl === repoUrl);
      if (idx !== -1) {
        if (laneName === WORK_STEALING_LANES.CRITICAL_BOM) return true;
        const [entry] = arr.splice(idx, 1);
        entry._workStealingLane = WORK_STEALING_LANES.CRITICAL_BOM;
        this.lanes.get(WORK_STEALING_LANES.CRITICAL_BOM).unshift(entry);
        return true;
      }
    }
    return false;
  }

  /**
   * Records observed build duration for rolling online EWMA estimation per ecosystem & parent cohort
   * so slow cohorts are launched earlier (minimizing enterprise long-tail makespan!).
   */
  recordCompletedDuration({ ecosystem = null, parentKey = null, durationMs = 0 } = {}) {
    const d = Number(durationMs);
    if (!Number.isFinite(d) || d <= 0) return;
    const eco = String(ecosystem || '').trim().toLowerCase();
    if (eco && eco !== 'unknown') {
      const prev = this.ecosystemDurationEwma.get(eco);
      this.ecosystemDurationEwma.set(eco, prev == null ? d : Math.round(prev * 0.7 + d * 0.3));
    }
    const pk = String(parentKey || '').trim().toLowerCase();
    if (pk) {
      const prev = this.parentCohortDurationEwma.get(pk);
      this.parentCohortDurationEwma.set(pk, prev == null ? d : Math.round(prev * 0.7 + d * 0.3));
    }
  }

  getEstimatedDurationMs(entry) {
    const pn = entry?.planNode || {};
    const pk = String(pn.parentKey || pn.upstreamDeps?.[0]?.artifactKey || '').trim().toLowerCase();
    if (pk && this.parentCohortDurationEwma.has(pk)) return this.parentCohortDurationEwma.get(pk);
    const eco = String(pn.ecosystem || '').trim().toLowerCase();
    if (eco && this.ecosystemDurationEwma.has(eco)) return this.ecosystemDurationEwma.get(eco);
    return Number(pn.historicalDurationMs || pn.heftRankMs || 0);
  }

  /**
   * Computes bounded anti-starvation priority aging boost so low-priority / deferred entries
   * cannot starve indefinitely across 500+ repo enterprise queues.
   */
  getAgePriorityBonus(entry, { nowMs = this.nowFn(), agingWindowMs = 60_000, bonusPerWindow = 50, maxBonus = 1000 } = {}) {
    const qAt = Number(entry?._queuedAtMs || 0);
    if (!(qAt > 0) || nowMs <= qAt) return 0;
    const windows = Math.floor((nowMs - qAt) / Math.max(1000, agingWindowMs));
    if (windows <= 0) return 0;
    return Math.min(maxBonus, windows * bonusPerWindow);
  }

  /**
   * Applies live EWMA duration re-scoring and anti-starvation aging across all queued entries.
   */
  applyDynamicRescoring({ nowMs = this.nowFn(), agingWindowMs = 60_000 } = {}) {
    let updated = 0;
    let aged = 0;
    for (const arr of this.lanes.values()) {
      for (const entry of arr) {
        if (!entry?.planNode) continue;
        const est = this.getEstimatedDurationMs(entry);
        if (est > 0) {
          entry.planNode.dynamicHeftRankMs = Math.max(Number(entry.planNode.heftRankMs || 0), est);
          updated += 1;
        }
        const ageBonus = this.getAgePriorityBonus(entry, { nowMs, agingWindowMs });
        entry.planNode.agePriorityBonus = ageBonus;
        if (ageBonus > 0) {
          aged += 1;
          this.agingBoostsApplied += 1;
        }
      }
    }
    return { updated, aged };
  }

  sortAll(compareFn) {
    if (typeof compareFn !== 'function') return;
    for (const arr of this.lanes.values()) {
      if (arr.length > 1) arr.sort(compareFn);
    }
  }

  /**
   * Re-evaluates lane membership for every queued entry (e.g. after speculative clone detects
   * the actual ecosystem or when Watchdog requests a rebalance) and re-sorts all lanes.
   */
  rebalance(compareFn = null) {
    const all = [];
    for (const arr of this.lanes.values()) {
      while (arr.length > 0) all.push(arr.pop());
    }
    let migrated = 0;
    for (const entry of all) {
      const prevLane = entry._workStealingLane;
      const nextLane = classifyEntryLane(entry, { isRetry: Boolean(entry._isRetryEntry) });
      if (prevLane && prevLane !== nextLane) migrated += 1;
      entry._workStealingLane = nextLane;
      this.lanes.get(nextLane).push(entry);
    }
    if (typeof compareFn === 'function') this.sortAll(compareFn);
    this.rebalancesExecuted += 1;
    return { totalQueued: all.length, migrated };
  }

  /**
   * Returns a priority-ordered read-only snapshot of all ready items across lanes
   * (used by speculative lookahead prefetch & CVE affinity calculation).
   */
  getAllReady() {
    const out = [];
    for (const laneName of WORK_STEALING_LANE_ORDER) {
      const arr = this.lanes.get(laneName);
      for (const item of arr) out.push(item);
    }
    return out;
  }

  getReadyByEcosystem() {
    const counts = {};
    for (const arr of this.lanes.values()) {
      for (const item of arr) {
        const eco = String(item?.planNode?.ecosystem || 'unknown').toLowerCase();
        counts[eco] = (counts[eco] || 0) + 1;
      }
    }
    return counts;
  }

  /**
   * Pops the highest-priority feasible task from `preferredLane` (preserving cache/ecosystem
   * affinity), or dynamically STEALS a feasible task from the most overloaded sibling lane.
   *
   * When `preferLowMemSteal` is true (e.g. RAM is partially occupied by running JVM builds),
   * donor lanes are scanned for lighter memory-fitting items (tail-first steal) so workers stay busy!
   */
  popOrSteal({ preferredLane = null, canRunFn = () => true, preferLowMemSteal = false } = {}) {
    if (this.size === 0) return null;

    const tryTakeFromLane = (laneName, { tailFirst = false } = {}) => {
      const arr = this.lanes.get(laneName);
      if (!arr || arr.length === 0) return null;
      if (!tailFirst) {
        for (let i = 0; i < arr.length; i++) {
          if (canRunFn(arr[i])) {
            const [entry] = arr.splice(i, 1);
            return entry;
          }
        }
        return null;
      }
      // Tail-first scan (Chase-Lev steal end): favors smaller/independent items at the back of the deque
      for (let i = arr.length - 1; i >= 0; i--) {
        if (canRunFn(arr[i])) {
          const [entry] = arr.splice(i, 1);
          return entry;
        }
      }
      return null;
    };

    // Always prioritize CRITICAL_BOM if caller did not explicitly lock another lane, or if CRITICAL_BOM is preferred
    const normalizedPref = preferredLane && this.lanes.has(preferredLane) ? preferredLane : null;
    const criticalLane = this.lanes.get(WORK_STEALING_LANES.CRITICAL_BOM);

    // 1. Check CRITICAL_BOM first when preferredLane is unspecified OR is CRITICAL_BOM
    if (!normalizedPref && criticalLane.length > 0) {
      const entry = tryTakeFromLane(WORK_STEALING_LANES.CRITICAL_BOM, { tailFirst: false });
      if (entry) {
        this.popsExecuted += 1;
        this.popsByLane[WORK_STEALING_LANES.CRITICAL_BOM] += 1;
        return { entry, lane: WORK_STEALING_LANES.CRITICAL_BOM, stolen: false, stolenFrom: null };
      }
    }

    // 2. Check worker's own preferred affinity lane first (zero-steal fast path)
    if (normalizedPref) {
      const entry = tryTakeFromLane(normalizedPref, { tailFirst: false });
      if (entry) {
        this.popsExecuted += 1;
        this.popsByLane[normalizedPref] += 1;
        return { entry, lane: normalizedPref, stolen: false, stolenFrom: null };
      }
    }

    // 3. Dynamic Work-Stealing: pick best victim lane (CRITICAL_BOM first, then most overloaded lane!)
    const donorLanes = WORK_STEALING_LANE_ORDER.filter(
      (laneName) => laneName !== normalizedPref && (this.lanes.get(laneName)?.length || 0) > 0
    ).sort((a, b) => {
      if (a === WORK_STEALING_LANES.CRITICAL_BOM) return -1;
      if (b === WORK_STEALING_LANES.CRITICAL_BOM) return 1;
      if (preferLowMemSteal) {
        if (a === WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT && b !== WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT) return -1;
        if (b === WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT && a !== WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT) return 1;
      }
      const depthDiff = (this.lanes.get(b)?.length || 0) - (this.lanes.get(a)?.length || 0);
      if (depthDiff !== 0) return depthDiff;
      return WORK_STEALING_LANE_ORDER.indexOf(a) - WORK_STEALING_LANE_ORDER.indexOf(b);
    });

    for (const victimLane of donorLanes) {
      const isCrossLaneSteal = Boolean(normalizedPref && victimLane !== normalizedPref);
      const entry = tryTakeFromLane(victimLane, { tailFirst: preferLowMemSteal && isCrossLaneSteal });
      if (entry) {
        this.popsExecuted += 1;
        this.popsByLane[victimLane] += 1;
        if (isCrossLaneSteal) {
          this.stealsExecuted += 1;
          this.stealsBySourceLane[victimLane] = (this.stealsBySourceLane[victimLane] || 0) + 1;
          this.stealsByTargetLane[normalizedPref] = (this.stealsByTargetLane[normalizedPref] || 0) + 1;
        }
        return {
          entry,
          lane: victimLane,
          stolen: isCrossLaneSteal,
          stolenFrom: isCrossLaneSteal ? victimLane : null
        };
      }
    }

    return null;
  }

  getMetrics({ activeByLane = {}, nowMs = this.nowFn(), starvationThresholdMs = 120_000 } = {}) {
    const laneDepths = {};
    const laneActiveCounts = {};
    let maxDepth = 0;
    let totalReady = 0;
    let maxQueueWaitMs = 0;
    let starvedCount = 0;
    let oldestQueuedEntry = null;
    const overloadedLanes = [];
    const idleLanes = [];

    for (const laneName of WORK_STEALING_LANE_ORDER) {
      const arr = this.lanes.get(laneName) || [];
      const depth = arr.length;
      const act = Number(activeByLane[laneName] || 0);
      laneDepths[laneName] = depth;
      laneActiveCounts[laneName] = act;
      totalReady += depth;
      if (depth > maxDepth) maxDepth = depth;
      if (depth === 0 && act === 0) idleLanes.push(laneName);
      for (const entry of arr) {
        const qAt = Number(entry?._queuedAtMs || 0);
        if (qAt > 0 && nowMs > qAt) {
          const waitMs = nowMs - qAt;
          if (waitMs >= starvationThresholdMs) starvedCount += 1;
          if (waitMs > maxQueueWaitMs) {
            maxQueueWaitMs = waitMs;
            oldestQueuedEntry = {
              appName: entry?.job?.appName || entry?.planNode?.appName || null,
              ecosystem: String(entry?.planNode?.ecosystem || 'unknown').toLowerCase(),
              lane: laneName,
              waitMs
            };
          }
        }
      }
    }

    const avgDepth = totalReady / WORK_STEALING_LANE_ORDER.length;
    const nonMaxDepths = WORK_STEALING_LANE_ORDER.map((l) => laneDepths[l]).filter((d) => d < maxDepth);
    const minBaseline = nonMaxDepths.length > 0 ? Math.max(1, Math.min(...nonMaxDepths)) : 1;
    const imbalanceRatio = totalReady >= 2 ? Number((maxDepth / minBaseline).toFixed(2)) : 1;

    for (const laneName of WORK_STEALING_LANE_ORDER) {
      if (laneDepths[laneName] >= 2 && laneDepths[laneName] >= Math.max(2, avgDepth * 1.5)) {
        overloadedLanes.push(laneName);
      }
    }

    return {
      totalReady,
      laneDepths,
      laneActiveCounts,
      popsExecuted: this.popsExecuted,
      stealsExecuted: this.stealsExecuted,
      stealsBySourceLane: { ...this.stealsBySourceLane },
      stealsByTargetLane: { ...this.stealsByTargetLane },
      rebalancesExecuted: this.rebalancesExecuted,
      agingBoostsApplied: this.agingBoostsApplied,
      ecosystemDurationEwma: Object.fromEntries(this.ecosystemDurationEwma.entries()),
      parentCohortDurationEwma: Object.fromEntries(this.parentCohortDurationEwma.entries()),
      overloadedLanes,
      idleLanes,
      imbalanceRatio,
      maxQueueWaitMs,
      starvedCount,
      oldestQueuedEntry
    };
  }
}

/**
 * Extracts a canonical shared Maven `<parent>` cohort key (`groupId:artifactId@version`) from a
 * scheduler entry if present (used by DynamicParentCohortGate to protect 50-300 child repos
 * sharing the same parent project from thundering-herd failures!).
 */
export function extractParentCohortKey(entry) {
  const pn = entry?.planNode || entry || {};
  const explicitKey = pn.parentKey || pn.bomGraph?.parent?.packageKey || null;
  const explicitVer = pn.parentVersion || pn.bomGraph?.parent?.version || null;
  if (explicitKey) {
    return `${String(explicitKey).toLowerCase()}@${String(explicitVer || 'unknown').toLowerCase()}`;
  }
  const parentEdge = (pn.upstreamDeps || []).find(
    (u) => u.edgeType === 'MAVEN_PARENT_POM' || u.edgeType === 'PARENT_POM' || u.edgeType === 'MAVEN_GRANDPARENT_POM'
  );
  if (parentEdge?.artifactKey) {
    return `${String(parentEdge.artifactKey).toLowerCase()}@${String(parentEdge.version || 'unknown').toLowerCase()}`;
  }
  return null;
}

/**
 * Live Dynamic Parent-Cohort Canary Gate for Enterprise Inventories:
 * - Small cohorts (`<= canaryThreshold`, default 5) bypass immediately at 100% parallelism.
 * - Large cohorts (`> canaryThreshold`) release 3–4 stratified Canaries (`FASTEST_SMOKE`,
 *   `HIGHEST_SURFACE`, `COMPLEX_MULTIMODULE`, `OLDEST_JDK`) at elevated `CRITICAL_BOM` priority
 *   while holding flood siblings in a runtime gate (non-cohort apps keep running at 100% speed!).
 * - Reacts dynamically to live Canary results:
 *     - 100% Canaries pass        -> FLOOD_RELEASE all remaining cohort members immediately
 *     - Only legacy JDK (<17) fails while >=2 modern (>=17) pass -> SPLIT_COHORT (flood modern, isolate legacy)
 *     - Shared failure (>=2 or >=50% fail) -> CIRCUIT_BREAK remaining doomed builds immediately!
 */
export class DynamicParentCohortGate {
  constructor({ canaryThreshold = 5, maxCanaries = 4 } = {}) {
    this.canaryThreshold = Math.max(2, Number(canaryThreshold) || 5);
    this.maxCanaries = Math.max(1, Math.min(6, Number(maxCanaries) || 4));
    this.cohorts = new Map(); // cohortId -> cohort state
    this.entryToCohort = new Map(); // repoUrl -> cohortId
    this.cohortsFloodReleased = 0;
    this.cohortsSplit = 0;
    this.cohortsCircuitBroken = 0;
  }

  /**
   * Partitions a batch of newly ready entries into:
   *  - `immediate`: entries that should launch right away (non-cohort, small cohorts, + selected Canaries)
   *  - `gated`: flood members held behind their cohort's Canaries until Canary verdicts arrive
   */
  partitionReadyBatch(entries = []) {
    const immediate = [];
    const gated = [];
    const byCohort = new Map();

    for (const entry of entries || []) {
      const cohortId = extractParentCohortKey(entry);
      if (!cohortId) {
        immediate.push(entry);
        continue;
      }
      // If cohort already settled earlier, route dynamically according to its live verdict!
      const existing = this.cohorts.get(cohortId);
      if (existing) {
        if (existing.state === 'FLOOD_RELEASED') {
          immediate.push(entry);
        } else if (existing.state === 'SPLIT_COHORT') {
          const jv = Number(entry.planNode?.javaVersion ?? 17);
          if (jv <= (existing.legacyCutoffJdk ?? 11)) {
            entry._legacyJdkIsolated = true;
          }
          immediate.push(entry);
        } else if (existing.state === 'CIRCUIT_BROKEN') {
          entry._cohortCircuitBroken = true;
          entry._cohortBreakReason = existing.breakReason;
          gated.push(entry);
        } else {
          existing.gatedEntries.push(entry);
          this.entryToCohort.set(entry.planNode.repoUrl, cohortId);
          gated.push(entry);
        }
        continue;
      }
      if (!byCohort.has(cohortId)) byCohort.set(cohortId, []);
      byCohort.get(cohortId).push(entry);
    }

    for (const [cohortId, members] of byCohort.entries()) {
      if (members.length <= this.canaryThreshold) {
        for (const m of members) immediate.push(m);
        continue;
      }

      // Stratified Canary selection (0 LLM tokens!)
      const picked = new Set();
      const canaries = [];
      const pick = (reason, cmp) => {
        if (canaries.length >= this.maxCanaries) return;
        const cands = members.filter((e) => !picked.has(e.planNode.repoUrl)).sort(cmp);
        if (cands.length > 0) {
          const chosen = cands[0];
          picked.add(chosen.planNode.repoUrl);
          chosen._cohortId = cohortId;
          chosen._cohortRole = 'CANARY';
          chosen._canaryReason = reason;
          canaries.push(chosen);
        }
      };

      pick(
        'FASTEST_SMOKE',
        (a, b) =>
          (Number(a.planNode?.historicalDurationMs) || 30_000) - (Number(b.planNode?.historicalDurationMs) || 30_000) ||
          String(a.planNode?.appName || '').localeCompare(String(b.planNode?.appName || ''))
      );
      pick(
        'HIGHEST_SURFACE',
        (a, b) =>
          (b.job?.rows?.length || 0) - (a.job?.rows?.length || 0) ||
          (b.planNode?.graphPriorityScore || 0) - (a.planNode?.graphPriorityScore || 0)
      );
      pick(
        'COMPLEX_MULTIMODULE',
        (a, b) =>
          (Number(b.planNode?.moduleCount) || 1) - (Number(a.planNode?.moduleCount) || 1) ||
          (Number(b.planNode?.overrideCount) || 0) - (Number(a.planNode?.overrideCount) || 0)
      );
      pick(
        'OLDEST_JDK',
        (a, b) => (Number(a.planNode?.javaVersion ?? 17) - Number(b.planNode?.javaVersion ?? 17))
      );

      const gatedEntries = members.filter((e) => !picked.has(e.planNode.repoUrl));
      for (const e of gatedEntries) {
        e._cohortId = cohortId;
        e._cohortRole = 'FLOOD_MEMBER';
        this.entryToCohort.set(e.planNode.repoUrl, cohortId);
      }
      for (const c of canaries) {
        this.entryToCohort.set(c.planNode.repoUrl, cohortId);
      }

      this.cohorts.set(cohortId, {
        cohortId,
        state: 'CANARIES_RUNNING',
        canaryUrls: new Set(canaries.map((c) => c.planNode.repoUrl)),
        canaryMeta: new Map(canaries.map((c) => [c.planNode.repoUrl, c])),
        canaryOutcomes: new Map(), // repoUrl -> { passed, errorSignature, javaVersion }
        gatedEntries,
        legacyCutoffJdk: null,
        breakReason: null
      });

      for (const c of canaries) immediate.push(c);
      for (const g of gatedEntries) gated.push(g);
    }

    return { immediate, gated };
  }

  /**
   * Records a completed Canary result and returns a dynamic cohort transition directive
   * (`WAIT`, `FLOOD_RELEASE`, `SPLIT_COHORT`, or `CIRCUIT_BREAK`).
   */
  recordCanaryOutcome(entry, result) {
    const repoUrl = entry?.planNode?.repoUrl;
    const cohortId = entry?._cohortId || this.entryToCohort.get(repoUrl);
    if (!cohortId) return null;
    const cohort = this.cohorts.get(cohortId);
    if (!cohort || cohort.state !== 'CANARIES_RUNNING' || !cohort.canaryUrls.has(repoUrl)) return null;

    const passed =
      result?.status === 'COMPLETED' &&
      result?.buildStatus !== 'BUILD_FAILED' &&
      result?.buildStatus !== 'BUILD_BLOCKED_QUARANTINE' &&
      !result?.deadLettered;
    const errorSignature = passed
      ? null
      : String(result?.buildRecovery?.signatureId || result?.failurePattern || result?.error || 'BUILD_FAILED').slice(0, 140);
    const javaVersion = Number(entry?.planNode?.javaVersion ?? result?.javaVersion ?? 17);

    cohort.canaryOutcomes.set(repoUrl, { passed, errorSignature, javaVersion });

    const outcomes = Array.from(cohort.canaryOutcomes.values());
    const failed = outcomes.filter((o) => !o.passed);
    const passedList = outcomes.filter((o) => o.passed);

    // Fast circuit-break as soon as >= 2 Canaries fail on a shared root cause — EXCEPT when all
    // failures so far are strictly legacy JDK (< 17) while modern (>= 17) Canaries are still running
    // (giving Dynamic Legacy-JDK Auto-Split a chance to flood-release the modern sub-cohort!).
    const sigCounts = new Map();
    for (const f of failed) {
      sigCounts.set(f.errorSignature, (sigCounts.get(f.errorSignature) || 0) + 1);
    }
    const topSig = Array.from(sigCounts.entries()).sort((a, b) => b[1] - a[1])[0] || null;
    const allFailuresLegacy = failed.length > 0 && failed.every((f) => f.javaVersion < 17);
    const hasPendingModernCanary = Array.from(cohort.canaryMeta.entries()).some(
      ([u, c]) => !cohort.canaryOutcomes.has(u) && Number(c?.planNode?.javaVersion ?? 17) >= 17
    );
    const earlySharedBreak = failed.length >= 2 && topSig && topSig[1] >= 2 && !(allFailuresLegacy && hasPendingModernCanary);
    const allFinished = cohort.canaryOutcomes.size >= cohort.canaryUrls.size;

    if (!earlySharedBreak && !allFinished) {
      return { action: 'WAIT', cohortId, completedCanaries: cohort.canaryOutcomes.size, totalCanaries: cohort.canaryUrls.size };
    }

    const pendingGated = cohort.gatedEntries.splice(0, cohort.gatedEntries.length);

    if (failed.length === 0) {
      cohort.state = 'FLOOD_RELEASED';
      this.cohortsFloodReleased += 1;
      return {
        action: 'FLOOD_RELEASE',
        cohortId,
        releasedEntries: pendingGated,
        isolatedEntries: [],
        abortedEntries: [],
        rationale: `All ${cohort.canaryUrls.size}/${cohort.canaryUrls.size} stratified Canaries passed for ${cohortId} — flood-releasing ${pendingGated.length} sibling repo(s)!`
      };
    }

    // Dynamic Auto-Split: ALL failed Canaries are strictly legacy JDK (<17) while >= 2 modern (>=17) Canaries passed!
    const passedModern = passedList.filter((o) => o.javaVersion >= 17);
    if (allFailuresLegacy && passedModern.length >= 2) {
      cohort.state = 'SPLIT_COHORT';
      cohort.legacyCutoffJdk = Math.max(...failed.map((f) => f.javaVersion));
      this.cohortsSplit += 1;
      const releasedEntries = [];
      const isolatedEntries = [];
      for (const e of pendingGated) {
        if (Number(e.planNode?.javaVersion ?? 17) <= cohort.legacyCutoffJdk) {
          e._legacyJdkIsolated = true;
          isolatedEntries.push(e);
        } else {
          releasedEntries.push(e);
        }
      }
      return {
        action: 'SPLIT_COHORT',
        cohortId,
        legacyCutoffJdk: cohort.legacyCutoffJdk,
        releasedEntries,
        isolatedEntries,
        abortedEntries: [],
        rationale: `Legacy JDK <= ${cohort.legacyCutoffJdk} Canary failure(s) isolated while ${passedModern.length} modern JDK Canaries passed — flood-releasing ${releasedEntries.length} modern repo(s) and isolating ${isolatedEntries.length} legacy repo(s).`
      };
    }

    // Circuit-break doomed flood builds immediately!
    cohort.state = 'CIRCUIT_BROKEN';
    cohort.breakReason = `Cohort ${cohortId} circuit-broken: ${failed.length}/${cohort.canaryUrls.size} Canaries failed (${topSig?.[0] || 'BUILD_FAILED'}).`;
    this.cohortsCircuitBroken += 1;
    return {
      action: 'CIRCUIT_BREAK',
      cohortId,
      sharedErrorSignature: topSig?.[0] || 'BUILD_FAILED',
      releasedEntries: [],
      isolatedEntries: [],
      abortedEntries: pendingGated,
      rationale: cohort.breakReason
    };
  }

  getAllGatedEntries() {
    const out = [];
    for (const c of this.cohorts.values()) {
      for (const e of c.gatedEntries) out.push(e);
    }
    return out;
  }

  getMetrics() {
    let totalGatedEntries = 0;
    let canariesRunning = 0;
    for (const c of this.cohorts.values()) {
      totalGatedEntries += c.gatedEntries.length;
      if (c.state === 'CANARIES_RUNNING') {
        canariesRunning += Math.max(0, c.canaryUrls.size - c.canaryOutcomes.size);
      }
    }
    return {
      activeCohorts: this.cohorts.size,
      totalGatedEntries,
      canariesRunning,
      cohortsFloodReleased: this.cohortsFloodReleased,
      cohortsSplit: this.cohortsSplit,
      cohortsCircuitBroken: this.cohortsCircuitBroken
    };
  }
}
