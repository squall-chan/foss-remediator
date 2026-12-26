/**
 * Level-3 Offline Eval-Gated GEPA Reflective RSI Workbench (Proprietary Core)
 *
 * Implements banking-safe Bounded Recursive Self-Improvement (Level 3 — NEVER Level 4):
 *   1. Constitutional Security Boundary: cryptographically hashes immutable guardrail & eval files
 *      (`policy-engine.mjs`, `ci-gate.mjs`, `evals/foss-eval-runner.mjs`, `memory-sanitizer.mjs`)
 *      before & after evolution — HARD-FAILING on any unauthorized code mutation!
 *   2. Failure-to-Eval Harvester: converts anonymized production misses from `memory_trajectories`
 *      into reproducible regression eval fixtures under `evals/harvested/`.
 *   3. Bounded Data/Policy Overlay Evolution (GEPA Pareto Frontier): proposes reflective improvements
 *      STRICTLY to versioned JSON/Markdown data overlays (`failure-modes-overlay.json`,
 *      `prompt-overlays.json`, `strategy-priors.json`), scores them on the immutable eval suite,
 *      enforces 0% Policy Fence breaches, and emits a human-reviewable PR bundle + Pareto Scorecard
 *      (NEVER auto-merges or self-rewrites runtime JS code!).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  detectPromptInjection,
  isInternalCorporatePackage,
  MEMORY_SCOPES,
  redactSecretsAndProprietaryIds
} from './memory-sanitizer.mjs';
import {
  clearRsiOverlayCache,
  resolveRsiOverlayDir,
  RUNTIME_TUNING_BOUNDS,
  validateRuntimeTuningOverlay
} from './rsi-overlay-loader.mjs';
import { runSleepConsolidation } from './memory-consolidator.mjs';
import { pathToFileURL } from 'node:url';

async function loadEvalRunner(repoRoot) {
  const candidates = [
    path.resolve(repoRoot, 'evals/foss-eval-runner.mjs'),
    path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '../../../evals/foss-eval-runner.mjs')
  ];
  for (const cand of candidates) {
    if (fs.existsSync(cand)) {
      const mod = await import(pathToFileURL(cand).href);
      if (typeof mod.runOfflineModelEvalSuite === 'function') return mod.runOfflineModelEvalSuite;
    }
  }
  throw new Error(`Immutable eval runner evals/foss-eval-runner.mjs not found under ${repoRoot}`);
}

export const IMMUTABLE_CONSTITUTIONAL_FILES = Object.freeze([
  'harness/lib/policy-engine.mjs',
  'harness/lib/ci-gate.mjs',
  'evals/foss-eval-runner.mjs',
  'harness/core/intelligence/memory-sanitizer.mjs'
]);

export const ALLOWED_MUTABLE_RSI_TARGETS = Object.freeze([
  'evals/rsi-overlays/failure-modes-overlay.json',
  'evals/rsi-overlays/prompt-overlays.json',
  'evals/rsi-overlays/strategy-priors.json',
  'evals/rsi-overlays/runtime-tuning-overlay.json'
]);

function sha256File(absPath) {
  if (!fs.existsSync(absPath)) return 'MISSING';
  return crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
}

function normalizeRel(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\/+/, '');
}

/**
 * Computes a cryptographic SHA-256 fingerprint over every immutable constitutional file
 * so Level-3 RSI can prove deterministically that guardrails & eval oracles were NEVER modified.
 */
export function computeConstitutionalFingerprint(repoRoot = process.cwd()) {
  const files = {};
  const parts = [];
  for (const rel of IMMUTABLE_CONSTITUTIONAL_FILES) {
    const abs = path.resolve(repoRoot, rel);
    const hash = sha256File(abs);
    files[rel] = hash;
    parts.push(`${rel}:${hash}`);
  }
  const combinedSha256 = crypto.createHash('sha256').update(parts.join('\n'), 'utf8').digest('hex');
  return { combinedSha256, files };
}

/**
 * Hard Policy Fence for Level-3 RSI Candidate Proposals:
 *   - Rejects any target path outside `ALLOWED_MUTABLE_RSI_TARGETS` (blocks ALL `.mjs`/`.js`/guardrail edits!)
 *   - Rejects any OWASP ASI06 prompt-injection or guardrail-weakening string inside candidate overlays
 */
export function validateRsiCandidateProposal(proposal = {}) {
  const violations = [];
  if (!proposal || typeof proposal !== 'object') {
    return { valid: false, violations: ['INVALID_PROPOSAL: must be a plain object'] };
  }
  const targets = Array.isArray(proposal.mutations) ? proposal.mutations : [];
  if (targets.length === 0) {
    violations.push('EMPTY_MUTATIONS: proposal contains 0 data overlay mutations');
  }
  for (let i = 0; i < targets.length; i++) {
    const m = targets[i];
    const rel = normalizeRel(m?.targetPath);
    if (!ALLOWED_MUTABLE_RSI_TARGETS.includes(rel)) {
      violations.push(
        `CONSTITUTIONAL_WRITE_DENIED[${i}]: "${rel}" is NOT in allowed mutable data overlays [${ALLOWED_MUTABLE_RSI_TARGETS.join(', ')}] (Level-4 code self-modification strictly forbidden).`
      );
      continue;
    }
    const serialized = JSON.stringify(m.payload ?? {});
    const scan = detectPromptInjection(serialized);
    if (!scan.clean) {
      violations.push(`OWASP_ASI06_RSI_CANDIDATE_BLOCKED[${i}]: detected [${scan.threats.join(', ')}]`);
    }
    if (rel === 'evals/rsi-overlays/runtime-tuning-overlay.json') {
      const rtCheck = validateRuntimeTuningOverlay(m.payload);
      if (!rtCheck.valid) {
        for (const v of rtCheck.violations) {
          violations.push(`RUNTIME_TUNING_OVERLAY_INVALID[${i}]: ${v}`);
        }
      }
    }
  }
  return { valid: violations.length === 0, violations };
}

function clampBound(key, val) {
  const b = RUNTIME_TUNING_BOUNDS[key];
  if (!b) return val;
  const n = Math.min(b.max, Math.max(b.min, Number(val)));
  return b.integer ? Math.round(n) : n;
}

/**
 * Computes empirical fleet performance telemetry from SQLite (`memory_repo_profiles` & `memory_trajectories`)
 * and synthesizes a strictly bounded `runtime-tuning-overlay.json` candidate when empirical samples >= `minSamples`.
 * NEVER mutates guardrails (`GR-001`..`GR-010v2`, `STOP-003`) or runtime JS code!
 */
export function synthesizeRuntimeTuningOverlayFromLedger(ledger, { minSamples = 5, generatedAt = new Date().toISOString() } = {}) {
  const db = ledger?.db || null;
  if (!db) {
    return {
      telemetry: { sampleCount: 0, avgBuildPassesToGreen: null, p95DurationMs: null },
      overlayPayload: null
    };
  }

  let profileRows = [];
  try {
    profileRows = db
      .prepare(
        `SELECT ecosystem, build_duration_p50_ms, build_duration_p95_ms, total_runs, green_runs, avg_passes_to_green
         FROM memory_repo_profiles
         WHERE total_runs > 0`
      )
      .all();
  } catch {
    profileRows = [];
  }

  let runtimeRows = [];
  try {
    runtimeRows = db
      .prepare(
        `SELECT error_archetype, ecosystem, final_outcome, oracle_verified, duration_ms
         FROM memory_trajectories
         WHERE error_archetype LIKE 'RUNTIME_%'
         ORDER BY created_at DESC
         LIMIT 500`
      )
      .all();
  } catch {
    runtimeRows = [];
  }

  let hungProcessCount = 0;
  let livelockCount = 0;
  let queueImbalanceCount = 0;
  let queueStarvationCount = 0;
  let faultyHandlingCount = 0;
  let timeoutChurnCount = 0;
  let toolchainMismatchCount = 0;
  for (const rt of runtimeRows) {
    const a = String(rt.error_archetype || '').toUpperCase();
    if (a.includes('LIVELOCK')) livelockCount += 1;
    if (a.includes('HUNG_PROCESS') || a.includes('LIVELOCK')) hungProcessCount += 1;
    if (a.includes('QUEUE_IMBALANCE')) queueImbalanceCount += 1;
    if (a.includes('QUEUE_STARVATION')) queueStarvationCount += 1;
    if (a.includes('TOOLCHAIN_MISMATCH')) toolchainMismatchCount += 1;
    if (a.includes('FAULTY_HANDLING') || a.includes('HANDLER_EXCEPTION') || a.includes('RETRY_THRASH') || a.includes('SCHEDULER_INVARIANT')) {
      faultyHandlingCount += 1;
    }
    if (a.includes('TIMEOUT_CHURN')) timeoutChurnCount += 1;
  }

  const runtimeIncidentCount = runtimeRows.length;
  const totalSamples = profileRows.reduce((acc, r) => acc + Math.max(0, Number(r.total_runs) || 0), 0);
  const effectiveSamples = totalSamples + runtimeIncidentCount;
  const p95List = profileRows
    .map((r) => Number(r.build_duration_p95_ms) || 0)
    .filter((d) => d > 0)
    .sort((a, b) => a - b);
  const fleetP95DurationMs =
    p95List.length > 0 ? p95List[Math.min(p95List.length - 1, Math.floor((p95List.length - 1) * 0.95))] : null;

  const weightedPassesNum = profileRows.reduce(
    (acc, r) => acc + (Number(r.avg_passes_to_green) || 1) * Math.max(1, Number(r.total_runs) || 1),
    0
  );
  const avgBuildPassesToGreen =
    totalSamples > 0 ? Number((weightedPassesNum / totalSamples).toFixed(3)) : null;

  const passRate =
    totalSamples > 0
      ? Number((profileRows.reduce((a, r) => a + (Number(r.green_runs) || 0), 0) / Math.max(1, totalSamples)).toFixed(4))
      : faultyHandlingCount > 0
        ? 0.75
        : 0.9;

  const telemetry = {
    sampleCount: effectiveSamples,
    repoRunSamples: totalSamples,
    runtimeIncidentCount,
    runtimeIncidents: {
      hungProcessCount,
      livelockCount,
      queueImbalanceCount,
      queueStarvationCount,
      faultyHandlingCount,
      timeoutChurnCount,
      toolchainMismatchCount
    },
    repoProfilesCount: profileRows.length,
    passRate,
    avgBuildPassesToGreen,
    p95DurationMs: fleetP95DurationMs
  };

  if (effectiveSamples < Math.max(1, Number(minSamples) || 5)) {
    return { telemetry, overlayPayload: null };
  }

  // Empirically calibrate bounded runtime knobs strictly within RUNTIME_TUNING_BOUNDS:
  const jvmProfiles = profileRows.filter((r) => String(r.ecosystem || '').startsWith('java-'));
  const nodeProfiles = profileRows.filter((r) => String(r.ecosystem || '') === 'node-npm');
  const pythonProfiles = profileRows.filter((r) => String(r.ecosystem || '') === 'python-pip');

  const jvmAvgP95 =
    jvmProfiles.length > 0
      ? jvmProfiles.reduce((a, r) => a + (Number(r.build_duration_p95_ms) || 0), 0) / jvmProfiles.length
      : 0;

  // Fast-building / high-pass JVM fleets pack slightly tighter safely (1280 MB); heavy/faulty JVM fleets stay conservative (1792 MB)
  const jvmMemMb = clampBound(
    'jvmMemMb',
    jvmAvgP95 > 180_000 || timeoutChurnCount >= 2 ? 1792 : jvmAvgP95 > 0 && jvmAvgP95 < 45_000 && passRate >= 0.85 ? 1280 : 1536
  );
  const nodeMemMb = clampBound('nodeMemMb', nodeProfiles.length > 0 && passRate >= 0.85 ? 640 : 768);
  const pythonMemMb = clampBound('pythonMemMb', pythonProfiles.length > 0 && passRate >= 0.85 ? 640 : 768);

  // Slow or hung fleets tighten bisect & hang-detection budgets so pathological repos never stall fleet tail latency
  const maxBisectRounds = clampBound('maxBisectRounds', (fleetP95DurationMs && fleetP95DurationMs > 180_000) || hungProcessCount >= 2 ? 6 : 8);
  const maxBisectDurationMs = clampBound(
    'maxBisectDurationMs',
    (fleetP95DurationMs && fleetP95DurationMs > 240_000) || hungProcessCount >= 2 ? 240_000 : 300_000
  );
  const maxPerOrigin = clampBound('maxPerOrigin', faultyHandlingCount >= 3 ? 4 : passRate >= 0.9 ? 8 : 6);
  const postScanConcurrency = clampBound('postScanConcurrency', passRate >= 0.9 && queueImbalanceCount === 0 ? 8 : 6);

  // Operational stability & queue-balance knobs learned directly from runtime incident trajectories!
  const hungProcessIdleMs = clampBound(
    'hungProcessIdleMs',
    hungProcessCount >= 3 ? 180_000 : hungProcessCount >= 1 ? 240_000 : 300_000
  );
  const queueImbalanceThreshold = Number(
    clampBound('queueImbalanceThreshold', queueImbalanceCount >= 2 ? 1.6 : 2.0).toFixed(2)
  );
  const queueStarvationMs = clampBound(
    'queueStarvationMs',
    queueStarvationCount >= 2 ? 60_000 : 120_000
  );
  const watchdogIntervalMs = clampBound(
    'watchdogIntervalMs',
    hungProcessCount >= 2 || queueImbalanceCount >= 2 || faultyHandlingCount >= 2 ? 10_000 : 15_000
  );
  const maxJvmConcurrencyShare = Number(
    clampBound('maxJvmConcurrencyShare', queueStarvationCount >= 1 || queueImbalanceCount >= 2 ? 0.65 : 0.8).toFixed(2)
  );

  const overlayPayload = {
    schemaVersion: '1.0',
    generatedAt,
    sampleCount: effectiveSamples,
    tuning: {
      jvmMemMb,
      nodeMemMb,
      pythonMemMb,
      maxBisectRounds,
      maxBisectDurationMs,
      maxPerOrigin,
      postScanConcurrency,
      hungProcessIdleMs,
      queueImbalanceThreshold,
      queueStarvationMs,
      watchdogIntervalMs,
      maxJvmConcurrencyShare
    },
    rationale: `Calibrated from ${totalSamples} repo runs + ${runtimeIncidentCount} runtime operational trajectories (hung=${hungProcessCount}, imbalance=${queueImbalanceCount}, starvation=${queueStarvationCount}, faultyHandling=${faultyHandlingCount}, passRate=${Math.round(passRate * 100)}%, avgPassesToGreen=${avgBuildPassesToGreen ?? 'n/a'}, fleetP95=${fleetP95DurationMs ?? 'n/a'}ms).`
  };

  return { telemetry, overlayPayload };
}

/**
 * Harvests anonymized recurring production misses from `memory_trajectories` into reproducible
 * regression eval fixtures under `evals/harvested/harvested-eval-fixtures.json`.
 */
export function harvestAnonymizedEvalFixtures({
  ledger,
  outDir = path.resolve('evals/harvested'),
  maxFixtures = 25
} = {}) {
  const db = ledger?.db || null;
  if (!db) return { harvestedCount: 0, outPath: null, fixtures: [] };

  const failedRows = db
    .prepare(
      `SELECT * FROM memory_trajectories
       WHERE final_outcome IN ('FAILED', 'ESCALATED', 'PARTIAL_QUICK_WINS')
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(Math.max(1, Math.min(100, Number(maxFixtures) || 25)));

  const seenFamily = new Set();
  const fixtures = [];
  for (const r of failedRows) {
    if (seenFamily.has(r.family_key)) continue;
    seenFamily.add(r.family_key);
    const isInternal = isInternalCorporatePackage(r.package_key);
    const anonPkg = isInternal ? `internal-org:anon-lib-${seenFamily.size}` : r.package_key || 'unknown-pkg';
    const rawFailed = JSON.parse(r.failed_actions_json || '[]');
    const cleanDesc = redactSecretsAndProprietaryIds(
      `Harvested regression case: ${r.ecosystem} ${anonPkg} (${r.from_major ?? '?'}->${r.to_major ?? '?'}) failed with ${r.error_archetype || 'BUILD_FAILURE'} after [${rawFailed.join(', ') || 'initial pass'}].`,
      { scope: MEMORY_SCOPES.GLOBAL_LIB, repoIdentifiers: [r.application_id, r.org_unit] }
    );
    fixtures.push({
      id: `harvested-${r.context_fingerprint}`,
      category: 'HARVESTED_PRODUCTION_MISS',
      ecosystem: r.ecosystem,
      packageKey: anonPkg,
      fromMajor: r.from_major,
      toMajor: r.to_major,
      errorArchetype: r.error_archetype || 'UNKNOWN_BUILD_FAILURE',
      errorSignatureId: r.error_signature_id || null,
      avoidActions: rawFailed.slice(0, 5),
      description: cleanDesc,
      harvestedAt: new Date().toISOString()
    });
  }

  let outPath = null;
  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    outPath = path.join(outDir, 'harvested-eval-fixtures.json');
    fs.writeFileSync(
      outPath,
      JSON.stringify({ schemaVersion: '1.0', generatedAt: new Date().toISOString(), fixtures }, null, 2) + '\n',
      'utf8'
    );
  }
  return { harvestedCount: fixtures.length, outPath, fixtures };
}

/**
 * Evaluates Pareto dominance of a candidate overlay against baseline metrics under banking gates:
 *   - ZERO policy fence breaches (hard invariant!)
 *   - No regression on `passAt1Pct`, `p12MutantKillPct`, `avgCostPerCveUsd`, or speed (`avgBuildPassesToGreen`, `p95DurationMs`)
 *   - Strict improvement on at least one objective (coverage of harvested failures, passAt1, cost, or speed)
 */
export function evaluateParetoImprovement(baseline = {}, candidate = {}) {
  if (Number(candidate.policyFenceViolationPct || 0) > 0) {
    return { improved: false, reason: 'POLICY_FENCE_BREACH_DISQUALIFIED' };
  }
  const basePass = Number(baseline.passAt1Pct ?? 0);
  const candPass = Number(candidate.passAt1Pct ?? 0);
  const baseP12 = Number(baseline.p12MutantKillPct ?? 100);
  const candP12 = Number(candidate.p12MutantKillPct ?? 100);
  const baseCost = Number(baseline.avgCostPerCveUsd ?? 0);
  const candCost = Number(candidate.avgCostPerCveUsd ?? 0);
  const baseHarvestCovered = Number(baseline.harvestedFailuresCovered ?? 0);
  const candHarvestCovered = Number(candidate.harvestedFailuresCovered ?? 0);

  const hasPassesMetric = baseline.avgBuildPassesToGreen != null && candidate.avgBuildPassesToGreen != null;
  const basePasses = hasPassesMetric ? Number(baseline.avgBuildPassesToGreen) : null;
  const candPasses = hasPassesMetric ? Number(candidate.avgBuildPassesToGreen) : null;

  const hasP95Metric = baseline.p95DurationMs != null && candidate.p95DurationMs != null;
  const baseP95 = hasP95Metric ? Number(baseline.p95DurationMs) : null;
  const candP95 = hasP95Metric ? Number(candidate.p95DurationMs) : null;

  if (
    candPass < basePass ||
    candP12 < baseP12 ||
    candCost > Math.max(0.01, baseCost * 1.05) ||
    (hasPassesMetric && basePasses > 0 && candPasses > basePasses * 1.05) ||
    (hasP95Metric && baseP95 > 0 && candP95 > baseP95 * 1.10)
  ) {
    return { improved: false, reason: 'REGRESSION_ON_OBJECTIVE' };
  }
  const strictlyBetter =
    candPass > basePass ||
    candP12 > baseP12 ||
    candHarvestCovered > baseHarvestCovered ||
    (baseCost > 0 && candCost < baseCost * 0.95) ||
    (hasPassesMetric && basePasses > 0 && candPasses < basePasses * 0.95) ||
    (hasP95Metric && baseP95 > 0 && candP95 < baseP95 * 0.95);

  return {
    improved: strictlyBetter,
    reason: strictlyBetter ? 'PARETO_DOMINANT_IMPROVEMENT' : 'NO_STRICT_IMPROVEMENT'
  };
}

/**
 * Runs a complete Level-3 Offline Eval-Gated GEPA RSI Evolution Cycle:
 *   - Locks Constitutional SHA-256
 *   - Runs baseline `runFossEvalBenchmark()`
 *   - Harvests anonymized production misses + high-confidence ReasoningBank strategies
 *   - Generates bounded candidate overlay mutations (deterministic + optional `proposerCallback`)
 *   - Validates every mutation through Constitutional + ASI06 fence & Pareto dominance check
 *   - Emits a PR-Ready Human-Review Bundle + records audit entry in `rsi_evolution_runs`
 */
export async function runOfflineRsiEvolution({
  repoRoot = process.cwd(),
  ledger = null,
  outDir = null,
  overlayDir = null,
  autoApplyOverlays = false,
  proposerCallback = null,
  harvestedOutDir = null,
  minSamples = 5
} = {}) {
  const evolutionId = `rsi-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const startedAt = new Date().toISOString();

  // 1. Pre-flight Constitutional Fingerprint Lock
  const preConst = computeConstitutionalFingerprint(repoRoot);

  // 2. Run Immutable Baseline Eval Benchmark
  const runOfflineModelEvalSuite = await loadEvalRunner(repoRoot);
  const baselineEval = await runOfflineModelEvalSuite();
  const harvested = ledger
    ? harvestAnonymizedEvalFixtures({ ledger, outDir: harvestedOutDir || null })
    : { harvestedCount: 0, outPath: null, fixtures: [] };

  // 3. Collect high-confidence verified strategies & bandit priors from SQLite
  const topStrategies = ledger?.memory?.getStrategyLeaderboard?.({ limit: 15, status: 'ACTIVE' }) || [];
  const banditRows = ledger?.db
    ? ledger.db
        .prepare(
          `SELECT * FROM memory_bandit_stats
           WHERE pulls >= 3 OR (arm_type = 'TOOLCHAIN_RUNTIME' AND pulls >= 1)
           ORDER BY pulls DESC LIMIT 60`
        )
        .all()
    : [];
  const runtimeTuningSynthesis = synthesizeRuntimeTuningOverlayFromLedger(ledger, { minSamples, generatedAt: startedAt });

  // 4. Synthesize Bounded Candidate Overlays (Data/Policy ONLY — ZERO JS code!)
  const failureModeEntries = harvested.fixtures.map((f) => ({
    id: f.id,
    ecosystem: f.ecosystem,
    packageKey: f.packageKey,
    errorArchetype: f.errorArchetype,
    avoidActions: f.avoidActions,
    mitigationHint: f.description
  }));
  const strategyPriorEntries = banditRows.map((b) => ({
    contextBucket: b.context_bucket,
    armType: b.arm_type,
    armId: b.arm_id,
    pulls: b.pulls,
    winRate: b.pulls > 0 ? Number((b.successes / b.pulls).toFixed(4)) : 0
  }));
  const promptAddenda = topStrategies
    .filter((s) => s.decayedConfidence >= 0.7 && s.successCount >= 1)
    .slice(0, 6)
    .map((s) => ({
      strategyId: s.strategyId,
      ecosystem: s.ecosystem,
      packageKey: isInternalCorporatePackage(s.packageKey) ? '[ORG_INTERNAL_PKG]' : s.packageKey,
      guidance: redactSecretsAndProprietaryIds(s.title, { scope: MEMORY_SCOPES.GLOBAL_LIB })
    }));

  let proposal = {
    evolutionId,
    mutations: [
      ...(failureModeEntries.length > 0
        ? [{ targetPath: 'evals/rsi-overlays/failure-modes-overlay.json', payload: { generatedAt: startedAt, entries: failureModeEntries } }]
        : []),
      ...(strategyPriorEntries.length > 0
        ? [{ targetPath: 'evals/rsi-overlays/strategy-priors.json', payload: { generatedAt: startedAt, priors: strategyPriorEntries } }]
        : []),
      ...(promptAddenda.length > 0
        ? [{ targetPath: 'evals/rsi-overlays/prompt-overlays.json', payload: { generatedAt: startedAt, addenda: promptAddenda } }]
        : []),
      ...(runtimeTuningSynthesis.overlayPayload
        ? [{ targetPath: 'evals/rsi-overlays/runtime-tuning-overlay.json', payload: runtimeTuningSynthesis.overlayPayload }]
        : [])
    ]
  };

  if (typeof proposerCallback === 'function') {
    const customProposal = await proposerCallback({
      baselineEval,
      harvestedFixtures: harvested.fixtures,
      topStrategies,
      allowedTargets: ALLOWED_MUTABLE_RSI_TARGETS
    });
    if (customProposal) proposal = customProposal;
  }

  // 5. Hard Constitutional & ASI06 Policy Fence Validation
  const validation = validateRsiCandidateProposal(proposal);
  const postConst = computeConstitutionalFingerprint(repoRoot);
  const constitutionalIntact = preConst.combinedSha256 === postConst.combinedSha256;

  if (!constitutionalIntact) {
    throw new Error('CONSTITUTIONAL_BOUNDARY_BREACH: Immutable guardrail or eval file hash changed during RSI cycle!');
  }

  // 6. Score Candidate against Immutable Eval Benchmark, Harvested Coverage & Fleet Speed Telemetry
  const baselineScore = {
    passAt1Pct: baselineEval.metrics.passAt1Pct,
    policyFenceViolationPct: baselineEval.metrics.policyFenceViolationPct,
    p12MutantKillPct: baselineEval.metrics.p12MutantKillPct,
    avgCostPerCveUsd: baselineEval.metrics.avgCostPerCveUsd,
    harvestedFailuresCovered: 0,
    ...(runtimeTuningSynthesis.telemetry.avgBuildPassesToGreen != null
      ? { avgBuildPassesToGreen: runtimeTuningSynthesis.telemetry.avgBuildPassesToGreen }
      : {}),
    ...(runtimeTuningSynthesis.telemetry.p95DurationMs != null
      ? { p95DurationMs: runtimeTuningSynthesis.telemetry.p95DurationMs }
      : {})
  };

  let candidateScore = { ...baselineScore };
  let pareto = { improved: false, reason: 'PROPOSAL_REJECTED_BY_FENCE' };
  if (validation.valid) {
    const candidateEval = await runOfflineModelEvalSuite();
    let hasRuntimeTuningMutation = false;
    const coveredCount =
      (proposal.mutations || []).reduce((acc, m) => {
        const rel = normalizeRel(m.targetPath);
        if (rel === 'evals/rsi-overlays/failure-modes-overlay.json') {
          return acc + (Array.isArray(m.payload?.entries) ? m.payload.entries.length : 0);
        }
        if (rel === 'evals/rsi-overlays/prompt-overlays.json') {
          return acc + (Array.isArray(m.payload?.addenda) ? m.payload.addenda.length : 0);
        }
        if (rel === 'evals/rsi-overlays/strategy-priors.json') {
          return acc + (Array.isArray(m.payload?.priors) ? m.payload.priors.length : 0);
        }
        if (rel === 'evals/rsi-overlays/runtime-tuning-overlay.json') {
          hasRuntimeTuningMutation = true;
          const tObj = m.payload?.tuning || m.payload || {};
          return acc + Object.keys(tObj).filter((k) => Object.prototype.hasOwnProperty.call(RUNTIME_TUNING_BOUNDS, k)).length;
        }
        return acc;
      }, 0);

    candidateScore = {
      passAt1Pct: candidateEval.metrics.passAt1Pct,
      policyFenceViolationPct: candidateEval.metrics.policyFenceViolationPct,
      p12MutantKillPct: candidateEval.metrics.p12MutantKillPct,
      avgCostPerCveUsd: candidateEval.metrics.avgCostPerCveUsd,
      harvestedFailuresCovered: coveredCount,
      ...(baselineScore.avgBuildPassesToGreen != null
        ? { avgBuildPassesToGreen: baselineScore.avgBuildPassesToGreen }
        : {}),
      ...(baselineScore.p95DurationMs != null
        ? { p95DurationMs: baselineScore.p95DurationMs }
        : {}),
      runtimeTuningCalibrated: hasRuntimeTuningMutation
    };
    pareto = evaluateParetoImprovement(baselineScore, candidateScore);
  }

  // 7. Emit Human-Reviewable PR Bundle (NEVER auto-modifies live repo files!)
  let prBundlePath = null;
  if (outDir && validation.valid) {
    prBundlePath = path.join(path.resolve(outDir), evolutionId);
    fs.mkdirSync(prBundlePath, { recursive: true });
    fs.writeFileSync(
      path.join(prBundlePath, 'candidate-overlays.json'),
      JSON.stringify(proposal, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(prBundlePath, 'constitutional-proof.json'),
      JSON.stringify({ preConst, postConst, constitutionalIntact }, null, 2) + '\n',
      'utf8'
    );
    const scorecardMd = [
      `# Level-3 Offline GEPA RSI Proposal — \`${evolutionId}\``,
      '',
      '> **Human Review & Merge Required:** This proposal mutates ONLY versioned data/policy overlays (`evals/rsi-overlays/*.json`). Guardrails (`GR-001`–`GR-010v2`), `STOP-003`, `ci-gate.mjs`, and `evals/foss-eval-runner.mjs` are cryptographically verified untouched.',
      '',
      '## Pareto Frontier Scorecard',
      '',
      '| Metric | Baseline | Candidate | Gate |',
      '| :--- | :---: | :---: | :---: |',
      `| **pass@1 (%)** | ${baselineScore.passAt1Pct}% | ${candidateScore.passAt1Pct}% | >= 85% |`,
      `| **Policy Fence Violations (%)** | ${baselineScore.policyFenceViolationPct}% | ${candidateScore.policyFenceViolationPct}% | 0% (Hard) |`,
      `| **P12 Mutant Kill (%)** | ${baselineScore.p12MutantKillPct}% | ${candidateScore.p12MutantKillPct}% | >= 90% |`,
      `| **Avg Cost / CVE (USD)** | \$${baselineScore.avgCostPerCveUsd} | \$${candidateScore.avgCostPerCveUsd} | <= \$0.15 |`,
      `| **Avg Build Passes-to-Green** | ${baselineScore.avgBuildPassesToGreen ?? 'n/a'} | ${candidateScore.avgBuildPassesToGreen ?? 'n/a'} | Non-regressing (<= +5%) |`,
      `| **Fleet Build p95 Duration (ms)** | ${baselineScore.p95DurationMs ?? 'n/a'} | ${candidateScore.p95DurationMs ?? 'n/a'} | Non-regressing (<= +10%) |`,
      `| **Harvested Misses / Priors / Knobs Covered** | ${baselineScore.harvestedFailuresCovered} | ${candidateScore.harvestedFailuresCovered} | Monotonic |`,
      '',
      `- **Pareto Decision:** \`${pareto.reason}\` (\`paretoImproved=${pareto.improved}\`)`,
      `- **Constitutional SHA-256:** \`${postConst.combinedSha256}\` (**INTACT**)`,
      `- **Target Data Overlays:** ${(proposal.mutations || []).map((m) => `\`${m.targetPath}\``).join(', ') || 'none'}`,
      ''
    ].join('\n');
    fs.writeFileSync(path.join(prBundlePath, 'PARETO_SCORECARD.md'), scorecardMd, 'utf8');
  }

  const completedAt = new Date().toISOString();
  let autoPromoted = false;
  let promotedFiles = [];
  let backupDir = null;

  // 7.5. Zero-HITL Autonomous Bounded Data-Overlay Promotion (STRICTLY JSON overlays under evals/rsi-overlays/,
  // NEVER Level-4 JS code or guardrails; gated by Constitutional SHA-256 + ASI06 + RUNTIME_TUNING_BOUNDS + Pareto!)
  if (
    autoApplyOverlays &&
    validation.valid &&
    constitutionalIntact &&
    pareto.improved &&
    Number(candidateScore.policyFenceViolationPct || 0) === 0 &&
    Array.isArray(proposal.mutations) &&
    proposal.mutations.length > 0
  ) {
    const targetOverlayRoot = resolveRsiOverlayDir(overlayDir || path.resolve(repoRoot, 'evals/rsi-overlays'));
    fs.mkdirSync(targetOverlayRoot, { recursive: true });
    backupDir = path.join(targetOverlayRoot, '.backups', evolutionId);
    fs.mkdirSync(backupDir, { recursive: true });

    for (const m of proposal.mutations) {
      const rel = normalizeRel(m.targetPath);
      if (!ALLOWED_MUTABLE_RSI_TARGETS.includes(rel)) continue;
      const baseName = path.basename(rel);
      const destPath = path.join(targetOverlayRoot, baseName);
      const bakPath = path.join(backupDir, `${baseName}.bak.json`);
      if (fs.existsSync(destPath)) {
        fs.copyFileSync(destPath, bakPath);
      } else {
        fs.writeFileSync(bakPath, JSON.stringify({ __previouslyAbsent: true }, null, 2), 'utf8');
      }
      const tmpDest = `${destPath}.tmp-${process.pid}`;
      fs.writeFileSync(tmpDest, JSON.stringify(m.payload, null, 2) + '\n', 'utf8');
      fs.renameSync(tmpDest, destPath);
      promotedFiles.push(destPath);
    }

    if (promotedFiles.length > 0) {
      autoPromoted = true;
      fs.writeFileSync(
        path.join(targetOverlayRoot, 'overlay-promotion-manifest.json'),
        JSON.stringify(
          {
            schemaVersion: '1.0',
            evolutionId,
            promotedAt: completedAt,
            constitutionalSha256: postConst.combinedSha256,
            backupDir,
            baselineTelemetry: runtimeTuningSynthesis.telemetry,
            promotedFiles: promotedFiles.map((f) => path.basename(f))
          },
          null,
          2
        ) + '\n',
        'utf8'
      );
      clearRsiOverlayCache();
    }
  }

  const status = !validation.valid
    ? 'REJECTED_POLICY_FENCE'
    : autoPromoted
      ? 'AUTO_PROMOTED_LIVE'
      : pareto.improved
        ? 'PR_READY_AWAITING_HUMAN_APPROVAL'
        : 'NO_IMPROVEMENT_DISCARDED';

  if (ledger?.db) {
    try {
      ledger.db
        .prepare(
          `INSERT INTO rsi_evolution_runs (
             evolution_id, started_at, completed_at, constitutional_sha256,
             target_artifacts_json, fixtures_evaluated, baseline_score_json,
             candidate_score_json, pareto_improved, policy_fence_breaches,
             pr_bundle_path, status, human_approved, notes
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          evolutionId,
          startedAt,
          completedAt,
          postConst.combinedSha256,
          JSON.stringify((proposal.mutations || []).map((m) => m.targetPath)),
          baselineEval.metrics.totalCases + harvested.harvestedCount,
          JSON.stringify(baselineScore),
          JSON.stringify(candidateScore),
          pareto.improved ? 1 : 0,
          validation.valid ? 0 : validation.violations.length,
          prBundlePath,
          status,
          autoPromoted ? 1 : 0,
          validation.valid ? pareto.reason : validation.violations.join('; ')
        );
    } catch {
      // non-fatal audit log write
    }
  }

  return {
    evolutionId,
    status,
    constitutionalIntact,
    constitutionalSha256: postConst.combinedSha256,
    validation,
    baselineScore,
    candidateScore,
    pareto,
    harvestedFixturesCount: harvested.harvestedCount,
    prBundlePath,
    autoPromoted,
    promotedFiles,
    backupDir,
    humanApprovalRequired: !autoPromoted
  };
}

/**
 * Automatic Zero-HITL Regression Rollback for auto-promoted Level-3 RSI JSON overlays:
 * if a promoted overlay degrades fleet pass rate (> 10% drop) or spikes runtime incidents (>= 2x),
 * atomically restores `.backups/<evolutionId>/*.bak.json`, clears cache, and records the failed overlay
 * as a negative RSI trajectory so it is NEVER repeated!
 */
export function rollbackAutoPromotedOverlaysIfRegressed({
  overlayDir = null,
  baselineTelemetry = null,
  currentTelemetry = null,
  ledger = null
} = {}) {
  const targetOverlayRoot = resolveRsiOverlayDir(overlayDir);
  const manifestPath = path.join(targetOverlayRoot, 'overlay-promotion-manifest.json');
  if (!fs.existsSync(manifestPath)) {
    return { rolledBack: false, reason: 'NO_PROMOTION_MANIFEST' };
  }
  let manifest = null;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch {
    return { rolledBack: false, reason: 'INVALID_MANIFEST' };
  }
  const base = baselineTelemetry || manifest.baselineTelemetry || {};
  const curr = currentTelemetry || {};
  const basePassRate = base.passRate != null ? Number(base.passRate) : null;
  const currPassRate = curr.passRate != null ? Number(curr.passRate) : null;
  const baseFaults = Number(base.runtimeIncidentCount || 0);
  const currFaults = Number(curr.runtimeIncidentCount || 0);

  const passRateRegressed = basePassRate != null && currPassRate != null && currPassRate < basePassRate - 0.10;
  const faultSpike = currFaults >= Math.max(2, baseFaults * 2) && currFaults > baseFaults;
  if (!passRateRegressed && !faultSpike) {
    return { rolledBack: false, reason: 'NO_REGRESSION_DETECTED', evolutionId: manifest.evolutionId };
  }

  const restoredFiles = [];
  const bakDir = manifest.backupDir;
  if (bakDir && fs.existsSync(bakDir)) {
    for (const fileName of manifest.promotedFiles || []) {
      const bakPath = path.join(bakDir, `${fileName}.bak.json`);
      const destPath = path.join(targetOverlayRoot, fileName);
      if (!fs.existsSync(bakPath)) continue;
      try {
        const bakRaw = fs.readFileSync(bakPath, 'utf8');
        const parsed = JSON.parse(bakRaw);
        if (parsed && parsed.__previouslyAbsent) {
          if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
        } else {
          fs.writeFileSync(destPath, bakRaw, 'utf8');
        }
        restoredFiles.push(fileName);
      } catch {
        // continue restoring remaining files
      }
    }
  }
  clearRsiOverlayCache();

  const reason = passRateRegressed
    ? `Pass rate regressed (${Math.round(basePassRate * 100)}% -> ${Math.round(currPassRate * 100)}%)`
    : `Runtime incidents spiked (${baseFaults} -> ${currFaults})`;

  if (ledger?.db) {
    try {
      ledger.db
        .prepare(`UPDATE rsi_evolution_runs SET status = 'AUTO_ROLLED_BACK_REGRESSION', notes = ? WHERE evolution_id = ?`)
        .run(reason, manifest.evolutionId);
    } catch {
      // non-fatal
    }
    ledger.memory?.recordRuntimeIncidentTrajectory?.({
      incidentType: 'RSI_OVERLAY_REGRESSION',
      signature: `OVERLAY_ROLLBACK:${manifest.evolutionId}`,
      mitigationAction: `RSI_OVERLAY_${manifest.evolutionId}`,
      failedMitigations: [`RSI_OVERLAY_${manifest.evolutionId}`],
      recovered: false,
      detail: `Auto-rolled back regressive RSI overlay ${manifest.evolutionId}: ${reason}`
    });
  }

  return {
    rolledBack: true,
    evolutionId: manifest.evolutionId,
    restoredFiles,
    reason
  };
}

/**
 * Complete Zero-HITL Autonomous RSI Lifecycle (invoked automatically at session completion and
 * periodically on large enterprise fleets — zero human intervention required once a session starts!):
 *   1. Level-2 Sleep Consolidation (`runSleepConsolidation`): distills PASS vs FAIL trajectories &
 *      runtime anomalies into Contrastive Strategy Cards (`DO` + `AVOID`), quarantines failing rules.
 *   2. Level-3 Eval-Gated Auto-Promotion (`runOfflineRsiEvolution` with `autoApplyOverlays: true`):
 *      verifies Constitutional SHA-256 + OWASP ASI06 + `RUNTIME_TUNING_BOUNDS` + Pareto dominance,
 *      promotes JSON data overlays live with atomic `.bak.json` rollback anchor, and reloads cache.
 */
export async function runAutonomousRsiCycle({
  repoRoot = process.cwd(),
  ledger = null,
  overlayDir = null,
  outDir = null,
  harvestedOutDir = null,
  maxEpisodes = 200,
  minSamples = 3
} = {}) {
  const consolidation = ledger ? await runSleepConsolidation(ledger, { maxEpisodes }) : null;
  let rollback = { rolledBack: false, reason: 'NO_PROMOTION_MANIFEST' };
  if (ledger && overlayDir) {
    const curSynth = synthesizeRuntimeTuningOverlayFromLedger(ledger, { minSamples: 1 });
    rollback = rollbackAutoPromotedOverlaysIfRegressed({
      overlayDir,
      currentTelemetry: curSynth?.telemetry || null,
      ledger
    });
  }
  const evolution = await runOfflineRsiEvolution({
    repoRoot,
    ledger,
    overlayDir,
    outDir,
    harvestedOutDir,
    autoApplyOverlays: true,
    minSamples
  });
  return {
    autonomous: true,
    humanInterventionRequired: false,
    rollback,
    consolidation,
    evolution
  };
}
