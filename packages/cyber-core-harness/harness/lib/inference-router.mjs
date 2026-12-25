/**
 * Multi-Tier Model Cascade & Escalate-on-Failure Inference Router (Wave 3 B-OPT)
 *
 * Implements Thoughtworks "Computation First, Inference on Top" cost engineering:
 *   - Tier 0 (TIER_0_DETERMINISTIC): $0 — Pure deterministic computation (Tracks A/B/C, AST codemods, Stage 0A/0B/0B.5/0C/1).
 *   - Tier 1 (TIER_1_FAST):          Fast low-cost model — Golden-Master diff triage, @foss-review-summarizer, ontology classification.
 *   - Tier 2 (TIER_2_MID):           Balanced coding model — Pass 1 test synthesis, Layer 3.5 reachability, Track E blueprints, Pass 1 OODA/build recovery.
 *   - Tier 3 (TIER_3_FRONTIER):      Frontier reasoning model — Escalate-on-Failure (Pass >= 2 or Policy Fence rejection),
 *                                    novel Parent BOM/multi-module conflicts, Tier-2 Watchdog anomalies, and Codemod Distillation.
 *
 * All model identifiers are configurable via environment variables:
 *   FOSS_LLM_TIER1_MODEL | FOSS_LLM_TIER2_MODEL | FOSS_LLM_TIER3_MODEL
 */

import { loadRsiStrategyPriorsOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';

export const MODEL_TIERS = Object.freeze({
  TIER_0_DETERMINISTIC: 'TIER_0_DETERMINISTIC',
  TIER_1_FAST: 'TIER_1_FAST',
  TIER_2_MID: 'TIER_2_MID',
  TIER_3_FRONTIER: 'TIER_3_FRONTIER'
});

export const DEFAULT_TIER_MODELS = Object.freeze({
  [MODEL_TIERS.TIER_0_DETERMINISTIC]: 'deterministic-0-token',
  [MODEL_TIERS.TIER_1_FAST]: 'tier1-fast',
  [MODEL_TIERS.TIER_2_MID]: 'tier2-balanced',
  [MODEL_TIERS.TIER_3_FRONTIER]: 'tier3-frontier'
});

// Conservative enterprise reference rates ($ USD per 1M tokens) used for SQLite ROI telemetry
// when provider billing metadata is unavailable. Cached prompt tokens receive a 90% discount.
export const TIER_PRICING_PER_MILLION_USD = Object.freeze({
  [MODEL_TIERS.TIER_0_DETERMINISTIC]: { input: 0, cachedInput: 0, output: 0 },
  [MODEL_TIERS.TIER_1_FAST]: { input: 0.8, cachedInput: 0.08, output: 4.0 },
  [MODEL_TIERS.TIER_2_MID]: { input: 3.0, cachedInput: 0.3, output: 15.0 },
  [MODEL_TIERS.TIER_3_FRONTIER]: { input: 15.0, cachedInput: 1.5, output: 75.0 }
});

export const COMPONENT_BASE_TIER = Object.freeze({
  // Tier 1: Classification, extraction, diff triage, review summarization, grounded briefs
  golden_diff_triage: MODEL_TIERS.TIER_1_FAST,
  review_summarizer: MODEL_TIERS.TIER_1_FAST,
  ontology_classification: MODEL_TIERS.TIER_1_FAST,
  narrative_summary: MODEL_TIERS.TIER_1_FAST,
  cve_symbol_extraction: MODEL_TIERS.TIER_1_FAST,
  changelog_distillation: MODEL_TIERS.TIER_1_FAST,
  confluence_prose_reasoning: MODEL_TIERS.TIER_1_FAST,
  governance_brief: MODEL_TIERS.TIER_1_FAST,
  secret_fp_triage: MODEL_TIERS.TIER_1_FAST,
  pr_review_triage: MODEL_TIERS.TIER_1_FAST,
  ecosystem_onboarding: MODEL_TIERS.TIER_1_FAST,
  schema_reconciliation: MODEL_TIERS.TIER_1_FAST,
  dashboard_authoring: MODEL_TIERS.TIER_1_FAST,

  // Tier 2: Pass-1 code/test synthesis, reachability, recovery, Track E blueprint
  test_synthesis: MODEL_TIERS.TIER_2_MID,
  semantic_reachability: MODEL_TIERS.TIER_2_MID,
  track_e_blueprint: MODEL_TIERS.TIER_2_MID,
  build_recovery: MODEL_TIERS.TIER_2_MID,
  ooda_pivot: MODEL_TIERS.TIER_2_MID,
  surgical_implement: MODEL_TIERS.TIER_2_MID,

  // Tier 3: High-leverage rare fleet/architecture reasoning
  watchdog_tier2: MODEL_TIERS.TIER_3_FRONTIER,
  codemod_distillation: MODEL_TIERS.TIER_3_FRONTIER,
  bom_conflict_resolution: MODEL_TIERS.TIER_3_FRONTIER
});

function resolveModelNameForTier(tier, env = process.env) {
  if (tier === MODEL_TIERS.TIER_0_DETERMINISTIC) {
    return DEFAULT_TIER_MODELS[MODEL_TIERS.TIER_0_DETERMINISTIC];
  }
  if (tier === MODEL_TIERS.TIER_1_FAST) {
    return String(env?.FOSS_LLM_TIER1_MODEL || DEFAULT_TIER_MODELS[MODEL_TIERS.TIER_1_FAST]).trim();
  }
  if (tier === MODEL_TIERS.TIER_2_MID) {
    return String(env?.FOSS_LLM_TIER2_MODEL || DEFAULT_TIER_MODELS[MODEL_TIERS.TIER_2_MID]).trim();
  }
  if (tier === MODEL_TIERS.TIER_3_FRONTIER) {
    return String(env?.FOSS_LLM_TIER3_MODEL || DEFAULT_TIER_MODELS[MODEL_TIERS.TIER_3_FRONTIER]).trim();
  }
  return DEFAULT_TIER_MODELS[MODEL_TIERS.TIER_2_MID];
}

/**
 * Selects the optimal model tier & configured model name for a given inferential component
 * using Cascade + Escalate-on-Failure routing.
 */
export function selectModelForTask({
  component = 'ooda_pivot',
  passNumber = 1,
  priorAttemptsFailed = 0,
  priorPolicyFenceRejected = false,
  isNovelBomConflict = false,
  isWatchdogAnomaly = false,
  isCodemodDistillation = false,
  forceTier = null,
  ledger = null,
  ecosystem = null,
  errorArchetype = null,
  minBanditSamples = 5,
  env = process.env
} = {}) {
  const normalizedComponent = String(component || 'ooda_pivot').trim().toLowerCase();
  const baseTier = COMPONENT_BASE_TIER[normalizedComponent] || MODEL_TIERS.TIER_2_MID;

  let tier = baseTier;
  let escalated = false;
  let escalationReason = null;
  let banditDecision = null;

  if (forceTier && MODEL_TIERS[forceTier]) {
    tier = MODEL_TIERS[forceTier];
    escalated = tier !== baseTier;
    escalationReason = escalated ? `EXPLICIT_OVERRIDE:${forceTier}` : null;
  } else if (isWatchdogAnomaly || normalizedComponent === 'watchdog_tier2') {
    tier = MODEL_TIERS.TIER_3_FRONTIER;
    escalated = baseTier !== MODEL_TIERS.TIER_3_FRONTIER;
    escalationReason = escalated ? 'WATCHDOG_TIER2_ANOMALY' : null;
  } else if (isCodemodDistillation || normalizedComponent === 'codemod_distillation') {
    tier = MODEL_TIERS.TIER_3_FRONTIER;
    escalated = baseTier !== MODEL_TIERS.TIER_3_FRONTIER;
    escalationReason = escalated ? 'CROSS_REPO_CODEMOD_DISTILLATION' : null;
  } else if (isNovelBomConflict) {
    tier = MODEL_TIERS.TIER_3_FRONTIER;
    escalated = baseTier !== MODEL_TIERS.TIER_3_FRONTIER;
    escalationReason = escalated ? 'NOVEL_PARENT_BOM_CONFLICT' : null;
  } else if (Number(passNumber) >= 2 || Number(priorAttemptsFailed) >= 1 || priorPolicyFenceRejected) {
    // Escalate-on-Failure: Tier 1 -> Tier 2, Tier 2 -> Tier 3
    if (baseTier === MODEL_TIERS.TIER_1_FAST) {
      tier = MODEL_TIERS.TIER_2_MID;
      escalated = true;
      escalationReason = priorPolicyFenceRejected
        ? 'ESCALATE_ON_POLICY_FENCE_REJECTION'
        : `ESCALATE_ON_PASS_${Math.max(2, Number(passNumber) || 2)}`;
    } else if (baseTier === MODEL_TIERS.TIER_2_MID) {
      tier = MODEL_TIERS.TIER_3_FRONTIER;
      escalated = true;
      escalationReason = priorPolicyFenceRejected
        ? 'ESCALATE_ON_POLICY_FENCE_REJECTION'
        : `ESCALATE_ON_PASS_${Math.max(2, Number(passNumber) || 2)}`;
    }
  } else if (Number(passNumber) === 1) {
    // Level-2 0-Token Contextual Bandit Prior + Level-3 RSI `strategy-priors.json` Cold-Start Fallback (Pass 1):
    // Skip doomed Pass-1 attempts when empirical win rate < 25% (n >= minBanditSamples),
    // or promote Tier-1 fast model when empirically proven >= 92% win rate!
    try {
      const bucket = `${normalizedComponent}|${String(ecosystem || 'unknown').toLowerCase()}|${String(errorArchetype || 'ANY').toUpperCase()}`;
      const minN = Math.max(3, Number(minBanditSamples) || 5);
      const liveStats = ledger?.memory?.getBanditStats
        ? ledger.memory.getBanditStats({ contextBucket: bucket, armType: 'MODEL_TIER' })
        : [];
      const byTier = new Map(liveStats.map((s) => [s.armId, { ...s, fromLevel3Overlay: false }]));

      // Fall back to Level-3 eval-gated `strategy-priors.json` ONLY for arms lacking sufficient live SQLite samples
      const overlayPriors = loadRsiStrategyPriorsOverlay({ contextBucket: bucket, armType: 'MODEL_TIER' });
      for (const op of overlayPriors) {
        const cur = byTier.get(op.armId);
        if (!cur || cur.pulls < minN) {
          byTier.set(op.armId, {
            armId: op.armId,
            pulls: op.pulls,
            winRate: op.winRate,
            fromLevel3Overlay: true
          });
        }
      }

      const baseStat = byTier.get(baseTier);
      const tier1Stat = byTier.get(MODEL_TIERS.TIER_1_FAST);
      const tier3Stat = byTier.get(MODEL_TIERS.TIER_3_FRONTIER);

      if (
        baseTier === MODEL_TIERS.TIER_2_MID &&
        baseStat &&
        baseStat.pulls >= minN &&
        baseStat.winRate < 0.25 &&
        (!tier3Stat || tier3Stat.pulls < minN || tier3Stat.winRate > baseStat.winRate)
      ) {
        tier = MODEL_TIERS.TIER_3_FRONTIER;
        escalated = true;
        escalationReason = `BANDIT_SKIP_DOOMED_PASS1(${baseTier}_win=${Math.round(baseStat.winRate * 100)}%_n=${baseStat.pulls})`;
        banditDecision = {
          bucket,
          action: 'SKIP_DOOMED_PASS1',
          baseWinRate: baseStat.winRate,
          pulls: baseStat.pulls,
          source: baseStat.fromLevel3Overlay ? 'LEVEL3_RSI_STRATEGY_PRIORS_OVERLAY' : 'LEVEL2_SQLITE_BANDIT'
        };
      } else if (
        baseTier === MODEL_TIERS.TIER_2_MID &&
        tier1Stat &&
        tier1Stat.pulls >= minN &&
        tier1Stat.winRate >= 0.92
      ) {
        tier = MODEL_TIERS.TIER_1_FAST;
        escalated = false;
        escalationReason = `BANDIT_FAST_TIER_VERIFIED(TIER_1_win=${Math.round(tier1Stat.winRate * 100)}%_n=${tier1Stat.pulls})`;
        banditDecision = {
          bucket,
          action: 'PROMOTE_FAST_TIER',
          tier1WinRate: tier1Stat.winRate,
          pulls: tier1Stat.pulls,
          source: tier1Stat.fromLevel3Overlay ? 'LEVEL3_RSI_STRATEGY_PRIORS_OVERLAY' : 'LEVEL2_SQLITE_BANDIT'
        };
      }
    } catch {
      // non-fatal fallback to static baseTier
    }
  }

  const model = resolveModelNameForTier(tier, env);
  const rates = TIER_PRICING_PER_MILLION_USD[tier] || TIER_PRICING_PER_MILLION_USD[MODEL_TIERS.TIER_2_MID];

  return {
    component: normalizedComponent,
    baseTier,
    tier,
    model,
    escalated,
    escalationReason,
    banditDecision,
    passNumber: Number(passNumber) || 1,
    estimatedUnitRatesUsd: { ...rates }
  };
}

export function estimateTokensFromText(text = '') {
  if (!text) return 0;
  return Math.max(1, Math.ceil(String(text).length / 4));
}

/**
 * Computes invocation USD cost accounting for KV-cached prompt tokens (90% discount).
 */
export function estimateInvocationCostUsd({
  tier = MODEL_TIERS.TIER_2_MID,
  promptTokens = 0,
  cachedTokens = 0,
  completionTokens = 0,
  customRates = null
} = {}) {
  const rates = customRates || TIER_PRICING_PER_MILLION_USD[tier] || TIER_PRICING_PER_MILLION_USD[MODEL_TIERS.TIER_2_MID];
  const totalPrompt = Math.max(0, Number(promptTokens) || 0);
  const cached = Math.min(totalPrompt, Math.max(0, Number(cachedTokens) || 0));
  const uncached = Math.max(0, totalPrompt - cached);
  const completion = Math.max(0, Number(completionTokens) || 0);

  const promptCostUsd = (uncached / 1_000_000) * rates.input;
  const cachedCostUsd = (cached / 1_000_000) * rates.cachedInput;
  const completionCostUsd = (completion / 1_000_000) * rates.output;
  const totalCostUsd = promptCostUsd + cachedCostUsd + completionCostUsd;
  const uncachedBaselineCostUsd = (totalPrompt / 1_000_000) * rates.input + completionCostUsd;
  const cacheSavingsUsd = Math.max(0, uncachedBaselineCostUsd - totalCostUsd);

  return {
    promptTokens: totalPrompt,
    uncachedPromptTokens: uncached,
    cachedTokens: cached,
    completionTokens: completion,
    promptCostUsd: Number(promptCostUsd.toFixed(6)),
    cachedCostUsd: Number(cachedCostUsd.toFixed(6)),
    completionCostUsd: Number(completionCostUsd.toFixed(6)),
    totalCostUsd: Number(totalCostUsd.toFixed(6)),
    cacheSavingsUsd: Number(cacheSavingsUsd.toFixed(6))
  };
}
