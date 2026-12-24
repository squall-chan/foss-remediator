/**
 * Contrastive ReasoningBank & Post-Run "Sleep Consolidation" Engine (Proprietary Core)
 *
 * Implements Google Research ReasoningBank + Memp/SkillOps maintenance over `foss-ledger.sqlite`:
 *   1. Pairs verified winning trajectories against failed steps/sibling trajectories to extract
 *      compact Contrastive Strategy Cards (`DO: <winning>` + `AVOID: <failed decoy>`).
 *   2. Promotes public FOSS library strategies proven independently across >= N distinct repos
 *      from `ORG_UNIT` to anonymized `GLOBAL_LIB` (behind strict OWASP ASI06 + GR-004 gates).
 *   3. Runs bi-temporal hygiene: retires expired strategies, purges expired negative memories,
 *      and auto-retires persistently quarantined recipes.
 */
import { isInternalCorporatePackage, MEMORY_SCOPES, STRATEGY_STATUS } from './memory-sanitizer.mjs';

function nowIso(nowMs = Date.now()) {
  return new Date(nowMs).toISOString();
}

function summarizeStepAction(traj) {
  const win = traj.winningAction || (traj.steps || []).find((s) => s?.succeeded)?.pivot || 'VERIFIED_RECOVERY';
  const winStep = (traj.steps || []).find((s) => s?.succeeded) || null;
  const detail = winStep?.deltaSummary ? ` (${String(winStep.deltaSummary).slice(0, 160)})` : '';
  return `Apply ${win} for ${traj.packageKey || traj.ecosystem} (${traj.errorArchetype || 'BUILD_FAILURE'})${detail}`;
}

function summarizeFailedDecoys(failedActions = [], siblingFails = []) {
  const decoys = new Set((failedActions || []).filter(Boolean).map(String));
  for (const sf of siblingFails || []) {
    for (const fa of sf.failedActions || []) decoys.add(String(fa));
    for (const st of sf.steps || []) {
      if (!st?.succeeded && (st?.pivot || st?.action)) decoys.add(String(st.pivot || st.action));
    }
  }
  const list = Array.from(decoys).slice(0, 4);
  if (list.length === 0) return '';
  return `Avoid repeating failed attempt(s) [${list.join(', ')}] under this signature — failed build/verification oracle.`;
}

/**
 * Runs a bounded post-session "Sleep Consolidation" pass over unconsolidated trajectories.
 * Deterministic 0-token default; optional `reflectionCallback` can enrich contrastive wording
 * while remaining strictly gated by the OWASP ASI06 & Oracle Admission Fence.
 */
export async function runSleepConsolidation(
  ledger,
  {
    maxEpisodes = 200,
    promoteGlobalThreshold = 2,
    quarantineRetireDays = 60,
    reflectionCallback = null,
    nowMs = Date.now()
  } = {}
) {
  const startedAt = Date.now();
  const db = ledger?.db || null;
  const mem = ledger?.memory || null;
  if (!db || !mem) {
    return {
      consolidated: false,
      reason: 'LEDGER_MEMORY_UNAVAILABLE',
      trajectoriesProcessed: 0,
      strategiesCreated: 0,
      strategiesReinforced: 0,
      promotedToGlobal: 0,
      retiredStaleStrategies: 0,
      purgedExpiredNegatives: 0,
      blockedByAsi06: 0,
      durationMs: 0
    };
  }

  const nowStr = nowIso(nowMs);
  const unconsolidated = mem.queryTrajectories({ onlyUnconsolidated: true, limit: maxEpisodes });

  // Group trajectories by (familyKey, orgUnit) for cross-trajectory contrastive pairing
  const groups = new Map();
  for (const t of unconsolidated) {
    const gk = `${t.familyKey}::${t.orgUnit}`;
    if (!groups.has(gk)) groups.set(gk, { winners: [], losers: [] });
    if (t.oracleVerified && (t.finalOutcome === 'CLEARED' || t.finalOutcome === 'PARTIAL_QUICK_WINS')) {
      groups.get(gk).winners.push(t);
    } else {
      groups.get(gk).losers.push(t);
    }
  }

  let strategiesCreated = 0;
  let strategiesReinforced = 0;
  let blockedByAsi06 = 0;

  for (const { winners, losers } of groups.values()) {
    for (const win of winners) {
      let title = `Contrastive fix for ${win.packageKey || win.ecosystem} (${win.errorArchetype || 'REMEDIATION'})`;
      let winningPattern = summarizeStepAction(win);
      let antiPatternWarning = summarizeFailedDecoys(win.failedActions, losers);

      if (typeof reflectionCallback === 'function') {
        try {
          const reflected = await reflectionCallback({
            winningTrajectory: win,
            failedTrajectories: losers.slice(0, 3)
          });
          if (reflected?.title) title = String(reflected.title);
          if (reflected?.winningPattern) winningPattern = String(reflected.winningPattern);
          if (reflected?.antiPatternWarning != null) antiPatternWarning = String(reflected.antiPatternWarning);
        } catch {
          // fall back to deterministic contrastive distillation
        }
      }

      const res = mem.upsertStrategyCard({
        ecosystem: win.ecosystem,
        packageKey: win.packageKey,
        fromMajor: win.fromMajor,
        toMajor: win.toMajor,
        runtimeGen: win.runtimeGen,
        parentBomFamily: win.parentBomFamily,
        errorArchetype: win.errorArchetype,
        errorSignatureId: win.errorSignatureId,
        scope: MEMORY_SCOPES.ORG_UNIT,
        orgUnit: win.orgUnit,
        applicationId: win.applicationId,
        title,
        winningPattern,
        antiPatternWarning,
        executableRecipe: win.winningAction
          ? { action: win.winningAction, packageKey: win.packageKey, ecosystem: win.ecosystem }
          : null,
        sourceTrajectoryIds: [win.trajectoryId, ...losers.slice(0, 3).map((l) => l.trajectoryId)],
        oracleProof: {
          oracleVerified: true,
          buildVerified: true,
          sealIntact: true,
          blastWithinBudget: true
        }
      });

      if (res.blocked) blockedByAsi06 += 1;
      else if (res.reinforced) strategiesReinforced += 1;
      else if (res.saved) strategiesCreated += 1;
    }
  }

  // Mark processed trajectories as consolidated
  if (unconsolidated.length > 0) {
    const markStmt = db.prepare(`UPDATE memory_trajectories SET consolidated = 1 WHERE trajectory_id = ?`);
    for (const t of unconsolidated) {
      markStmt.run(t.trajectoryId);
    }
  }

  // Safe ORG_UNIT -> Anonymized GLOBAL_LIB promotion for public FOSS libraries proven across >= N distinct apps!
  let promotedToGlobal = 0;
  const orgCandidates = db
    .prepare(
      `SELECT * FROM memory_strategies
       WHERE scope = 'ORG_UNIT'
         AND status = 'ACTIVE'
         AND consecutive_failures = 0
         AND success_count >= ?
         AND package_key IS NOT NULL`
    )
    .all(Math.max(2, Number(promoteGlobalThreshold) || 2));

  for (const row of orgCandidates) {
    if (isInternalCorporatePackage(row.package_key)) continue;
    const total = Number(row.success_count || 0) + Number(row.failure_count || 0);
    if (total === 0 || row.success_count / total < 0.8) continue;

    // Check distinct application count in source trajectories
    let distinctApps = 0;
    try {
      const trajIds = JSON.parse(row.source_trajectories_json || '[]');
      if (trajIds.length > 0) {
        const ph = trajIds.map(() => '?').join(',');
        distinctApps = Number(
          db
            .prepare(`SELECT COUNT(DISTINCT application_id) AS c FROM memory_trajectories WHERE trajectory_id IN (${ph}) AND oracle_verified = 1`)
            .get(...trajIds)?.c || 0
        );
      }
    } catch {
      distinctApps = 0;
    }
    if (distinctApps < Math.max(2, Number(promoteGlobalThreshold) || 2)) continue;

    const prom = mem.upsertStrategyCard({
      ecosystem: row.ecosystem,
      packageKey: row.package_key,
      errorArchetype: row.error_archetype,
      errorSignatureId: row.error_signature_id,
      scope: MEMORY_SCOPES.GLOBAL_LIB,
      orgUnit: 'global-foss',
      title: `[Global FOSS] ${row.title}`,
      winningPattern: row.winning_pattern_text,
      antiPatternWarning: row.anti_pattern_warning_text,
      executableRecipe: row.executable_recipe_json ? JSON.parse(row.executable_recipe_json) : null,
      sourceTrajectoryIds: JSON.parse(row.source_trajectories_json || '[]'),
      oracleProof: { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true }
    });
    if (prom.saved && !prom.reinforced) promotedToGlobal += 1;
  }

  // Bi-temporal maintenance: retire expired strategies & aged quarantined strategies
  const retireExpired = db
    .prepare(
      `UPDATE memory_strategies
       SET status = ?, updated_at = ?
       WHERE status != ? AND valid_until IS NOT NULL AND valid_until < ?`
    )
    .run(STRATEGY_STATUS.RETIRED, nowStr, STRATEGY_STATUS.RETIRED, nowStr);

  const quarCutoff = new Date(nowMs - Math.max(7, Number(quarantineRetireDays) || 60) * 86_400_000).toISOString();
  const retireQuarantined = db
    .prepare(
      `UPDATE memory_strategies
       SET status = ?, updated_at = ?
       WHERE status = ? AND failure_count >= 3 AND updated_at < ?`
    )
    .run(STRATEGY_STATUS.RETIRED, nowStr, STRATEGY_STATUS.QUARANTINED, quarCutoff);

  const purgedNeg = db
    .prepare(`DELETE FROM negative_repair_memory WHERE expires_at IS NOT NULL AND expires_at < ?`)
    .run(nowStr);

  return {
    consolidated: true,
    trajectoriesProcessed: unconsolidated.length,
    strategiesCreated,
    strategiesReinforced,
    promotedToGlobal,
    retiredStaleStrategies: Number(retireExpired?.changes || 0) + Number(retireQuarantined?.changes || 0),
    purgedExpiredNegatives: Number(purgedNeg?.changes || 0),
    blockedByAsi06,
    durationMs: Date.now() - startedAt
  };
}
