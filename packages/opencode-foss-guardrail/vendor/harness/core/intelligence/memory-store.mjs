/**
 * 4-Tier Cognitive Trajectory Memory & Bayesian Self-Tuning Store (Schema v11 — Proprietary Core)
 *
 * Zero-dependency SQLite WAL + FTS5 engine powering Level-2 Online Experiential Learning:
 *   1. `memory_trajectories`   — Episodic multi-step causal trajectories with context fingerprints & bi-temporal validity
 *   2. `memory_strategies`     — ReasoningBank contrastive Strategy Cards (what worked + decoy anti-pattern)
 *                                with time-decayed Beta-Binomial confidence & automatic QUARANTINED demotion
 *   3. `memory_repo_profiles`  — Per-repo operational "Repo DNA" (p50/p95 build time, safe flags, test idioms)
 *   4. `memory_bandit_stats`   — 0-token contextual bandit posteriors for model-tier & OODA pivot selection
 *   5. `rsi_evolution_runs`    — Audit trail for Level-3 offline GEPA reflective evolution PRs
 */
import crypto from 'node:crypto';
import { createPreparedStatementCache } from '../../lib/sqlite-optimizer.mjs';
import {
  buildContextFingerprint,
  MEMORY_SCOPES,
  sanitizeLearnedRuntimeProfile,
  sanitizeSafeBuildFlags,
  sanitizeSandboxExternalTestProfile,
  STRATEGY_STATUS,
  validateMemoryAdmission
} from './memory-sanitizer.mjs';
import { loadRsiStrategyPriorsOverlay } from './rsi-overlay-loader.mjs';

const _memStmtCaches = new WeakMap();
function getMemStmtCache(db) {
  let cache = _memStmtCaches.get(db);
  if (!cache) {
    cache = createPreparedStatementCache(db, { maxEntries: 64 });
    _memStmtCaches.set(db, cache);
  }
  return cache;
}

function nowIso() {
  return new Date().toISOString();
}

function safeJsonParse(raw, fallback = null) {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function ensureColumn(db, tableName, colName, colDef) {
  const cols = db.prepare(`PRAGMA table_info(${tableName})`).all();
  if (!cols.some((c) => c.name === colName)) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${colName} ${colDef};`);
  }
}

function estimateTokens(text) {
  return Math.max(1, Math.ceil(String(text || '').length / 4));
}

function percentile(sortedNums, p) {
  if (!sortedNums.length) return 0;
  const idx = Math.min(sortedNums.length - 1, Math.max(0, Math.ceil((p / 100) * sortedNums.length) - 1));
  return Math.round(sortedNums[idx]);
}

function sanitizeFtsTokens(raw) {
  const toks = String(raw || '')
    .replace(/[^\w.:-]+/g, ' ')
    .split(/\s+/)
    .map((t) => t.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, ''))
    .filter((t) => t.length >= 3 && !/^(the|and|for|with|from|that|this|error|build|failed)$/i.test(t));
  return Array.from(new Set(toks)).slice(0, 8);
}

/**
 * Computes time-decayed Beta-Binomial posterior mean confidence:
 *   w(t) = 2^(-deltaDays / halfLifeDays)
 *   confidence = (1 + (alpha - 1)*w) / (2 + (alpha - 1)*w + (beta - 1)*w)
 */
export function computeDecayedConfidence({
  alpha = 1,
  beta = 1,
  lastVerifiedAt = null,
  halfLifeDays = 90,
  nowMs = Date.now()
} = {}) {
  const aObs = Math.max(0, Number(alpha) - 1);
  const bObs = Math.max(0, Number(beta) - 1);
  const hl = Math.max(7, Number(halfLifeDays) || 90);
  let decay = 1.0;
  if (lastVerifiedAt) {
    const ts = Date.parse(lastVerifiedAt);
    if (Number.isFinite(ts)) {
      const deltaDays = Math.max(0, (nowMs - ts) / 86_400_000);
      decay = Math.pow(2, -deltaDays / hl);
    }
  }
  const effA = 1 + aObs * decay;
  const effB = 1 + bObs * decay;
  return Number((effA / (effA + effB)).toFixed(4));
}

/**
 * Evaluates self-healing lifecycle status from empirical replay history:
 *   - QUARANTINED: consecutiveFailures >= 2 OR (totalReplays >= 3 && failureRate > 0.25)
 *   - PROBATION:   consecutiveFailures === 1 && totalReplays >= 2
 *   - ACTIVE:      otherwise
 */
export function evaluateLifecycleStatus({ successCount = 0, failureCount = 0, consecutiveFailures = 0 } = {}) {
  const s = Math.max(0, Number(successCount) || 0);
  const f = Math.max(0, Number(failureCount) || 0);
  const cf = Math.max(0, Number(consecutiveFailures) || 0);
  const total = s + f;
  const failRate = total > 0 ? f / total : 0;
  if (cf >= 2 || (total >= 3 && failRate > 0.25)) return STRATEGY_STATUS.QUARANTINED;
  if (cf === 1 && total >= 2) return STRATEGY_STATUS.PROBATION;
  return STRATEGY_STATUS.ACTIVE;
}

/**
 * Initializes Schema v11 Memory + Bounded RSI tables, indexes, FTS5 index, views,
 * and additive self-healing columns on existing `verified_codemods` & `negative_repair_memory`.
 */
export function initMemoryAndRsiSchema(db) {
  db.exec(`
    -- 1. Episodic Multi-Step Causal Trajectory Ledger
    CREATE TABLE IF NOT EXISTS memory_trajectories (
      trajectory_id          TEXT PRIMARY KEY,
      run_id                 TEXT,
      snapshot_date          TEXT NOT NULL,
      application_id         TEXT NOT NULL,
      org_unit               TEXT NOT NULL DEFAULT 'default-org',
      ecosystem              TEXT NOT NULL DEFAULT 'unknown',
      package_key            TEXT,
      cve_id                 TEXT,
      from_major             INTEGER,
      to_major               INTEGER,
      runtime_gen            TEXT,
      parent_bom_family      TEXT,
      error_archetype        TEXT,
      error_signature_id     TEXT,
      context_fingerprint    TEXT NOT NULL,
      family_key             TEXT NOT NULL,
      steps_json             TEXT NOT NULL DEFAULT '[]',
      final_outcome          TEXT NOT NULL,
      oracle_verified        INTEGER NOT NULL DEFAULT 0,
      winning_action         TEXT,
      failed_actions_json    TEXT NOT NULL DEFAULT '[]',
      total_passes           INTEGER NOT NULL DEFAULT 1,
      total_tokens           INTEGER NOT NULL DEFAULT 0,
      total_cost_usd         REAL NOT NULL DEFAULT 0,
      duration_ms            INTEGER NOT NULL DEFAULT 0,
      consolidated           INTEGER NOT NULL DEFAULT 0,
      valid_from             TEXT NOT NULL,
      valid_until            TEXT,
      created_at             TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_mem_traj_fp ON memory_trajectories (context_fingerprint, oracle_verified, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_mem_traj_family ON memory_trajectories (family_key, final_outcome, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_mem_traj_unconsolidated ON memory_trajectories (consolidated, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_mem_traj_pending_consol
      ON memory_trajectories (created_at DESC, family_key)
      WHERE consolidated = 0;
    CREATE INDEX IF NOT EXISTS idx_mem_traj_org ON memory_trajectories (org_unit, ecosystem, created_at DESC);

    -- 2. ReasoningBank Contrastive Semantic/Procedural Strategy Cards
    CREATE TABLE IF NOT EXISTS memory_strategies (
      strategy_id              TEXT PRIMARY KEY,
      context_fingerprint      TEXT NOT NULL,
      family_key               TEXT NOT NULL,
      ecosystem                TEXT NOT NULL DEFAULT 'unknown',
      package_key              TEXT,
      error_archetype          TEXT,
      error_signature_id       TEXT,
      scope                    TEXT NOT NULL DEFAULT 'ORG_UNIT',
      scope_key                TEXT NOT NULL DEFAULT 'default-org',
      title                    TEXT NOT NULL,
      when_to_apply_json       TEXT NOT NULL DEFAULT '{}',
      winning_pattern_text     TEXT NOT NULL,
      anti_pattern_warning_text TEXT NOT NULL DEFAULT '',
      executable_recipe_json   TEXT,
      alpha                    REAL NOT NULL DEFAULT 2.0,
      beta                     REAL NOT NULL DEFAULT 1.0,
      success_count            INTEGER NOT NULL DEFAULT 1,
      failure_count            INTEGER NOT NULL DEFAULT 0,
      consecutive_failures     INTEGER NOT NULL DEFAULT 0,
      half_life_days           INTEGER NOT NULL DEFAULT 90,
      status                   TEXT NOT NULL DEFAULT 'ACTIVE',
      source_trajectories_json TEXT NOT NULL DEFAULT '[]',
      valid_from               TEXT NOT NULL,
      valid_until              TEXT,
      last_verified_at         TEXT NOT NULL,
      created_at               TEXT NOT NULL,
      updated_at               TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_mem_strat_fp_status ON memory_strategies (context_fingerprint, status, scope, scope_key);
    DROP INDEX IF EXISTS idx_mem_strat_active_hot;
    CREATE INDEX IF NOT EXISTS idx_mem_strat_active_hot
      ON memory_strategies (context_fingerprint, scope, scope_key, success_count DESC, strategy_id, title)
      WHERE status = 'ACTIVE';
    CREATE INDEX IF NOT EXISTS idx_mem_strat_family ON memory_strategies (family_key, status, success_count DESC);
    CREATE INDEX IF NOT EXISTS idx_mem_strat_status ON memory_strategies (status, updated_at DESC);

    CREATE VIRTUAL TABLE IF NOT EXISTS memory_strategies_fts USING fts5(
      strategy_id UNINDEXED,
      context_fingerprint UNINDEXED,
      ecosystem,
      package_key,
      title,
      winning_pattern_text,
      anti_pattern_warning_text
    );

    -- O(log N) B-Tree Rowid Index for memory_strategies_fts Deduplication (eliminates FTS5 full-table DELETE scan!)
    CREATE TABLE IF NOT EXISTS memory_strategies_fts_keys (
      strategy_id TEXT PRIMARY KEY,
      fts_rowid   INTEGER NOT NULL
    ) WITHOUT ROWID;

    -- 3. Per-Repository Operational "Repo DNA" Profiles
    CREATE TABLE IF NOT EXISTS memory_repo_profiles (
      application_id           TEXT PRIMARY KEY,
      org_unit                 TEXT,
      ecosystem                TEXT NOT NULL DEFAULT 'unknown',
      build_duration_p50_ms    INTEGER NOT NULL DEFAULT 0,
      build_duration_p95_ms    INTEGER NOT NULL DEFAULT 0,
      build_durations_json     TEXT NOT NULL DEFAULT '[]',
      preferred_build_flags_json TEXT NOT NULL DEFAULT '[]',
      test_framework_idioms_json TEXT NOT NULL DEFAULT '{}',
      known_parent_bom_key     TEXT,
      total_runs               INTEGER NOT NULL DEFAULT 0,
      green_runs               INTEGER NOT NULL DEFAULT 0,
      historical_pass_rate     REAL NOT NULL DEFAULT 1.0,
      avg_passes_to_green      REAL NOT NULL DEFAULT 1.0,
      last_green_commit_sha    TEXT,
      updated_at               TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_mem_repo_eco ON memory_repo_profiles (ecosystem, updated_at DESC);

    -- 4. 0-Token Contextual Bandit Statistics (Model-Tier & OODA Pivot Selection)
    CREATE TABLE IF NOT EXISTS memory_bandit_stats (
      context_bucket     TEXT NOT NULL,
      arm_type           TEXT NOT NULL,
      arm_id             TEXT NOT NULL,
      pulls              INTEGER NOT NULL DEFAULT 0,
      successes          INTEGER NOT NULL DEFAULT 0,
      failures           INTEGER NOT NULL DEFAULT 0,
      alpha              REAL NOT NULL DEFAULT 1.0,
      beta               REAL NOT NULL DEFAULT 1.0,
      total_tokens       INTEGER NOT NULL DEFAULT 0,
      total_cost_usd     REAL NOT NULL DEFAULT 0,
      total_duration_ms  INTEGER NOT NULL DEFAULT 0,
      last_updated_at    TEXT NOT NULL,
      PRIMARY KEY (context_bucket, arm_type, arm_id)
    );
    CREATE INDEX IF NOT EXISTS idx_mem_bandit_lookup ON memory_bandit_stats (context_bucket, arm_type, pulls DESC);

    -- 5. Level-3 Offline Eval-Gated GEPA RSI Evolution Audit Ledger
    CREATE TABLE IF NOT EXISTS rsi_evolution_runs (
      evolution_id          TEXT PRIMARY KEY,
      started_at            TEXT NOT NULL,
      completed_at          TEXT,
      constitutional_sha256 TEXT NOT NULL,
      target_artifacts_json TEXT NOT NULL DEFAULT '[]',
      fixtures_evaluated    INTEGER NOT NULL DEFAULT 0,
      baseline_score_json   TEXT NOT NULL DEFAULT '{}',
      candidate_score_json  TEXT NOT NULL DEFAULT '{}',
      pareto_improved       INTEGER NOT NULL DEFAULT 0,
      policy_fence_breaches INTEGER NOT NULL DEFAULT 0,
      pr_bundle_path        TEXT,
      status                TEXT NOT NULL DEFAULT 'CANDIDATE_READY',
      human_approved        INTEGER NOT NULL DEFAULT 0,
      notes                 TEXT
    );

    -- Pre-aggregated Views for CLI / MCP / Executive Dashboard
    DROP VIEW IF EXISTS v_memory_strategy_leaderboard;
    CREATE VIEW v_memory_strategy_leaderboard AS
    SELECT
      strategy_id,
      ecosystem,
      package_key,
      error_archetype,
      scope,
      scope_key,
      title,
      status,
      success_count,
      failure_count,
      consecutive_failures,
      ROUND(CAST(alpha AS REAL) / NULLIF(alpha + beta, 0), 4) AS raw_confidence,
      half_life_days,
      last_verified_at,
      updated_at
    FROM memory_strategies
    ORDER BY
      CASE status WHEN 'ACTIVE' THEN 0 WHEN 'PROBATION' THEN 1 WHEN 'QUARANTINED' THEN 2 ELSE 3 END,
      raw_confidence DESC,
      success_count DESC;

    DROP VIEW IF EXISTS v_memory_health_summary;
    CREATE VIEW v_memory_health_summary AS
    SELECT
      (SELECT COUNT(*) FROM memory_trajectories) AS total_trajectories,
      (SELECT COUNT(*) FROM memory_trajectories WHERE oracle_verified = 1) AS verified_trajectories,
      (SELECT COUNT(*) FROM memory_trajectories WHERE consolidated = 0) AS pending_consolidation,
      (SELECT COUNT(*) FROM memory_strategies WHERE status = 'ACTIVE') AS active_strategies,
      (SELECT COUNT(*) FROM memory_strategies WHERE status = 'PROBATION') AS probation_strategies,
      (SELECT COUNT(*) FROM memory_strategies WHERE status = 'QUARANTINED') AS quarantined_strategies,
      (SELECT COUNT(*) FROM memory_repo_profiles) AS tracked_repo_profiles,
      (SELECT COUNT(*) FROM memory_bandit_stats) AS bandit_arms_tracked,
      (SELECT COALESCE(SUM(pulls), 0) FROM memory_bandit_stats) AS total_bandit_observations,
      (SELECT COUNT(*) FROM rsi_evolution_runs WHERE pareto_improved = 1) AS pareto_rsi_proposals;
  `);

  // Self-healing additive columns on existing Wave 3/4 flywheel tables
  if (db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='verified_codemods'`).get()) {
    ensureColumn(db, 'verified_codemods', 'failure_count', 'INTEGER NOT NULL DEFAULT 0');
    ensureColumn(db, 'verified_codemods', 'consecutive_failures', 'INTEGER NOT NULL DEFAULT 0');
    ensureColumn(db, 'verified_codemods', 'status', `TEXT NOT NULL DEFAULT 'ACTIVE'`);
    ensureColumn(db, 'verified_codemods', 'valid_until', 'TEXT');
    ensureColumn(db, 'verified_codemods', 'last_verified_at', 'TEXT');
  }
  if (db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='negative_repair_memory'`).get()) {
    ensureColumn(db, 'negative_repair_memory', 'context_fingerprint', 'TEXT');
    ensureColumn(db, 'negative_repair_memory', 'org_unit', 'TEXT');
    ensureColumn(db, 'negative_repair_memory', 'ttl_days', 'INTEGER NOT NULL DEFAULT 30');
    ensureColumn(db, 'negative_repair_memory', 'expires_at', 'TEXT');
    ensureColumn(db, 'negative_repair_memory', 'is_transient_infra', 'INTEGER NOT NULL DEFAULT 0');
  }

  // One-time backfill of memory_strategies_fts_keys for existing DBs
  try {
    const hasKeyRow = db.prepare('SELECT 1 FROM memory_strategies_fts_keys LIMIT 1').get();
    if (!hasKeyRow) {
      const hasFtsRow = db.prepare('SELECT 1 FROM memory_strategies_fts LIMIT 1').get();
      if (hasFtsRow) {
        db.exec(`
          INSERT OR REPLACE INTO memory_strategies_fts_keys (strategy_id, fts_rowid)
          SELECT strategy_id, rowid FROM memory_strategies_fts WHERE strategy_id IS NOT NULL;
        `);
      }
    }
  } catch {
    // non-fatal
  }
}

function syncStrategyFts(db, { strategyId, contextFingerprint, ecosystem, packageKey, title, winningPattern, antiPatternWarning }) {
  const sc = getMemStmtCache(db);
  const prev = sc.prepare(`SELECT fts_rowid FROM memory_strategies_fts_keys WHERE strategy_id = ?`).get(strategyId);
  if (prev && prev.fts_rowid != null) {
    sc.prepare(`DELETE FROM memory_strategies_fts WHERE rowid = ?`).run(prev.fts_rowid);
  }
  const ins = sc
    .prepare(
      `INSERT INTO memory_strategies_fts (
         strategy_id, context_fingerprint, ecosystem, package_key, title, winning_pattern_text, anti_pattern_warning_text
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      strategyId,
      contextFingerprint || '',
      ecosystem || 'unknown',
      packageKey || '',
      title || '',
      winningPattern || '',
      antiPatternWarning || ''
    );
  const newRowid = Number(ins?.lastInsertRowid ?? 0);
  if (newRowid > 0) {
    sc.prepare(`INSERT OR REPLACE INTO memory_strategies_fts_keys (strategy_id, fts_rowid) VALUES (?, ?)`).run(
      strategyId,
      newRowid
    );
  }
}

/**
 * Creates the full Level-2 Cognitive Memory + Bandit + Repo DNA store bound to `foss-ledger.sqlite`.
 */
export function createMemoryStore(db) {
  return {
    /**
     * Records a sanitized multi-step episodic remediation trajectory and feeds empirical bandit posteriors.
     */
    recordTrajectory(
      {
        trajectoryId = null,
        runId = null,
        snapshotDate = nowIso().slice(0, 10),
        applicationId = 'unknown-app',
        orgUnit = 'default-org',
        ecosystem = 'unknown',
        packageKey = null,
        cveId = null,
        fromMajor = null,
        toMajor = null,
        runtimeGen = null,
        parentBomFamily = null,
        errorArchetype = null,
        errorSignatureId = null,
        steps = [],
        finalOutcome = 'FAILED',
        oracleProof = null,
        winningAction = null,
        failedActions = [],
        totalTokens = 0,
        totalCostUsd = 0,
        durationMs = 0,
        ttlDays = 180,
        repoIdentifiers = []
      } = {}
    ) {
      const admission = validateMemoryAdmission({
        kind: 'TRAJECTORY',
        entry: { steps, packageKey, orgUnit, applicationId },
        oracleProof,
        scope: MEMORY_SCOPES.ORG_UNIT,
        orgUnit,
        applicationId,
        packageKey,
        repoIdentifiers
      });
      if (!admission.admitted) {
        return { recorded: false, blocked: true, violations: admission.violations };
      }

      const fp = buildContextFingerprint({
        ecosystem,
        packageKey,
        fromMajor,
        toMajor,
        runtimeGen,
        parentBomFamily,
        errorArchetype,
        errorSignatureId
      });
      const id = trajectoryId || `traj-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      const now = nowIso();
      const validUntil = new Date(Date.now() + Math.max(7, Number(ttlDays) || 180) * 86_400_000).toISOString();
      const verifiedFlag = Boolean(oracleProof?.oracleVerified && oracleProof?.buildVerified !== false && oracleProof?.sealIntact !== false);
      const cleanSteps = admission.sanitizedEntry.steps || [];

      db.prepare(
        `INSERT OR REPLACE INTO memory_trajectories (
           trajectory_id, run_id, snapshot_date, application_id, org_unit,
           ecosystem, package_key, cve_id, from_major, to_major, runtime_gen,
           parent_bom_family, error_archetype, error_signature_id,
           context_fingerprint, family_key, steps_json, final_outcome,
           oracle_verified, winning_action, failed_actions_json, total_passes,
           total_tokens, total_cost_usd, duration_ms, consolidated,
           valid_from, valid_until, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
      ).run(
        id,
        runId ? String(runId) : null,
        String(snapshotDate),
        String(applicationId),
        String(orgUnit || 'default-org'),
        String(ecosystem || 'unknown').toLowerCase(),
        packageKey ? String(packageKey).toLowerCase() : null,
        cveId ? String(cveId).toUpperCase() : null,
        fromMajor != null ? Number(fromMajor) : null,
        toMajor != null ? Number(toMajor) : null,
        runtimeGen ? String(runtimeGen).toLowerCase() : null,
        parentBomFamily ? String(parentBomFamily).toLowerCase() : null,
        errorArchetype ? String(errorArchetype).toUpperCase() : null,
        errorSignatureId ? String(errorSignatureId) : null,
        fp.fingerprint,
        fp.familyKey,
        JSON.stringify(cleanSteps),
        String(finalOutcome || 'FAILED').toUpperCase(),
        verifiedFlag ? 1 : 0,
        winningAction ? String(winningAction) : null,
        JSON.stringify(Array.from(new Set((failedActions || []).filter(Boolean).map(String)))),
        Math.max(1, cleanSteps.length || 1),
        Math.max(0, Math.round(Number(totalTokens) || 0)),
        Number((Number(totalCostUsd) || 0).toFixed(6)),
        Math.max(0, Math.round(Number(durationMs) || 0)),
        now,
        validUntil,
        now
      );

      // Feed empirical bandit posteriors automatically from step outcomes
      const bucket = `${String(ecosystem || 'unknown').toLowerCase()}|${String(errorArchetype || 'ANY').toUpperCase()}`;
      for (const s of cleanSteps) {
        if (s?.pivot || s?.action) {
          this.recordBanditOutcome({
            contextBucket: bucket,
            armType: 'OODA_PIVOT',
            armId: String(s.pivot || s.action),
            succeeded: Boolean(s.succeeded ?? s.buildPassed),
            tokens: Number(s.tokensUsed || 0),
            costUsd: Number(s.costUsd || 0),
            durationMs: Number(s.durationMs || 0)
          });
        }
        if (s?.modelTier && s?.component) {
          this.recordBanditOutcome({
            contextBucket: `${String(s.component).toLowerCase()}|${bucket}`,
            armType: 'MODEL_TIER',
            armId: String(s.modelTier),
            succeeded: Boolean(s.succeeded ?? s.buildPassed),
            tokens: Number(s.tokensUsed || 0),
            costUsd: Number(s.costUsd || 0),
            durationMs: Number(s.durationMs || 0)
          });
        }
      }

      return {
        recorded: true,
        trajectoryId: id,
        contextFingerprint: fp.fingerprint,
        familyKey: fp.familyKey,
        oracleVerified: verifiedFlag
      };
    },

    queryTrajectories({
      contextFingerprint = null,
      familyKey = null,
      ecosystem = null,
      packageKey = null,
      finalOutcome = null,
      orgUnit = null,
      onlyUnconsolidated = false,
      onlyOracleVerified = false,
      limit = 50
    } = {}) {
      const clauses = [];
      const params = [];
      if (contextFingerprint) {
        clauses.push('context_fingerprint = ?');
        params.push(String(contextFingerprint));
      }
      if (familyKey) {
        clauses.push('family_key = ?');
        params.push(String(familyKey));
      }
      if (ecosystem) {
        clauses.push('ecosystem = ?');
        params.push(String(ecosystem).toLowerCase());
      }
      if (packageKey) {
        clauses.push('LOWER(package_key) = LOWER(?)');
        params.push(String(packageKey));
      }
      if (finalOutcome) {
        clauses.push('final_outcome = ?');
        params.push(String(finalOutcome).toUpperCase());
      }
      if (orgUnit) {
        clauses.push('org_unit = ?');
        params.push(String(orgUnit));
      }
      if (onlyUnconsolidated) clauses.push('consolidated = 0');
      if (onlyOracleVerified) clauses.push('oracle_verified = 1');

      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      const rows = db
        .prepare(`SELECT * FROM memory_trajectories ${where} ORDER BY created_at DESC LIMIT ?`)
        .all(...params, Math.max(1, Math.min(500, Number(limit) || 50)));
      return rows.map((r) => ({
        trajectoryId: r.trajectory_id,
        runId: r.run_id,
        snapshotDate: r.snapshot_date,
        applicationId: r.application_id,
        orgUnit: r.org_unit,
        ecosystem: r.ecosystem,
        packageKey: r.package_key,
        cveId: r.cve_id,
        fromMajor: r.from_major,
        toMajor: r.to_major,
        runtimeGen: r.runtime_gen,
        parentBomFamily: r.parent_bom_family,
        errorArchetype: r.error_archetype,
        errorSignatureId: r.error_signature_id,
        contextFingerprint: r.context_fingerprint,
        familyKey: r.family_key,
        steps: safeJsonParse(r.steps_json, []),
        finalOutcome: r.final_outcome,
        oracleVerified: Boolean(r.oracle_verified),
        winningAction: r.winning_action,
        failedActions: safeJsonParse(r.failed_actions_json, []),
        totalPasses: r.total_passes,
        totalTokens: r.total_tokens,
        totalCostUsd: r.total_cost_usd,
        durationMs: r.duration_ms,
        consolidated: Boolean(r.consolidated),
        validFrom: r.valid_from,
        validUntil: r.valid_until,
        createdAt: r.created_at
      }));
    },

    /**
     * Admits or reinforces a ReasoningBank Contrastive Strategy Card behind the strict ASI06 & Oracle Gate.
     */
    upsertStrategyCard(
      {
        strategyId = null,
        ecosystem = 'unknown',
        packageKey = null,
        fromMajor = null,
        toMajor = null,
        runtimeGen = null,
        parentBomFamily = null,
        errorArchetype = null,
        errorSignatureId = null,
        scope = MEMORY_SCOPES.ORG_UNIT,
        orgUnit = 'default-org',
        applicationId = null,
        title = '',
        whenToApply = {},
        winningPattern = '',
        antiPatternWarning = '',
        executableRecipe = null,
        halfLifeDays = 90,
        ttlDays = 180,
        sourceTrajectoryIds = [],
        oracleProof = null,
        repoIdentifiers = []
      } = {}
    ) {
      const admission = validateMemoryAdmission({
        kind: 'POSITIVE_STRATEGY',
        entry: {
          title,
          winningPattern,
          antiPatternWarning,
          packageKey,
          orgUnit,
          applicationId
        },
        oracleProof,
        scope,
        orgUnit,
        applicationId,
        packageKey,
        repoIdentifiers
      });
      if (!admission.admitted) {
        return { saved: false, blocked: true, violations: admission.violations, warnings: admission.warnings };
      }

      const fp = buildContextFingerprint({
        ecosystem,
        packageKey,
        fromMajor,
        toMajor,
        runtimeGen,
        parentBomFamily,
        errorArchetype,
        errorSignatureId
      });
      const id =
        strategyId ||
        `strat-${crypto
          .createHash('sha256')
          .update(`${fp.familyKey}|${admission.effectiveScope}|${admission.scopeKey}|${admission.sanitizedEntry.title}`)
          .digest('hex')
          .slice(0, 14)}`;

      const now = nowIso();
      const validUntil = new Date(Date.now() + Math.max(14, Number(ttlDays) || 180) * 86_400_000).toISOString();
      const existing = db.prepare(`SELECT * FROM memory_strategies WHERE strategy_id = ?`).get(id);

      if (existing) {
        const mergedSources = Array.from(
          new Set([...safeJsonParse(existing.source_trajectories_json, []), ...(sourceTrajectoryIds || [])])
        ).slice(-25);
        const nextSuccess = Number(existing.success_count || 0) + 1;
        const nextAlpha = Number(existing.alpha || 1) + 1;
        const nextStatus = evaluateLifecycleStatus({
          successCount: nextSuccess,
          failureCount: existing.failure_count,
          consecutiveFailures: 0
        });
        const finalAnti =
          admission.sanitizedEntry.antiPatternWarning || existing.anti_pattern_warning_text || '';

        db.prepare(
          `UPDATE memory_strategies
           SET winning_pattern_text = ?, anti_pattern_warning_text = ?,
               executable_recipe_json = COALESCE(?, executable_recipe_json),
               alpha = ?, success_count = ?, consecutive_failures = 0,
               status = ?, source_trajectories_json = ?,
               valid_until = ?, last_verified_at = ?, updated_at = ?
           WHERE strategy_id = ?`
        ).run(
          admission.sanitizedEntry.winningPattern || existing.winning_pattern_text,
          finalAnti,
          executableRecipe ? JSON.stringify(executableRecipe) : null,
          nextAlpha,
          nextSuccess,
          nextStatus,
          JSON.stringify(mergedSources),
          validUntil,
          now,
          now,
          id
        );
        syncStrategyFts(db, {
          strategyId: id,
          contextFingerprint: fp.fingerprint,
          ecosystem: String(ecosystem || 'unknown').toLowerCase(),
          packageKey: packageKey ? String(packageKey).toLowerCase() : '',
          title: admission.sanitizedEntry.title || existing.title,
          winningPattern: admission.sanitizedEntry.winningPattern || existing.winning_pattern_text,
          antiPatternWarning: finalAnti
        });
        return {
          saved: true,
          reinforced: true,
          strategyId: id,
          effectiveScope: admission.effectiveScope,
          scopeKey: admission.scopeKey,
          status: nextStatus,
          warnings: admission.warnings
        };
      }

      db.prepare(
        `INSERT INTO memory_strategies (
           strategy_id, context_fingerprint, family_key, ecosystem, package_key,
           error_archetype, error_signature_id, scope, scope_key, title,
           when_to_apply_json, winning_pattern_text, anti_pattern_warning_text,
           executable_recipe_json, alpha, beta, success_count, failure_count,
           consecutive_failures, half_life_days, status, source_trajectories_json,
           valid_from, valid_until, last_verified_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 2.0, 1.0, 1, 0, 0, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        fp.fingerprint,
        fp.familyKey,
        String(ecosystem || 'unknown').toLowerCase(),
        packageKey ? String(packageKey).toLowerCase() : null,
        errorArchetype ? String(errorArchetype).toUpperCase() : null,
        errorSignatureId ? String(errorSignatureId) : null,
        admission.effectiveScope,
        admission.scopeKey,
        admission.sanitizedEntry.title || `Strategy for ${packageKey || ecosystem}`,
        JSON.stringify(whenToApply || {}),
        admission.sanitizedEntry.winningPattern || '',
        admission.sanitizedEntry.antiPatternWarning || '',
        executableRecipe ? JSON.stringify(executableRecipe) : null,
        Math.max(14, Number(halfLifeDays) || 90),
        JSON.stringify(Array.from(new Set(sourceTrajectoryIds || [])).slice(-25)),
        now,
        validUntil,
        now,
        now,
        now
      );

      syncStrategyFts(db, {
        strategyId: id,
        contextFingerprint: fp.fingerprint,
        ecosystem: String(ecosystem || 'unknown').toLowerCase(),
        packageKey: packageKey ? String(packageKey).toLowerCase() : '',
        title: admission.sanitizedEntry.title || '',
        winningPattern: admission.sanitizedEntry.winningPattern || '',
        antiPatternWarning: admission.sanitizedEntry.antiPatternWarning || ''
      });

      return {
        saved: true,
        reinforced: false,
        strategyId: id,
        contextFingerprint: fp.fingerprint,
        effectiveScope: admission.effectiveScope,
        scopeKey: admission.scopeKey,
        status: STRATEGY_STATUS.ACTIVE,
        warnings: admission.warnings
      };
    },

    /**
     * Records a live replay outcome for a Strategy Card and automatically demotes degrading strategies
     * (`ACTIVE -> PROBATION -> QUARANTINED`) to prevent stale-memory poisoning!
     */
    recordStrategyReplayOutcome(strategyId, { succeeded = true, now = nowIso() } = {}) {
      if (!strategyId) return null;
      const row = db.prepare(`SELECT * FROM memory_strategies WHERE strategy_id = ?`).get(String(strategyId));
      if (!row) return null;

      const nextSuccess = Number(row.success_count || 0) + (succeeded ? 1 : 0);
      const nextFailure = Number(row.failure_count || 0) + (succeeded ? 0 : 1);
      const nextAlpha = Number(row.alpha || 1) + (succeeded ? 1 : 0);
      const nextBeta = Number(row.beta || 1) + (succeeded ? 0 : 1);
      const nextConsecFail = succeeded ? 0 : Number(row.consecutive_failures || 0) + 1;
      const nextStatus = evaluateLifecycleStatus({
        successCount: nextSuccess,
        failureCount: nextFailure,
        consecutiveFailures: nextConsecFail
      });

      db.prepare(
        `UPDATE memory_strategies
         SET alpha = ?, beta = ?, success_count = ?, failure_count = ?,
             consecutive_failures = ?, status = ?,
             last_verified_at = CASE WHEN ? = 1 THEN ? ELSE last_verified_at END,
             updated_at = ?
         WHERE strategy_id = ?`
      ).run(
        nextAlpha,
        nextBeta,
        nextSuccess,
        nextFailure,
        nextConsecFail,
        nextStatus,
        succeeded ? 1 : 0,
        now,
        now,
        String(strategyId)
      );

      return {
        strategyId: String(strategyId),
        previousStatus: row.status,
        status: nextStatus,
        demoted: nextStatus !== row.status && nextStatus === STRATEGY_STATUS.QUARANTINED,
        successCount: nextSuccess,
        failureCount: nextFailure,
        consecutiveFailures: nextConsecFail,
        confidence: computeDecayedConfidence({
          alpha: nextAlpha,
          beta: nextBeta,
          lastVerifiedAt: succeeded ? now : row.last_verified_at,
          halfLifeDays: row.half_life_days
        })
      };
    },

    /**
     * Bounded (< 3ms, <= 3 cards, <= 400 tokens) Scope-Isolated Strategy Recall for Zone-2 prompt injection
     * and 0-token executable recipe prioritization.
     */
    recallStrategies({
      ecosystem = null,
      packageKey = null,
      fromMajor = null,
      toMajor = null,
      runtimeGen = null,
      parentBomFamily = null,
      errorArchetype = null,
      errorSignatureId = null,
      orgUnit = 'default-org',
      applicationId = null,
      queryText = '',
      maxCards = 3,
      maxTokens = 400,
      minConfidence = 0.52,
      nowMs = Date.now()
    } = {}) {
      const nowStr = new Date(nowMs).toISOString();
      const fp = buildContextFingerprint({
        ecosystem: ecosystem || 'unknown',
        packageKey: packageKey || 'any',
        fromMajor,
        toMajor,
        runtimeGen,
        parentBomFamily,
        errorArchetype,
        errorSignatureId
      });

      // Strict tenant/scope fence: only REPO(applicationId), ORG_UNIT(orgUnit), or GLOBAL_LIB(global-foss)
      const scopeSql = `(
        (scope = 'REPO' AND scope_key = ?)
        OR (scope = 'ORG_UNIT' AND scope_key = ?)
        OR (scope = 'GLOBAL_LIB' AND scope_key = 'global-foss')
      )`;
      const scopeParams = [String(applicationId || '__none__'), String(orgUnit || 'default-org')];

      const seen = new Map();
      const addRows = (rows, matchBonus) => {
        for (const r of rows) {
          const prev = seen.get(r.strategy_id);
          if (!prev || matchBonus > prev.matchBonus) {
            seen.set(r.strategy_id, { row: r, matchBonus });
          }
        }
      };

      // 1. Exact Context Fingerprint match
      addRows(
        db
          .prepare(
            `SELECT * FROM memory_strategies
             WHERE context_fingerprint = ?
               AND status = 'ACTIVE'
               AND (valid_until IS NULL OR valid_until >= ?)
               AND ${scopeSql}
             LIMIT 10`
          )
          .all(fp.fingerprint, nowStr, ...scopeParams),
        1.0
      );

      // 2. Family-key or (ecosystem + packageKey) match
      if (ecosystem || packageKey) {
        const conds = [`status = 'ACTIVE'`, `(valid_until IS NULL OR valid_until >= ?)`, scopeSql];
        const params = [nowStr, ...scopeParams];
        if (ecosystem) {
          conds.push('ecosystem = ?');
          params.push(String(ecosystem).toLowerCase());
        }
        if (packageKey) {
          conds.push('(LOWER(package_key) = LOWER(?) OR family_key = ?)');
          params.push(String(packageKey), fp.familyKey);
        }
        addRows(
          db.prepare(`SELECT * FROM memory_strategies WHERE ${conds.join(' AND ')} LIMIT 15`).all(...params),
          0.8
        );
      }

      // 3. FTS5 BM25 semantic fallback over winning + anti-pattern lessons
      const ftsTokens = sanitizeFtsTokens([packageKey, errorArchetype, queryText].filter(Boolean).join(' '));
      if (ftsTokens.length > 0) {
        try {
          const ftsQuery = ftsTokens.map((t) => `"${t.replace(/"/g, '')}"`).join(' OR ');
          const ftsRows = db
            .prepare(
              `SELECT ms.*
               FROM memory_strategies_fts fts
               JOIN memory_strategies ms ON ms.strategy_id = fts.strategy_id
               WHERE memory_strategies_fts MATCH ?
                 AND ms.status = 'ACTIVE'
                 AND (ms.valid_until IS NULL OR ms.valid_until >= ?)
                 AND ${scopeSql.replace(/\bscope\b/g, 'ms.scope').replace(/\bscope_key\b/g, 'ms.scope_key')}
               ORDER BY bm25(memory_strategies_fts)
               LIMIT 10`
            )
            .all(ftsQuery, nowStr, ...scopeParams);
          addRows(ftsRows, 0.65);
        } catch {
          // FTS syntax resilience fallback
        }
      }

      const scored = [];
      for (const { row, matchBonus } of seen.values()) {
        const confidence = computeDecayedConfidence({
          alpha: row.alpha,
          beta: row.beta,
          lastVerifiedAt: row.last_verified_at,
          halfLifeDays: row.half_life_days,
          nowMs
        });
        if (confidence < minConfidence) continue;
        const scopeBoost = row.scope === MEMORY_SCOPES.REPO ? 1.08 : row.scope === MEMORY_SCOPES.ORG_UNIT ? 1.04 : 1.0;
        const rankScore = Number((confidence * matchBonus * scopeBoost).toFixed(4));
        scored.push({
          strategyId: row.strategy_id,
          contextFingerprint: row.context_fingerprint,
          ecosystem: row.ecosystem,
          packageKey: row.package_key,
          errorArchetype: row.error_archetype,
          scope: row.scope,
          scopeKey: row.scope_key,
          title: row.title,
          winningPattern: row.winning_pattern_text,
          antiPatternWarning: row.anti_pattern_warning_text,
          executableRecipe: safeJsonParse(row.executable_recipe_json, null),
          successCount: row.success_count,
          failureCount: row.failure_count,
          confidence,
          rankScore,
          lastVerifiedAt: row.last_verified_at
        });
      }

      scored.sort((a, b) => b.rankScore - a.rankScore || b.successCount - a.successCount);

      const selected = [];
      let usedTokens = 0;
      const lines = [];
      for (const card of scored) {
        if (selected.length >= Math.max(1, Number(maxCards) || 3)) break;
        const line = `  - [${card.strategyId} | conf=${Math.round(card.confidence * 100)}% | ${card.successCount}W/${card.failureCount}L | ${card.scope}] ${card.title}: DO: ${card.winningPattern}${card.antiPatternWarning ? ` | AVOID: ${card.antiPatternWarning}` : ''}`;
        const tok = estimateTokens(line);
        if (selected.length > 0 && usedTokens + tok > Math.max(80, Number(maxTokens) || 400)) break;
        selected.push(card);
        lines.push(line);
        usedTokens += tok;
      }

      return {
        contextFingerprint: fp.fingerprint,
        cards: selected,
        estimatedTokens: usedTokens,
        promptBlock:
          lines.length > 0
            ? ['Verified Contrastive Strategy Memory (Oracle-Backed — Advisory Context):', ...lines].join('\n')
            : ''
      };
    },

    /**
     * Updates Per-Repo Operational "Repo DNA" (build p50/p95, GR-003-safe build flags,
     * verified Pass-1 `learnedRuntime`, STOP-003-verified `learnedSandboxTestFilter`, test idioms, pass rate).
     */
    updateRepoProfile(
      applicationId,
      {
        orgUnit = null,
        ecosystem = 'unknown',
        buildDurationMs = null,
        buildPassed = null,
        passesToGreen = null,
        preferredBuildFlags = [],
        testFrameworkIdioms = null,
        learnedRuntime = undefined,
        clearLearnedRuntime = false,
        learnedSandboxTestFilter = undefined,
        clearLearnedSandboxTestFilter = false,
        knownParentBomKey = null,
        commitSha = null
      } = {}
    ) {
      if (!applicationId) return null;
      const appId = String(applicationId);
      const existing = db.prepare(`SELECT * FROM memory_repo_profiles WHERE application_id = ?`).get(appId);
      const durations = existing ? safeJsonParse(existing.build_durations_json, []) : [];
      if (buildDurationMs != null && Number.isFinite(Number(buildDurationMs)) && Number(buildDurationMs) > 0) {
        durations.push(Math.round(Number(buildDurationMs)));
        while (durations.length > 20) durations.shift();
      }
      const sortedDur = [...durations].sort((a, b) => a - b);
      const p50 = sortedDur.length > 0 ? percentile(sortedDur, 50) : existing?.build_duration_p50_ms || 0;
      const p95 = sortedDur.length > 0 ? percentile(sortedDur, 95) : existing?.build_duration_p95_ms || 0;

      const safeFlags = sanitizeSafeBuildFlags([
        ...(existing ? safeJsonParse(existing.preferred_build_flags_json, []) : []),
        ...(preferredBuildFlags || [])
      ]);
      const mergedIdioms = {
        ...(existing ? safeJsonParse(existing.test_framework_idioms_json, {}) : {}),
        ...(testFrameworkIdioms && typeof testFrameworkIdioms === 'object' ? testFrameworkIdioms : {})
      };

      let rejectedLearnedRuntime = null;
      if (clearLearnedRuntime === true) {
        delete mergedIdioms._learnedRuntime;
      } else if (learnedRuntime !== undefined && learnedRuntime !== null) {
        const rtCheck = sanitizeLearnedRuntimeProfile(learnedRuntime);
        if (rtCheck.valid) {
          mergedIdioms._learnedRuntime = rtCheck.profile;
        } else {
          rejectedLearnedRuntime = rtCheck.reason;
        }
      }

      let rejectedSandboxTestFilter = null;
      let rejectedSandboxTests = [];
      if (clearLearnedSandboxTestFilter === true) {
        delete mergedIdioms._learnedSandboxTestFilter;
      } else if (learnedSandboxTestFilter !== undefined && learnedSandboxTestFilter !== null) {
        const filtCheck = sanitizeSandboxExternalTestProfile(learnedSandboxTestFilter);
        if (filtCheck.valid) {
          mergedIdioms._learnedSandboxTestFilter = filtCheck.profile;
          rejectedSandboxTests = filtCheck.rejectedTests || [];
        } else {
          rejectedSandboxTestFilter = filtCheck.reason;
        }
      }

      const totalRuns = (existing?.total_runs || 0) + (buildPassed != null ? 1 : 0);
      const greenRuns = (existing?.green_runs || 0) + (buildPassed === true ? 1 : 0);
      const passRate = totalRuns > 0 ? Number((greenRuns / totalRuns).toFixed(4)) : 1.0;
      const prevAvgPasses = Number(existing?.avg_passes_to_green || 1.0);
      const avgPasses =
        passesToGreen != null && Number(passesToGreen) > 0
          ? Number(((prevAvgPasses * Math.max(0, totalRuns - 1) + Number(passesToGreen)) / Math.max(1, totalRuns)).toFixed(2))
          : prevAvgPasses;
      const now = nowIso();

      db.prepare(
        `INSERT INTO memory_repo_profiles (
           application_id, org_unit, ecosystem, build_duration_p50_ms, build_duration_p95_ms,
           build_durations_json, preferred_build_flags_json, test_framework_idioms_json,
           known_parent_bom_key, total_runs, green_runs, historical_pass_rate,
           avg_passes_to_green, last_green_commit_sha, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(application_id) DO UPDATE SET
           org_unit = COALESCE(excluded.org_unit, memory_repo_profiles.org_unit),
           ecosystem = excluded.ecosystem,
           build_duration_p50_ms = excluded.build_duration_p50_ms,
           build_duration_p95_ms = excluded.build_duration_p95_ms,
           build_durations_json = excluded.build_durations_json,
           preferred_build_flags_json = excluded.preferred_build_flags_json,
           test_framework_idioms_json = excluded.test_framework_idioms_json,
           known_parent_bom_key = COALESCE(excluded.known_parent_bom_key, memory_repo_profiles.known_parent_bom_key),
           total_runs = excluded.total_runs,
           green_runs = excluded.green_runs,
           historical_pass_rate = excluded.historical_pass_rate,
           avg_passes_to_green = excluded.avg_passes_to_green,
           last_green_commit_sha = COALESCE(excluded.last_green_commit_sha, memory_repo_profiles.last_green_commit_sha),
           updated_at = excluded.updated_at`
      ).run(
        appId,
        orgUnit ? String(orgUnit) : existing?.org_unit || null,
        String(ecosystem || existing?.ecosystem || 'unknown').toLowerCase(),
        p50,
        p95,
        JSON.stringify(durations),
        JSON.stringify(safeFlags.allowed),
        JSON.stringify(mergedIdioms),
        knownParentBomKey ? String(knownParentBomKey) : existing?.known_parent_bom_key || null,
        totalRuns,
        greenRuns,
        passRate,
        avgPasses,
        buildPassed === true && commitSha ? String(commitSha) : existing?.last_green_commit_sha || null,
        now
      );

      return {
        applicationId: appId,
        buildDurationP50Ms: p50,
        buildDurationP95Ms: p95,
        preferredBuildFlags: safeFlags.allowed,
        rejectedUnsafeFlags: safeFlags.rejected,
        testFrameworkIdioms: mergedIdioms,
        learnedRuntime: mergedIdioms._learnedRuntime || null,
        rejectedLearnedRuntime,
        learnedSandboxTestFilter: mergedIdioms._learnedSandboxTestFilter || null,
        rejectedSandboxTestFilter,
        rejectedSandboxTests,
        historicalPassRate: passRate,
        avgPassesToGreen: avgPasses
      };
    },

    getRepoProfile(applicationId) {
      if (!applicationId) return null;
      const r = db.prepare(`SELECT * FROM memory_repo_profiles WHERE application_id = ?`).get(String(applicationId));
      if (!r) return null;
      const idioms = safeJsonParse(r.test_framework_idioms_json, {}) || {};
      const rtCheck = idioms._learnedRuntime ? sanitizeLearnedRuntimeProfile(idioms._learnedRuntime) : null;
      const filtCheck = idioms._learnedSandboxTestFilter
        ? sanitizeSandboxExternalTestProfile(idioms._learnedSandboxTestFilter)
        : null;
      return {
        applicationId: r.application_id,
        orgUnit: r.org_unit,
        ecosystem: r.ecosystem,
        buildDurationP50Ms: r.build_duration_p50_ms,
        buildDurationP95Ms: r.build_duration_p95_ms,
        preferredBuildFlags: sanitizeSafeBuildFlags(safeJsonParse(r.preferred_build_flags_json, [])).allowed,
        testFrameworkIdioms: idioms,
        learnedRuntime: rtCheck?.valid ? rtCheck.profile : null,
        learnedSandboxTestFilter: filtCheck?.valid ? filtCheck.profile : null,
        knownParentBomKey: r.known_parent_bom_key,
        totalRuns: r.total_runs,
        greenRuns: r.green_runs,
        historicalPassRate: r.historical_pass_rate,
        avgPassesToGreen: r.avg_passes_to_green,
        lastGreenCommitSha: r.last_green_commit_sha,
        updatedAt: r.updated_at
      };
    },

    /**
     * Queries fleet-known breaking packages ("poison pills") from episodic failure trajectories and
     * active non-transient negative repair memory so Stage 0C.1 bisection isolates them in 1 probe!
     */
    queryKnownPoisonPills({ ecosystem = null, packageKeys = [], minFailures = 2, limit = 20, nowIsoStr = nowIso() } = {}) {
      const eco = ecosystem ? String(ecosystem).trim().toLowerCase() : null;
      const normTargets = Array.from(
        new Set((packageKeys || []).map((k) => String(k || '').trim().toLowerCase()).filter(Boolean))
      );
      if (normTargets.length === 0) return [];

      const counts = new Map();
      const bump = (pkg, version, source) => {
        const norm = String(pkg || '').trim().toLowerCase();
        if (!norm) return;
        let rec = counts.get(norm);
        if (!rec) {
          rec = { packageKey: norm, failureCount: 0, versions: new Set(), sources: new Set() };
          counts.set(norm, rec);
        }
        rec.failureCount += 1;
        if (version) rec.versions.add(String(version));
        rec.sources.add(source);
      };

      const placeholders = normTargets.map(() => '?').join(', ');
      try {
        const trajParams = [...normTargets];
        let trajSql = `SELECT LOWER(package_key) AS pkg, error_archetype
                       FROM memory_trajectories
                       WHERE LOWER(package_key) IN (${placeholders})
                         AND final_outcome IN ('FAILED', 'ESCALATED', 'PARTIAL_QUICK_WINS')`;
        if (eco) {
          trajSql += ` AND ecosystem = ?`;
          trajParams.push(eco);
        }
        for (const r of db.prepare(trajSql).all(...trajParams)) {
          bump(r.pkg, null, `trajectory:${r.error_archetype || 'FAILED'}`);
        }
      } catch {
        // non-fatal
      }

      try {
        const negParams = [...normTargets, nowIsoStr];
        let negSql = `SELECT LOWER(package_key) AS pkg, attempted_version, outcome_type
                      FROM negative_repair_memory
                      WHERE LOWER(package_key) IN (${placeholders})
                        AND COALESCE(is_transient_infra, 0) = 0
                        AND outcome_type IN ('BUILD_FAILED', 'TEST_FAILED', 'QUARANTINED')
                        AND (expires_at IS NULL OR expires_at >= ?)`;
        if (eco) {
          negSql += ` AND ecosystem = ?`;
          negParams.push(eco);
        }
        for (const r of db.prepare(negSql).all(...negParams)) {
          bump(r.pkg, r.attempted_version, `negative_memory:${r.outcome_type}`);
        }
      } catch {
        // non-fatal
      }

      const threshold = Math.max(1, Number(minFailures) || 2);
      return Array.from(counts.values())
        .filter((r) => r.failureCount >= threshold)
        .sort((a, b) => b.failureCount - a.failureCount)
        .slice(0, Math.max(1, Math.min(50, Number(limit) || 20)))
        .map((r) => ({
          packageKey: r.packageKey,
          failureCount: r.failureCount,
          versions: Array.from(r.versions),
          sources: Array.from(r.sources)
        }));
    },

    /**
     * Recalls strictly high-confidence, oracle-verified, ACTIVE executable companion-alignment recipes
     * (`confidence >= 0.90`, `successCount >= 3`, `consecutiveFailures === 0`, scope-isolated) for
     * proactive Pre-Pass-1 replay to eliminate predictable companion-skew Pass-1 failures!
     */
    recallHighConfidenceProactiveRecipes({
      ecosystem = null,
      packageKeys = [],
      orgUnit = 'default-org',
      applicationId = null,
      minConfidence = 0.90,
      minSuccesses = 3,
      maxRecipes = 3,
      nowMs = Date.now()
    } = {}) {
      const eco = ecosystem ? String(ecosystem).trim().toLowerCase() : null;
      const normTargets = Array.from(
        new Set((packageKeys || []).map((k) => String(k || '').trim().toLowerCase()).filter(Boolean))
      );
      if (normTargets.length === 0) return [];

      const nowStr = new Date(nowMs).toISOString();
      const placeholders = normTargets.map(() => '?').join(', ');
      const scopeSql = `(
        (scope = 'REPO' AND scope_key = ?)
        OR (scope = 'ORG_UNIT' AND scope_key = ?)
        OR (scope = 'GLOBAL_LIB' AND scope_key = 'global-foss')
      )`;
      const params = [
        Math.max(1, Number(minSuccesses) || 3),
        nowStr,
        String(applicationId || '__none__'),
        String(orgUnit || 'default-org'),
        ...normTargets
      ];
      let sql = `SELECT * FROM memory_strategies
                 WHERE status = 'ACTIVE'
                   AND consecutive_failures = 0
                   AND success_count >= ?
                   AND executable_recipe_json IS NOT NULL
                   AND (valid_until IS NULL OR valid_until >= ?)
                   AND ${scopeSql}
                   AND LOWER(package_key) IN (${placeholders})`;
      if (eco) {
        sql += ` AND ecosystem = ?`;
        params.push(eco);
      }
      sql += ` ORDER BY success_count DESC LIMIT 20`;

      const rows = db.prepare(sql).all(...params);
      const out = [];
      for (const row of rows) {
        const confidence = computeDecayedConfidence({
          alpha: row.alpha,
          beta: row.beta,
          lastVerifiedAt: row.last_verified_at,
          halfLifeDays: row.half_life_days,
          nowMs
        });
        if (confidence < Number(minConfidence || 0.90)) continue;
        const recipe = safeJsonParse(row.executable_recipe_json, null);
        if (!recipe || typeof recipe !== 'object' || !Array.isArray(recipe.changes) || recipe.changes.length === 0) continue;
        // Never proactively execute recipes carrying arbitrary source fileEdits — version alignments only!
        if (Array.isArray(recipe.fileEdits) && recipe.fileEdits.length > 0) continue;
        const validChanges = recipe.changes.filter(
          (c) => c && typeof c.packageKey === 'string' && c.packageKey.trim() && typeof c.targetVersion === 'string' && c.targetVersion.trim()
        );
        if (validChanges.length === 0 || validChanges.length > 5) continue;

        out.push({
          strategyId: row.strategy_id,
          ecosystem: row.ecosystem,
          packageKey: row.package_key,
          title: row.title,
          scope: row.scope,
          scopeKey: row.scope_key,
          successCount: row.success_count,
          failureCount: row.failure_count,
          confidence,
          executableRecipe: {
            action: recipe.action || 'ALIGN_COMPANION_OR_TRANSITIVE_MINOR',
            changes: validChanges
          }
        });
      }
      out.sort((a, b) => b.confidence - a.confidence || b.successCount - a.successCount);
      return out.slice(0, Math.max(1, Number(maxRecipes) || 3));
    },

    /**
     * Records one empirical pull/reward observation for the 0-token contextual bandit.
     */
    recordBanditOutcome({
      contextBucket,
      armType,
      armId,
      succeeded = true,
      tokens = 0,
      costUsd = 0,
      durationMs = 0
    } = {}) {
      if (!contextBucket || !armType || !armId) return null;
      const now = nowIso();
      const s = succeeded ? 1 : 0;
      const f = succeeded ? 0 : 1;
      db.prepare(
        `INSERT INTO memory_bandit_stats (
           context_bucket, arm_type, arm_id, pulls, successes, failures,
           alpha, beta, total_tokens, total_cost_usd, total_duration_ms, last_updated_at
         ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(context_bucket, arm_type, arm_id) DO UPDATE SET
           pulls = memory_bandit_stats.pulls + 1,
           successes = memory_bandit_stats.successes + excluded.successes,
           failures = memory_bandit_stats.failures + excluded.failures,
           alpha = memory_bandit_stats.alpha + excluded.successes,
           beta = memory_bandit_stats.beta + excluded.failures,
           total_tokens = memory_bandit_stats.total_tokens + excluded.total_tokens,
           total_cost_usd = memory_bandit_stats.total_cost_usd + excluded.total_cost_usd,
           total_duration_ms = memory_bandit_stats.total_duration_ms + excluded.total_duration_ms,
           last_updated_at = excluded.last_updated_at`
      ).run(
        String(contextBucket),
        String(armType).toUpperCase(),
        String(armId),
        s,
        f,
        1 + s,
        1 + f,
        Math.max(0, Math.round(Number(tokens) || 0)),
        Number((Number(costUsd) || 0).toFixed(6)),
        Math.max(0, Math.round(Number(durationMs) || 0)),
        now
      );
      return { recorded: true, contextBucket, armType, armId, succeeded: Boolean(succeeded) };
    },

    getBanditStats({ contextBucket, armType } = {}) {
      if (!contextBucket || !armType) return [];
      const rows = db
        .prepare(
          `SELECT * FROM memory_bandit_stats
           WHERE context_bucket = ? AND arm_type = ?
           ORDER BY pulls DESC, (CAST(alpha AS REAL) / NULLIF(alpha + beta, 0)) DESC`
        )
        .all(String(contextBucket), String(armType).toUpperCase());
      return rows.map((r) => ({
        contextBucket: r.context_bucket,
        armType: r.arm_type,
        armId: r.arm_id,
        pulls: r.pulls,
        successes: r.successes,
        failures: r.failures,
        winRate: r.pulls > 0 ? Number((r.successes / r.pulls).toFixed(4)) : 0,
        posteriorMean: Number((r.alpha / Math.max(1, r.alpha + r.beta)).toFixed(4)),
        avgTokens: r.pulls > 0 ? Math.round(r.total_tokens / r.pulls) : 0,
        avgCostUsd: r.pulls > 0 ? Number((r.total_cost_usd / r.pulls).toFixed(6)) : 0,
        avgDurationMs: r.pulls > 0 ? Math.round(r.total_duration_ms / r.pulls) : 0,
        lastUpdatedAt: r.last_updated_at
      }));
    },

    /**
     * 0-Token Conservative Empirical Ranking of candidate arms (e.g., OODA pivots or recovery stages)
     * maximizing `posteriorMean / log10(10 + avgDurationSec)` once empirical samples meet `minSamples`.
     */
    rankBanditArms({ contextBucket, armType, candidateArms = [], minSamples = 3 } = {}) {
      const stats = this.getBanditStats({ contextBucket, armType });
      const byArm = new Map(stats.map((s) => [s.armId, s]));
      const ranked = (candidateArms || []).map((armId, idx) => {
        const st = byArm.get(String(armId));
        if (!st || st.pulls < minSamples) {
          return { armId: String(armId), score: 0.5 - idx * 0.001, empirical: false, pulls: st?.pulls || 0, winRate: st?.winRate ?? null };
        }
        const costPenalty = Math.max(1, Math.log10(10 + st.avgDurationMs / 1000));
        const score = Number((st.posteriorMean / costPenalty).toFixed(4));
        return {
          armId: String(armId),
          score,
          empirical: true,
          pulls: st.pulls,
          winRate: st.winRate,
          posteriorMean: st.posteriorMean,
          avgDurationMs: st.avgDurationMs
        };
      });
      ranked.sort((a, b) => b.score - a.score);
      return ranked;
    },

    /**
     * Records live codemod execution outcome on `verified_codemods` and auto-quarantines breaking rules!
     */
    recordCodemodOutcome(ruleId, { succeeded = true, now = nowIso() } = {}) {
      if (!ruleId) return null;
      const row = db.prepare(`SELECT * FROM verified_codemods WHERE rule_id = ?`).get(String(ruleId));
      if (!row) return null;
      const nextHits = Number(row.hit_count || 0) + (succeeded ? 1 : 0);
      const nextFails = Number(row.failure_count || 0) + (succeeded ? 0 : 1);
      const nextConsecFails = succeeded ? 0 : Number(row.consecutive_failures || 0) + 1;
      const nextStatus = evaluateLifecycleStatus({
        successCount: nextHits,
        failureCount: nextFails,
        consecutiveFailures: nextConsecFails
      });
      db.prepare(
        `UPDATE verified_codemods
         SET hit_count = ?, failure_count = ?, consecutive_failures = ?,
             status = ?,
             last_verified_at = CASE WHEN ? = 1 THEN ? ELSE last_verified_at END,
             updated_at = ?
         WHERE rule_id = ?`
      ).run(nextHits, nextFails, nextConsecFails, nextStatus, succeeded ? 1 : 0, now, now, String(ruleId));
      return {
        ruleId: String(ruleId),
        hitCount: nextHits,
        failureCount: nextFails,
        consecutiveFailures: nextConsecFails,
        status: nextStatus,
        quarantined: nextStatus === STRATEGY_STATUS.QUARANTINED
      };
    },

    getMemoryStats() {
      const health = db.prepare(`SELECT * FROM v_memory_health_summary`).get() || {};
      const codemodRow = db
        .prepare(
          `SELECT
             COUNT(*) AS total,
             SUM(CASE WHEN COALESCE(status, 'ACTIVE') = 'ACTIVE' THEN 1 ELSE 0 END) AS active,
             SUM(CASE WHEN COALESCE(status, 'ACTIVE') = 'QUARANTINED' THEN 1 ELSE 0 END) AS quarantined,
             COALESCE(SUM(hit_count), 0) AS total_hits,
             COALESCE(SUM(COALESCE(failure_count, 0)), 0) AS total_failures
           FROM verified_codemods`
        )
        .get();
      return {
        totalTrajectories: health.total_trajectories || 0,
        verifiedTrajectories: health.verified_trajectories || 0,
        pendingConsolidation: health.pending_consolidation || 0,
        activeStrategies: health.active_strategies || 0,
        probationStrategies: health.probation_strategies || 0,
        quarantinedStrategies: health.quarantined_strategies || 0,
        trackedRepoProfiles: health.tracked_repo_profiles || 0,
        banditArmsTracked: health.bandit_arms_tracked || 0,
        totalBanditObservations: health.total_bandit_observations || 0,
        paretoRsiProposals: health.pareto_rsi_proposals || 0,
        codemods: {
          total: codemodRow?.total || 0,
          active: codemodRow?.active || 0,
          quarantined: codemodRow?.quarantined || 0,
          totalHits: codemodRow?.total_hits || 0,
          totalFailures: codemodRow?.total_failures || 0
        }
      };
    },

    /**
     * Records a sanitized runtime operational incident trajectory (hung process, output livelock,
     * imbalanced/starved queue, faulty handler / retry thrash / scheduler invariant fault, or Watchdog
     * intervention/auto-revert) into `memory_trajectories` AND updates `memory_bandit_stats` so both
     * Level-2 online memory recall and Level-3 GEPA RSI continuously learn operational self-healing!
     */
    recordRuntimeIncidentTrajectory({
      runId = null,
      snapshotDate = nowIso().slice(0, 10),
      applicationId = 'portfolio-runtime',
      orgUnit = 'default-org',
      ecosystem = 'portfolio',
      incidentType = 'RUNTIME_FAULT',
      signature = null,
      observedMetrics = {},
      mitigationAction = null,
      failedMitigations = [],
      recovered = false,
      durationMs = 0,
      detail = ''
    } = {}) {
      const cleanType = String(incidentType || 'RUNTIME_FAULT')
        .trim()
        .toUpperCase()
        .replace(/^RUNTIME_/, '')
        .replace(/[^A-Z0-9_]+/g, '_');
      const errorArchetype = `RUNTIME_${cleanType}`;
      const cleanEco = String(ecosystem || 'portfolio').trim().toLowerCase() || 'portfolio';
      const cleanSig = String(signature || cleanType).trim().slice(0, 96);
      const stepEntry = {
        pass: 1,
        action: mitigationAction || 'OBSERVE_ONLY',
        pivot: mitigationAction || null,
        succeeded: Boolean(recovered),
        deltaSummary: String(detail || `${errorArchetype}: ${mitigationAction || 'observed'}`).slice(0, 220),
        observedMetrics
      };
      const trajRes = this.recordTrajectory({
        runId,
        snapshotDate,
        applicationId: applicationId || 'portfolio-runtime',
        orgUnit: orgUnit || 'default-org',
        ecosystem: cleanEco,
        packageKey: null, // Operational runtime memory stays strictly ORG_UNIT scoped (never leaks infra topology to GLOBAL_LIB)
        errorArchetype,
        errorSignatureId: cleanSig,
        steps: [stepEntry],
        finalOutcome: recovered ? 'CLEARED' : 'FAILED',
        oracleProof: {
          oracleVerified: Boolean(recovered),
          buildVerified: Boolean(recovered),
          sealIntact: true,
          blastWithinBudget: true
        },
        winningAction: recovered && mitigationAction ? String(mitigationAction) : null,
        failedActions: Array.from(
          new Set([
            ...(Array.isArray(failedMitigations) ? failedMitigations.filter(Boolean).map(String) : []),
            ...(!recovered && mitigationAction ? [String(mitigationAction)] : [])
          ])
        ),
        totalTokens: 0,
        totalCostUsd: 0,
        durationMs: Math.max(0, Number(durationMs) || 0)
      });

      const banditBucket = `runtime::${cleanType}::${cleanEco}`;
      if (mitigationAction) {
        this.recordBanditOutcome({
          contextBucket: banditBucket,
          armType: 'RUNTIME_MITIGATION',
          armId: String(mitigationAction),
          succeeded: Boolean(recovered),
          tokens: 0,
          costUsd: 0,
          durationMs: Math.max(0, Number(durationMs) || 0)
        });
      }
      return {
        ...trajRes,
        errorArchetype,
        banditBucket
      };
    },

    /**
     * Recalls empirically learned runtime mitigation priors (0-token Bandit posteriors + Contrastive
     * Runtime Strategy Cards `DO`/`AVOID`) for a given runtime anomaly class (`HUNG_PROCESS`,
     * `QUEUE_IMBALANCE`, `FAULTY_HANDLING`, etc.) so the Watchdog prefers proven fixes and avoids
     * previously auto-reverted or quarantined mitigations!
     */
    recallRuntimeMitigationPrior({
      incidentType = 'RUNTIME_FAULT',
      ecosystem = 'portfolio',
      orgUnit = 'default-org',
      candidateArms = []
    } = {}) {
      const cleanType = String(incidentType || 'RUNTIME_FAULT')
        .trim()
        .toUpperCase()
        .replace(/^RUNTIME_/, '')
        .replace(/[^A-Z0-9_]+/g, '_');
      const errorArchetype = `RUNTIME_${cleanType}`;
      const cleanEco = String(ecosystem || 'portfolio').trim().toLowerCase() || 'portfolio';
      const banditBucket = `runtime::${cleanType}::${cleanEco}`;
      const rankedArms =
        Array.isArray(candidateArms) && candidateArms.length > 0
          ? this.rankBanditArms({
              contextBucket: banditBucket,
              armType: 'RUNTIME_MITIGATION',
              candidateArms,
              minSamples: 2
            })
          : [];

      const strategies = db
        .prepare(
          `SELECT * FROM memory_strategies
           WHERE error_archetype = ?
             AND scope = 'ORG_UNIT'
             AND scope_key = ?
             AND (ecosystem = ? OR ecosystem = 'portfolio')
           ORDER BY
             CASE status WHEN 'ACTIVE' THEN 0 WHEN 'PROBATION' THEN 1 ELSE 2 END,
             success_count DESC
           LIMIT 6`
        )
        .all(errorArchetype, orgUnit || 'default-org', cleanEco);

      const recommendedCards = [];
      const avoidActions = new Set();
      for (const s of strategies) {
        const recipe = safeJsonParse(s.executable_recipe_json, null);
        if (s.status === STRATEGY_STATUS.QUARANTINED) {
          if (recipe?.action) avoidActions.add(String(recipe.action));
          continue;
        }
        const conf = computeDecayedConfidence({
          alpha: s.alpha,
          beta: s.beta,
          lastVerifiedAt: s.last_verified_at,
          halfLifeDays: s.half_life_days
        });
        recommendedCards.push({
          strategyId: s.strategy_id,
          title: s.title,
          winningPattern: s.winning_pattern_text,
          antiPatternWarning: s.anti_pattern_warning_text,
          action: recipe?.action || null,
          confidence: conf,
          status: s.status
        });
        // Extract explicit failed decoy arms from anti-pattern text
        const m = String(s.anti_pattern_warning_text || '').match(/\[([^\]]+)\]/);
        if (m) {
          for (const part of m[1].split(',').map((x) => x.trim()).filter(Boolean)) {
            avoidActions.add(part);
          }
        }
      }

      // Also avoid bandit arms with empirical failure rate >= 75% over >= 3 observations
      for (const arm of rankedArms) {
        if (arm.empirical && arm.pulls >= 3 && arm.winRate <= 0.25) {
          avoidActions.add(arm.armId);
        }
      }

      const bestArm = rankedArms.find((a) => !avoidActions.has(a.armId)) || rankedArms[0] || null;
      return {
        incidentType: cleanType,
        errorArchetype,
        banditBucket,
        recommendedArm: bestArm?.armId || recommendedCards[0]?.action || null,
        rankedArms,
        recommendedCards,
        avoidActions: Array.from(avoidActions)
      };
    },

    /**
     * Summarizes recorded runtime operational incident trajectories (hung processes, queue imbalances,
     * faulty handling) for Level-3 RSI calibration, Watchdog telemetry, and Executive Dashboards.
     */
    getRuntimeIncidentSummary({ limit = 500 } = {}) {
      const rows = db
        .prepare(
          `SELECT error_archetype, ecosystem, final_outcome, oracle_verified, winning_action, failed_actions_json, duration_ms, created_at
           FROM memory_trajectories
           WHERE error_archetype LIKE 'RUNTIME_%'
           ORDER BY created_at DESC
           LIMIT ?`
        )
        .all(Math.max(1, Math.min(2000, Number(limit) || 500)));

      const byType = {};
      let total = 0;
      let recovered = 0;
      for (const r of rows) {
        total += 1;
        const ok = r.final_outcome === 'CLEARED' && Number(r.oracle_verified) === 1;
        if (ok) recovered += 1;
        const t = r.error_archetype || 'RUNTIME_UNKNOWN';
        if (!byType[t]) byType[t] = { total: 0, recovered: 0, failed: 0, winningActions: {}, failedActions: {} };
        byType[t].total += 1;
        if (ok) byType[t].recovered += 1;
        else byType[t].failed += 1;
        if (r.winning_action) {
          byType[t].winningActions[r.winning_action] = (byType[t].winningActions[r.winning_action] || 0) + 1;
        }
        for (const fa of safeJsonParse(r.failed_actions_json, []) || []) {
          byType[t].failedActions[fa] = (byType[t].failedActions[fa] || 0) + 1;
        }
      }
      return {
        totalIncidents: total,
        recoveredIncidents: recovered,
        failedIncidents: total - recovered,
        recoveryRate: total > 0 ? Number((recovered / total).toFixed(4)) : 1,
        byType
      };
    },

    /**
     * Records a toolchain/runtime mismatch trajectory (e.g., JDK 17 vs JDK 21, Node 16/18/20/22,
     * Python 3.10 vs 3.12, .NET, Go, Rust) into `memory_trajectories`, `memory_bandit_stats`
     * (`armType: 'TOOLCHAIN_RUNTIME'`), `negative_repair_memory` (for failed runtimes), and
     * `memory_repo_profiles` (Repo DNA `learnedRuntime` on win) so BOTH this repo and sibling
     * repos sharing the same Parent BOM / org stack / mismatch signature learn automatically via RSI!
     */
    recordToolchainMismatchTrajectory({
      runId = null,
      snapshotDate = nowIso().slice(0, 10),
      applicationId = 'unknown-app',
      orgUnit = 'default-org',
      ecosystem = 'unknown',
      runtimeKind = 'jdk',
      parentBomFamily = null,
      mismatchSignature = 'toolchain-mismatch',
      failedVersions = [],
      winningVersion = null,
      recovered = false,
      durationMs = 0,
      detail = ''
    } = {}) {
      const cleanEco = String(ecosystem || 'unknown').trim().toLowerCase() || 'unknown';
      const cleanKind = String(runtimeKind || 'jdk').trim().toLowerCase() || 'jdk';
      const cleanSig = String(mismatchSignature || `${cleanKind}:mismatch`).trim().slice(0, 96);
      const cleanParent = parentBomFamily ? String(parentBomFamily).trim().slice(0, 120) : null;
      const cleanFailed = Array.from(
        new Set((Array.isArray(failedVersions) ? failedVersions : []).map((v) => String(v || '').trim()).filter(Boolean))
      );
      const cleanWin = winningVersion != null && String(winningVersion).trim() ? String(winningVersion).trim() : null;

      const steps = [];
      let passIdx = 1;
      for (const fv of cleanFailed) {
        steps.push({
          pass: passIdx++,
          action: `SWITCH_RUNTIME:${cleanKind}@${fv}`,
          pivot: 'PIVOT_SWITCH_BUILD_RUNTIME',
          succeeded: false,
          deltaSummary: `Toolchain mismatch persisted under ${cleanKind}@${fv} (${cleanSig}).`
        });
      }
      if (cleanWin) {
        steps.push({
          pass: passIdx++,
          action: `SWITCH_RUNTIME:${cleanKind}@${cleanWin}`,
          pivot: 'PIVOT_SWITCH_BUILD_RUNTIME',
          succeeded: Boolean(recovered),
          deltaSummary: String(detail || `Switched ${cleanKind} to ${cleanWin} (${recovered ? 'BUILD_PASSED' : 'FAILED'})`).slice(0, 220)
        });
      }

      const trajRes = this.recordTrajectory({
        runId,
        snapshotDate,
        applicationId: applicationId || 'unknown-app',
        orgUnit: orgUnit || 'default-org',
        ecosystem: cleanEco,
        packageKey: null,
        runtimeGen: cleanWin ? `${cleanKind}@${cleanWin}` : cleanFailed[0] ? `${cleanKind}@${cleanFailed[0]}` : null,
        parentBomFamily: cleanParent,
        errorArchetype: 'RUNTIME_TOOLCHAIN_MISMATCH',
        errorSignatureId: cleanSig,
        steps,
        finalOutcome: recovered ? 'CLEARED' : 'FAILED',
        oracleProof: {
          oracleVerified: Boolean(recovered),
          buildVerified: Boolean(recovered),
          sealIntact: true,
          blastWithinBudget: true
        },
        winningAction: recovered && cleanWin ? `SWITCH_RUNTIME:${cleanKind}@${cleanWin}` : null,
        failedActions: cleanFailed.map((v) => `SWITCH_RUNTIME:${cleanKind}@${v}`),
        durationMs
      });

      const sigBucket = `toolchain|${cleanEco}|${cleanSig}`;
      const cohortKey = cleanParent || orgUnit || 'default-org';
      const cohortBucket = `toolchain-cohort|${cleanEco}|${cohortKey}`;

      for (const fv of cleanFailed) {
        const armId = `${cleanKind}@${fv}`;
        this.recordBanditOutcome({ contextBucket: sigBucket, armType: 'TOOLCHAIN_RUNTIME', armId, succeeded: false, durationMs });
        this.recordBanditOutcome({ contextBucket: cohortBucket, armType: 'TOOLCHAIN_RUNTIME', armId, succeeded: false, durationMs });
        try {
          const expiresAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
          db.prepare(
            `INSERT INTO negative_repair_memory (
               snapshot_date, application_id, org_unit, ecosystem, error_signature_id,
               package_key, attempted_version, attempted_action, rejection_reason,
               outcome_type, is_transient_infra, expires_at, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'TOOLCHAIN_MISMATCH', 0, ?, ?)`
          ).run(
            snapshotDate,
            applicationId || 'unknown-app',
            orgUnit || 'default-org',
            cleanEco,
            cleanSig,
            `runtime:${cleanKind}`,
            fv,
            'PIVOT_SWITCH_BUILD_RUNTIME',
            `Toolchain mismatch (${cleanSig}) failed under ${cleanKind}@${fv}`,
            expiresAt,
            nowIso()
          );
        } catch {
          // non-fatal on minimal schema
        }
      }

      if (cleanWin) {
        const winArm = `${cleanKind}@${cleanWin}`;
        this.recordBanditOutcome({ contextBucket: sigBucket, armType: 'TOOLCHAIN_RUNTIME', armId: winArm, succeeded: Boolean(recovered), durationMs });
        this.recordBanditOutcome({ contextBucket: cohortBucket, armType: 'TOOLCHAIN_RUNTIME', armId: winArm, succeeded: Boolean(recovered), durationMs });
        if (recovered && applicationId && applicationId !== 'unknown-app') {
          this.updateRepoProfile(applicationId, {
            orgUnit: orgUnit || 'default-org',
            ecosystem: cleanEco,
            learnedRuntime: { runtimeKind: cleanKind, version: cleanWin },
            knownParentBomKey: cleanParent,
            buildDurationMs: durationMs > 0 ? durationMs : null,
            buildPassed: true
          });
        }
      }

      return {
        recorded: Boolean(trajRes?.saved || trajRes?.recorded),
        trajectoryId: trajRes?.trajectoryId || null,
        sigBucket,
        cohortBucket,
        winningArm: cleanWin ? `${cleanKind}@${cleanWin}` : null,
        failedArms: cleanFailed.map((v) => `${cleanKind}@${v}`)
      };
    },

    /**
     * Recalls the highest-effectiveness learned build runtime (0 LLM tokens) from:
     *   1. Exact repo Repo DNA (`memory_repo_profiles.learnedRuntime`)
     *   2. Empirical Bandit posteriors (`TOOLCHAIN_RUNTIME`) on exact mismatch signature & parent/org cohort
     *   3. Sibling Repo DNA sharing the same `known_parent_bom_key` + `ecosystem`
     *   4. Level-3 Autonomous RSI Overlay (`evals/rsi-overlays/strategy-priors.json`)
     * Also returns `avoidVersions` from `negative_repair_memory` + chronically failing bandit arms so
     * a known-incompatible JDK/Node/Python runtime is NEVER repeated!
     */
    recallToolchainRuntimePrior({
      ecosystem = 'unknown',
      runtimeKind = 'jdk',
      parentBomFamily = null,
      mismatchSignature = null,
      orgUnit = 'default-org',
      applicationId = null,
      installedVersions = [],
      overlayDir = null,
      nowMs = Date.now()
    } = {}) {
      const cleanEco = String(ecosystem || 'unknown').trim().toLowerCase() || 'unknown';
      const cleanKind = String(runtimeKind || 'jdk').trim().toLowerCase() || 'jdk';
      const cleanSig = mismatchSignature ? String(mismatchSignature).trim() : null;
      const cleanParent = parentBomFamily ? String(parentBomFamily).trim() : null;
      const nowStr = new Date(nowMs).toISOString();
      const installedSet =
        Array.isArray(installedVersions) && installedVersions.length > 0
          ? new Set(installedVersions.map((v) => String(v).trim()))
          : null;

      const parseArmVersion = (armId) => {
        const m = String(armId || '').match(new RegExp(`^${cleanKind}@(.+)$`, 'i'));
        return m ? m[1].trim() : null;
      };

      const avoidSet = new Set();
      // 1. Negative repair memory for this repo / signature on `runtime:<kind>`
      try {
        const negRows = db
          .prepare(
            `SELECT application_id, error_signature_id, attempted_version
             FROM negative_repair_memory
             WHERE LOWER(package_key) = ?
               AND LOWER(ecosystem) = ?
               AND COALESCE(is_transient_infra, 0) = 0
               AND (expires_at IS NULL OR expires_at > ?)
             ORDER BY created_at DESC
             LIMIT 100`
          )
          .all(`runtime:${cleanKind}`, cleanEco, nowStr);
        for (const r of negRows) {
          const sameApp = Boolean(applicationId && r.application_id === applicationId);
          const sameSig = Boolean(cleanSig && r.error_signature_id === cleanSig);
          if ((sameApp || sameSig) && r.attempted_version) {
            avoidSet.add(String(r.attempted_version).trim());
          }
        }
      } catch {
        // non-fatal
      }

      const candidates = []; // { version, score, source, pulls, winRate }
      const pushCand = (version, score, source, pulls = 1, winRate = 1.0) => {
        const v = String(version || '').trim();
        if (!v || avoidSet.has(v)) return;
        if (installedSet && !installedSet.has(v)) return;
        const existing = candidates.find((c) => c.version === v);
        if (existing) {
          if (score > existing.score) {
            existing.score = score;
            existing.source = source;
            existing.pulls = pulls;
            existing.winRate = winRate;
          }
        } else {
          candidates.push({ version: v, score, source, pulls, winRate });
        }
      };

      // 2. Exact Repo DNA (`memory_repo_profiles`)
      if (applicationId && typeof this.getRepoProfile === 'function') {
        const dna = this.getRepoProfile(applicationId);
        if (dna?.learnedRuntime?.runtimeKind === cleanKind && dna?.learnedRuntime?.version) {
          pushCand(dna.learnedRuntime.version, 1.35, 'REPO_DNA', Math.max(1, dna.greenRuns || 1), 1.0);
        }
      }

      // 3. Empirical Bandit posteriors (signature bucket first, then parent-BOM / org cohort bucket)
      const buckets = [
        ...(cleanSig ? [{ bucket: `toolchain|${cleanEco}|${cleanSig}`, weight: 1.25, source: 'RSI_BANDIT_SIGNATURE' }] : []),
        ...(cleanParent ? [{ bucket: `toolchain-cohort|${cleanEco}|${cleanParent}`, weight: 1.15, source: 'RSI_BANDIT_PARENT_COHORT' }] : []),
        { bucket: `toolchain-cohort|${cleanEco}|${orgUnit || 'default-org'}`, weight: 1.0, source: 'RSI_BANDIT_ORG_COHORT' }
      ];
      for (const b of buckets) {
        const stats = this.getBanditStats({ contextBucket: b.bucket, armType: 'TOOLCHAIN_RUNTIME' });
        for (const st of stats) {
          const ver = parseArmVersion(st.armId);
          if (!ver) continue;
          if (st.pulls >= 2 && st.winRate <= 0.25 && b.source !== 'RSI_BANDIT_ORG_COHORT') {
            avoidSet.add(ver);
            continue;
          }
          if (st.successes >= 1 && st.winRate >= 0.5) {
            pushCand(ver, Number((b.weight * st.posteriorMean).toFixed(4)), b.source, st.pulls, st.winRate);
          }
        }
      }

      // 4. Sibling Repo DNA sharing the exact same Parent BOM family + ecosystem
      if (cleanParent) {
        try {
          const sibRows = db
            .prepare(
              `SELECT learned_runtime_json, green_runs
               FROM memory_repo_profiles
               WHERE LOWER(ecosystem) = ?
                 AND known_parent_bom_key = ?
                 AND learned_runtime_json IS NOT NULL
               ORDER BY green_runs DESC, updated_at DESC
               LIMIT 25`
            )
            .all(cleanEco, cleanParent);
          const votes = new Map();
          for (const sr of sibRows) {
            const rt = safeJsonParse(sr.learned_runtime_json, null);
            if (rt?.runtimeKind === cleanKind && rt?.version) {
              const v = String(rt.version).trim();
              votes.set(v, (votes.get(v) || 0) + Math.max(1, Number(sr.green_runs) || 1));
            }
          }
          for (const [ver, count] of votes.entries()) {
            pushCand(ver, Number((1.05 + Math.min(0.15, count * 0.03)).toFixed(4)), 'SIBLING_PARENT_DNA', count, 1.0);
          }
        } catch {
          // non-fatal
        }
      }

      // 5. Level-3 Autonomous RSI Overlay (`evals/rsi-overlays/strategy-priors.json`)
      try {
        const overlayPriors = loadRsiStrategyPriorsOverlay({ armType: 'TOOLCHAIN_RUNTIME', overlayDir }) || [];
        for (const b of buckets) {
          for (const op of overlayPriors) {
            if (op.contextBucket !== b.bucket) continue;
            const ver = parseArmVersion(op.armId);
            if (!ver) continue;
            if (op.pulls >= 2 && op.winRate <= 0.25 && b.source !== 'RSI_BANDIT_ORG_COHORT') {
              avoidSet.add(ver);
              continue;
            }
            if (op.winRate >= 0.5) {
              pushCand(ver, Number((b.weight * 0.9 * op.winRate).toFixed(4)), 'RSI_L3_OVERLAY_PRIOR', op.pulls, op.winRate);
            }
          }
        }
      } catch {
        // non-fatal
      }

      // Prune any version added to avoidSet by lower-level checks
      const ranked = candidates
        .filter((c) => !avoidSet.has(c.version))
        .sort((a, b) => b.score - a.score || b.pulls - a.pulls);
      const best = ranked[0] || null;
      return {
        recommendedVersion: best?.version || null,
        source: best?.source || null,
        confidence: best ? Number(Math.min(1, best.winRate).toFixed(4)) : 0,
        avoidVersions: Array.from(avoidSet),
        rankedVersions: ranked,
        rationale: best
          ? `RSI toolchain prior recommends ${cleanKind}@${best.version} (${best.source}, winRate=${Math.round(best.winRate * 100)}%, avoids=[${Array.from(avoidSet).join(', ')}]).`
          : `No prior winning ${cleanKind} version yet (avoids=[${Array.from(avoidSet).join(', ')}]).`
      };
    },

    /**
     * Builds a hard deterministic `NEVER_REPEAT` blocklist of versions, actions, pivots, and codemods
     * that have ALREADY FAILED (from `negative_repair_memory`, failed `memory_trajectories`,
     * `QUARANTINED` strategies/codemods, and prior passes in the active session) so neither deterministic
     * stages nor the LLM can EVER repeat a known failure!
     */
    buildAntiRepeatFailureBlocklist({
      ecosystem = null,
      packageKey = null,
      packageKeys = [],
      errorSignatureId = null,
      orgUnit = 'default-org',
      priorPasses = [],
      currentFailedActions = [],
      nowMs = Date.now()
    } = {}) {
      const blockedVersionPairs = new Set(); // "pkg@ver" (lowercased)
      const blockedActions = new Set();
      const blockedPivots = new Set();
      const blockedCodemods = new Set();
      const reasons = {};
      const nowStr = new Date(nowMs).toISOString();
      const cleanEco = ecosystem ? String(ecosystem).toLowerCase() : null;
      const pkgList = Array.from(
        new Set([packageKey, ...(Array.isArray(packageKeys) ? packageKeys : [])].filter(Boolean).map((p) => String(p).trim().toLowerCase()))
      );

      // 1. Non-expired, non-transient-infra negative repair memory rows
      try {
        const negRows = db
          .prepare(
            `SELECT ecosystem, package_key, attempted_version, attempted_action, error_signature_id, outcome_type, rejection_reason
             FROM negative_repair_memory
             WHERE COALESCE(is_transient_infra, 0) = 0
               AND (expires_at IS NULL OR expires_at > ?)
               AND (? IS NULL OR LOWER(ecosystem) = ?)
             ORDER BY created_at DESC
             LIMIT 300`
          )
          .all(nowStr, cleanEco, cleanEco);
        for (const r of negRows) {
          const rPkg = String(r.package_key || '').trim().toLowerCase();
          const rSig = String(r.error_signature_id || '').trim();
          const pkgMatches = pkgList.length === 0 || (rPkg && pkgList.includes(rPkg));
          const sigMatches = Boolean(errorSignatureId && rSig && rSig === String(errorSignatureId));
          if (!pkgMatches && !sigMatches) continue;
          const reason = `${r.outcome_type || 'FAILED'}: ${String(r.rejection_reason || 'prior failed attempt').slice(0, 140)}`;
          if (rPkg && r.attempted_version) {
            const pair = `${rPkg}@${String(r.attempted_version).trim()}`;
            blockedVersionPairs.add(pair);
            reasons[pair] = reason;
          } else if (r.attempted_action && (sigMatches || pkgMatches)) {
            const act = String(r.attempted_action).trim();
            blockedActions.add(act);
            if (act.startsWith('PIVOT_')) blockedPivots.add(act);
            reasons[act] = reason;
          }
        }
      } catch {
        // non-fatal if table absent on legacy DB
      }

      // 2. QUARANTINED strategies (`memory_strategies`) & failed trajectory decoys
      try {
        const qStrats = db
          .prepare(
            `SELECT strategy_id, package_key, error_signature_id, executable_recipe_json, anti_pattern_warning_text
             FROM memory_strategies
             WHERE status = 'QUARANTINED'
               AND (scope = 'GLOBAL_LIB' OR scope_key = ?)
               AND (? IS NULL OR LOWER(ecosystem) = ?)
             LIMIT 100`
          )
          .all(orgUnit || 'default-org', cleanEco, cleanEco);
        for (const s of qStrats) {
          const sPkg = String(s.package_key || '').trim().toLowerCase();
          const sigMatches = Boolean(errorSignatureId && s.error_signature_id === errorSignatureId);
          if (pkgList.length > 0 && sPkg && !pkgList.includes(sPkg) && !sigMatches) continue;
          const recipe = safeJsonParse(s.executable_recipe_json, null);
          const qChanges = Array.isArray(recipe?.changes) ? recipe.changes : [];
          if (qChanges.length > 0) {
            for (const ch of qChanges) {
              if (ch?.packageKey && ch?.targetVersion) {
                const pair = `${String(ch.packageKey).toLowerCase()}@${String(ch.targetVersion).trim()}`;
                blockedVersionPairs.add(pair);
                reasons[pair] = `QUARANTINED strategy ${s.strategy_id}`;
              }
            }
          } else if (recipe?.action) {
            blockedActions.add(String(recipe.action));
            if (String(recipe.action).startsWith('PIVOT_')) blockedPivots.add(String(recipe.action));
            reasons[String(recipe.action)] = `QUARANTINED strategy ${s.strategy_id}`;
          }
        }
      } catch {
        // non-fatal
      }

      // 3. QUARANTINED codemods (`verified_codemods`)
      try {
        const qMods = db
          .prepare(`SELECT rule_id, package_key FROM verified_codemods WHERE status = 'QUARANTINED' LIMIT 100`)
          .all();
        for (const m of qMods) {
          const mPkg = String(m.package_key || '').trim().toLowerCase();
          if (pkgList.length === 0 || !mPkg || pkgList.includes(mPkg)) {
            blockedCodemods.add(String(m.rule_id));
            reasons[String(m.rule_id)] = 'QUARANTINED codemod';
          }
        }
      } catch {
        // non-fatal
      }

      // 4. Current-session failed passes & explicit failed actions
      for (const p of Array.isArray(priorPasses) ? priorPasses : []) {
        if (!p || (!p.reverted && p.buildPassed)) continue;
        const pAction = p.pivotDirective || p.actionTaken || null;
        if (pAction && (!errorSignatureId || !p.errorSignatureId || p.errorSignatureId === errorSignatureId)) {
          blockedActions.add(String(pAction));
          if (String(pAction).startsWith('PIVOT_')) blockedPivots.add(String(pAction));
          reasons[String(pAction)] = `Already failed in current session (Pass #${p.passNumber || '?'})`;
        }
      }
      for (const fa of Array.isArray(currentFailedActions) ? currentFailedActions : []) {
        if (!fa) continue;
        blockedActions.add(String(fa));
        if (String(fa).startsWith('PIVOT_')) blockedPivots.add(String(fa));
        reasons[String(fa)] = 'Failed in active session';
      }

      return {
        blockedVersionPairs: Array.from(blockedVersionPairs),
        blockedActions: Array.from(blockedActions),
        blockedPivots: Array.from(blockedPivots),
        blockedCodemods: Array.from(blockedCodemods),
        reasons,
        totalBlocked:
          blockedVersionPairs.size + blockedActions.size + blockedCodemods.size
      };
    },

    /**
     * "Shoot Straight With the Most Effective Trajectory" Resolver (0 LLM tokens):
     * Deterministically combines:
     *   1. `buildAntiRepeatFailureBlocklist()` (hard NEVER-REPEAT filter)
     *   2. Best `ACTIVE` oracle-verified Strategy Card (`memory_strategies` ranked by confidence * speed)
     *   3. Verified `ACTIVE` codemods (`verified_codemods`) & proactive companion recipes
     *   4. Empirical Bandit #1 arm (`memory_bandit_stats`, excluding blocked & <=25% failing arms)
     *   5. Repo DNA (`learnedRuntime`, `preferredBuildFlags`, `learnedSandboxTestFilter`)
     * Returns a direct executable fast-path so the harness jumps straight to the winning trajectory on Pass 1!
     */
    resolveOptimalTrajectoryFastPath({
      ecosystem = 'unknown',
      packageKey = null,
      packageKeys = [],
      fromMajor = null,
      toMajor = null,
      errorArchetype = null,
      errorSignatureId = null,
      orgUnit = 'default-org',
      applicationId = null,
      candidateArms = [],
      priorPasses = [],
      currentFailedActions = [],
      minConfidence = 0.72,
      nowMs = Date.now()
    } = {}) {
      const cleanEco = String(ecosystem || 'unknown').toLowerCase();
      const allPkgs = Array.from(new Set([packageKey, ...(Array.isArray(packageKeys) ? packageKeys : [])].filter(Boolean)));
      const antiRepeatBlocklist = this.buildAntiRepeatFailureBlocklist({
        ecosystem: cleanEco,
        packageKey,
        packageKeys: allPkgs,
        errorSignatureId,
        orgUnit,
        priorPasses,
        currentFailedActions,
        nowMs
      });
      const blockedActionsSet = new Set(antiRepeatBlocklist.blockedActions);
      const blockedPairsSet = new Set(antiRepeatBlocklist.blockedVersionPairs);
      const blockedCodemodsSet = new Set(antiRepeatBlocklist.blockedCodemods);

      // 1. Recall ACTIVE oracle-verified strategies & filter out ANY blocked/anti-repeat actions or versions
      const stratRows = db
        .prepare(
          `SELECT * FROM memory_strategies
           WHERE status = 'ACTIVE'
             AND consecutive_failures = 0
             AND (scope = 'GLOBAL_LIB' OR scope_key = ?)
             AND (LOWER(ecosystem) = ? OR LOWER(ecosystem) = 'portfolio')
             AND (valid_until IS NULL OR valid_until > ?)
           ORDER BY success_count DESC, updated_at DESC
           LIMIT 30`
        )
        .all(orgUnit || 'default-org', cleanEco, new Date(nowMs).toISOString());

      const pkgLowerSet = new Set(allPkgs.map((p) => String(p).toLowerCase()));
      const scoredStrategies = [];
      for (const s of stratRows) {
        const sPkg = String(s.package_key || '').toLowerCase();
        const pkgMatch = pkgLowerSet.size === 0 || (sPkg && pkgLowerSet.has(sPkg));
        const sigMatch = Boolean(errorSignatureId && s.error_signature_id === errorSignatureId);
        const archMatch = Boolean(errorArchetype && s.error_archetype === errorArchetype);
        if (!pkgMatch && !sigMatch && !archMatch) continue;

        const recipe = safeJsonParse(s.executable_recipe_json, null);
        const recChanges = Array.isArray(recipe?.changes) ? recipe.changes : [];
        if (recChanges.length === 0 && recipe?.action && blockedActionsSet.has(String(recipe.action))) continue;
        const hasBlockedVer = recChanges.some(
          (ch) => ch?.packageKey && ch?.targetVersion && blockedPairsSet.has(`${String(ch.packageKey).toLowerCase()}@${String(ch.targetVersion).trim()}`)
        );
        if (hasBlockedVer) continue;

        const conf = computeDecayedConfidence({
          alpha: s.alpha,
          beta: s.beta,
          lastVerifiedAt: s.last_verified_at,
          halfLifeDays: s.half_life_days,
          nowMs
        });
        if (conf < minConfidence) continue;
        const matchBonus = (sigMatch ? 0.3 : 0) + (pkgMatch ? 0.2 : 0) + (archMatch ? 0.1 : 0);
        scoredStrategies.push({
          strategyId: s.strategy_id,
          title: s.title,
          packageKey: s.package_key,
          errorArchetype: s.error_archetype,
          winningPattern: s.winning_pattern_text,
          antiPatternWarning: s.anti_pattern_warning_text,
          executableRecipe: recipe,
          confidence: conf,
          successCount: s.success_count,
          score: Number((conf + matchBonus).toFixed(4))
        });
      }
      scoredStrategies.sort((a, b) => b.score - a.score);

      // 2. Active verified codemods matching target package (excluding quarantined)
      let bestCodemod = null;
      if (allPkgs.length > 0) {
        try {
          const cmRows = db
            .prepare(
              `SELECT * FROM verified_codemods
               WHERE COALESCE(status, 'ACTIVE') = 'ACTIVE'
                 AND COALESCE(consecutive_failures, 0) = 0
                 AND LOWER(ecosystem) = ?
               ORDER BY hit_count DESC, updated_at DESC
               LIMIT 20`
            )
            .all(cleanEco);
          for (const cm of cmRows) {
            if (blockedCodemodsSet.has(String(cm.rule_id))) continue;
            if (!pkgLowerSet.has(String(cm.package_key || '').toLowerCase())) continue;
            if (fromMajor != null && cm.from_major != null && Number(cm.from_major) !== Number(fromMajor)) continue;
            if (toMajor != null && cm.to_major != null && Number(cm.to_major) !== Number(toMajor)) continue;
            bestCodemod = {
              ruleId: cm.rule_id,
              packageKey: cm.package_key,
              fromMajor: cm.from_major,
              toMajor: cm.to_major,
              hitCount: cm.hit_count || 0
            };
            break;
          }
        } catch {
          // non-fatal
        }
      }

      // 3. Empirical Bandit arm ranking strictly excluding blocked & failing (<= 25%) arms
      const bucket = `${cleanEco}|${String(errorArchetype || 'ANY').toUpperCase()}`;
      const rawRanked =
        Array.isArray(candidateArms) && candidateArms.length > 0
          ? this.rankBanditArms({ contextBucket: bucket, armType: 'OODA_PIVOT', candidateArms, minSamples: 2 })
          : [];
      const rankedArms = rawRanked.filter(
        (a) => !blockedActionsSet.has(a.armId) && !(a.empirical && a.pulls >= 3 && a.winRate <= 0.25)
      );

      // 4. Repo DNA profile
      const repoDna = applicationId && typeof this.getRepoProfile === 'function' ? this.getRepoProfile(applicationId) : null;

      const bestStrategy = scoredStrategies[0] || null;
      const bestAction = bestStrategy?.executableRecipe?.action || rankedArms[0]?.armId || null;
      const shootStraight = Boolean(bestStrategy || bestCodemod || (rankedArms[0]?.empirical && rankedArms[0]?.winRate >= 0.75));

      return {
        shootStraight,
        bestStrategy,
        bestAction,
        bestCodemod,
        proactiveRecipes: scoredStrategies.filter((s) => Array.isArray(s.executableRecipe?.changes) && s.executableRecipe.changes.length > 0).slice(0, 3),
        repoDna,
        rankedArms,
        antiRepeatBlocklist,
        rationale: shootStraight
          ? `Direct optimal trajectory resolved at 0 tokens: ${bestStrategy ? `strategy=${bestStrategy.strategyId} (conf=${bestStrategy.confidence})` : bestCodemod ? `codemod=${bestCodemod.ruleId}` : `bandit=${rankedArms[0]?.armId}`}; hard-blocking ${antiRepeatBlocklist.totalBlocked} prior failure(s).`
          : `No verified direct fast-path yet; enforcing ${antiRepeatBlocklist.totalBlocked} hard anti-repeat failure guard(s).`
      };
    },

    getStrategyLeaderboard({ limit = 20, scope = null, status = null } = {}) {
      const clauses = [];
      const params = [];
      if (scope) {
        clauses.push('scope = ?');
        params.push(String(scope).toUpperCase());
      }
      if (status) {
        clauses.push('status = ?');
        params.push(String(status).toUpperCase());
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      const rows = db
        .prepare(`SELECT * FROM v_memory_strategy_leaderboard ${where} LIMIT ?`)
        .all(...params, Math.max(1, Math.min(200, Number(limit) || 20)));
      const nowMs = Date.now();
      return rows.map((r) => ({
        strategyId: r.strategy_id,
        ecosystem: r.ecosystem,
        packageKey: r.package_key,
        errorArchetype: r.error_archetype,
        scope: r.scope,
        scopeKey: r.scope_key,
        title: r.title,
        status: r.status,
        successCount: r.success_count,
        failureCount: r.failure_count,
        consecutiveFailures: r.consecutive_failures,
        rawConfidence: r.raw_confidence,
        decayedConfidence: computeDecayedConfidence({
          alpha: 1 + Number(r.success_count || 0),
          beta: 1 + Number(r.failure_count || 0),
          lastVerifiedAt: r.last_verified_at,
          halfLifeDays: r.half_life_days,
          nowMs
        }),
        lastVerifiedAt: r.last_verified_at
      }));
    }
  };
}
