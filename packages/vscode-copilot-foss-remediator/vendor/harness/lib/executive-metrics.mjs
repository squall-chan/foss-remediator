import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

export const EFFORT_TIERS = Object.freeze({
  EASY_AUTO_PR_VERIFIED: 'EASY_AUTO_PR_VERIFIED',
  EASY_OPENVEX_ATTESTATION: 'EASY_OPENVEX_ATTESTATION',
  EASY_QUICK_WIN_NEEDS_UNBLOCK: 'EASY_QUICK_WIN_NEEDS_UNBLOCK',
  COMPLEX_MAJOR_UPGRADE: 'COMPLEX_MAJOR_UPGRADE',
  COMPLEX_NO_FIX_OR_PLATFORM: 'COMPLEX_NO_FIX_OR_PLATFORM'
});

export const BLOCKER_CATEGORIES = Object.freeze({
  NONE: 'NONE',
  NEXUS_QUARANTINE_403: 'NEXUS_QUARANTINE_403',
  BUILD_FAILED_UNVERIFIED: 'BUILD_FAILED_UNVERIFIED',
  NO_UPSTREAM_FIX_EOL: 'NO_UPSTREAM_FIX_EOL',
  CORPORATE_PARENT_BOM: 'CORPORATE_PARENT_BOM',
  MAJOR_BREAKING_APPROVAL_GR007: 'MAJOR_BREAKING_APPROVAL_GR007',
  HUMAN_PLAN_PAUSE_GR008: 'HUMAN_PLAN_PAUSE_GR008',
  IQ_UNREACHABLE_DEGRADED: 'IQ_UNREACHABLE_DEGRADED'
});

const QUICK_WIN_TRACKS = new Set([
  'DEAD_DEPENDENCY_REMOVAL',
  'MINOR_OR_PATCH_UPGRADE',
  'OPENVEX_NOT_AFFECTED'
]);

const SEVERITY_PRIORITY = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

// Transparent default LLM pricing assumption ($ per 1M blended tokens) when provider cost not supplied explicitly
const DEFAULT_USD_PER_1M_TOKENS = 4.5;

export function estimateTokenCostUsd({ promptTokens = 0, completionTokens = 0, totalTokens = 0 } = {}) {
  const p = Math.max(0, Number(promptTokens) || 0);
  const c = Math.max(0, Number(completionTokens) || 0);
  const tot = Math.max(p + c, Number(totalTokens) || 0);
  if (tot === 0) return 0;
  if (p > 0 || c > 0) {
    // Realistic reasoning/coding blended estimate: $3/1M input + $12/1M output
    return Number(((p * 3.0 + c * 12.0) / 1_000_000).toFixed(4));
  }
  return Number(((tot * DEFAULT_USD_PER_1M_TOKENS) / 1_000_000).toFixed(4));
}

/**
 * Deterministically classifies each finding into an auditable effort tier, estimated developer
 * hours (WITH foss-remediator's automated patches, tests, and evidence), and blocker category.
 */
export function classifyFindingEffortAndBlocker(finding = {}, app = {}) {
  const track = String(finding.track || '').toUpperCase();
  const status = String(finding.status || '').toUpperCase();
  const buildVerified = Boolean(app.buildVerified);
  const buildStatus = String(app.buildStatus || '').toUpperCase();
  const blastTier = String(finding.blastRiskTier || 'LOW').toUpperCase();
  const subsumedByParent = Boolean(
    finding.subsumedByParent ||
      finding.bomContext?.subsumedByParent ||
      status === 'SUBSUMED_BY_PARENT_UPGRADE'
  );
  const isCorpParent = Boolean(
    finding.bomContext?.corporateParentEscalation ||
      (finding.bomContext?.isBomOrParent && String(finding.bomContext?.ownership || '').toUpperCase() === 'CORPORATE')
  );
  const baselineQuarantineUnblocked = Boolean(
    finding.baselineQuarantineUnblocked ||
      buildStatus === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK' ||
      (Boolean(finding.cleared || status === 'EVIDENCE_READY' || status === 'VERIFIED') &&
        buildVerified &&
        !(/BUILD_BLOCKED_QUARANTINE/i.test(buildStatus)))
  );
  const quarantined =
    !baselineQuarantineUnblocked &&
    Boolean(
      finding.quarantined ||
        finding.quarantineInfo ||
        /QUARANTINE/i.test(String(finding.nexusStatus || '')) ||
        /BUILD_BLOCKED_QUARANTINE/i.test(buildStatus)
    );

  // 1. Track A: OpenVEX Not Affected (0 code edits -> ~15 min AppSec/dev verification)
  if (track === 'OPENVEX_NOT_AFFECTED') {
    return {
      subsumedByParent: false,
      quarantined,
      baselineQuarantineUnblocked,
      effortTier: EFFORT_TIERS.EASY_OPENVEX_ATTESTATION,
      estimatedDevHours: 0.25,
      blockerCategory: BLOCKER_CATEGORIES.NONE
    };
  }

  // 2. Track B / Track C Quick Wins (Dead Removal, Minor/Patch Upgrade, Parent Subsumption)
  // Applying a Tier-1 Quick-Win patch IS the sanctioned unblock path for baseline Nexus 403 quarantine!
  // NEVER treat an unblocked baseline quarantine as pending or blocked!
  if (track === 'DEAD_DEPENDENCY_REMOVAL' || track === 'MINOR_OR_PATCH_UPGRADE' || subsumedByParent) {
    if (
      baselineQuarantineUnblocked ||
      buildVerified ||
      finding.prReady ||
      (finding.cleared && !quarantined && buildStatus !== 'BUILD_FAILED' && buildStatus !== 'BUILD_BLOCKED_QUARANTINE')
    ) {
      return {
        subsumedByParent,
        quarantined: false,
        baselineQuarantineUnblocked,
        effortTier: EFFORT_TIERS.EASY_AUTO_PR_VERIFIED,
        // Harness already patched, built, and verified tests -> review + CI + merge (~20 min; ~9 min if subsumed)
        estimatedDevHours: subsumedByParent ? 0.15 : 0.35,
        blockerCategory: BLOCKER_CATEGORIES.NONE
      };
    }
    return {
      subsumedByParent,
      quarantined,
      baselineQuarantineUnblocked: false,
      effortTier: EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK,
      // Fix version already identified by harness; developer resolves local build/quarantine friction (~1.5-2.0h)
      estimatedDevHours: quarantined ? 2.0 : 1.5,
      blockerCategory: quarantined ? BLOCKER_CATEGORIES.NEXUS_QUARANTINE_403 : BLOCKER_CATEGORIES.BUILD_FAILED_UNVERIFIED
    };
  }

  // 3. Track D: Major Version Upgrade (pre-generated method/param tests, code-graph slice & Tier-0.5 codemod)
  if (track === 'MAJOR_UPGRADE_DEEP_DIVE') {
    const highBlast = blastTier === 'CRITICAL' || blastTier === 'HIGH';
    return {
      subsumedByParent: false,
      quarantined,
      effortTier: EFFORT_TIERS.COMPLEX_MAJOR_UPGRADE,
      estimatedDevHours: highBlast ? 7.5 : 4.5,
      blockerCategory: isCorpParent
        ? BLOCKER_CATEGORIES.CORPORATE_PARENT_BOM
        : quarantined
          ? BLOCKER_CATEGORIES.NEXUS_QUARANTINE_403
          : BLOCKER_CATEGORIES.MAJOR_BREAKING_APPROVAL_GR007
    };
  }

  // 4. Track E: No Upstream Fix / EOL Library / Corporate Parent Escalation (paused under GR-008)
  return {
    subsumedByParent: false,
    quarantined,
    effortTier: EFFORT_TIERS.COMPLEX_NO_FIX_OR_PLATFORM,
    estimatedDevHours: 16.0,
    blockerCategory: isCorpParent
      ? BLOCKER_CATEGORIES.CORPORATE_PARENT_BOM
      : track === 'NO_FIX_REMEDIATION_PLAN'
        ? BLOCKER_CATEGORIES.NO_UPSTREAM_FIX_EOL
        : BLOCKER_CATEGORIES.HUMAN_PLAN_PAUSE_GR008
  };
}

/**
 * Adds backward-compatible executive KPI columns, the `executive_kpi_snapshots` table,
 * and 3 pre-aggregated SQLite views (`v_executive_portfolio_kpis`, `v_executive_fix_forecast_buckets`,
 * `v_executive_blockers_summary`) onto `foss-ledger.sqlite`.
 */
export function initExecutiveMetricsSchema(db, ensureColumn) {
  // 1. Run-level coverage, speed, automation & token-cost telemetry
  ensureColumn(db, 'runs', 'catalog_total_apps', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'distinct_repos_count', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'failed_apps_count', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'cas_skipped_apps', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'duration_ms', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'peak_concurrency', 'INTEGER NOT NULL DEFAULT 1');
  ensureColumn(db, 'runs', 'llm_tokens_total', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'estimated_cost_usd', 'REAL NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'zero_token_apps_count', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'runs', 'automation_rate_pct', 'REAL NOT NULL DEFAULT 0');

  // 2. Per-app token cost, CAS hit & automation tier
  ensureColumn(db, 'app_snapshots', 'llm_tokens_prompt', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'llm_tokens_cached', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'llm_tokens_completion', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'llm_tokens_total', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'estimated_cost_usd', 'REAL NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'cas_hit', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'automation_tier', "TEXT NOT NULL DEFAULT 'ZERO_TOKEN_COMPUTATIONAL'");

  // 3. Per-finding effort tier, dev-hours estimate, parent subsumption, quarantine & blocker category
  ensureColumn(db, 'findings', 'subsumed_by_parent', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'findings', 'effort_tier', 'TEXT');
  ensureColumn(db, 'findings', 'estimated_dev_hours', 'REAL');
  ensureColumn(db, 'findings', 'quarantined', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'findings', 'blocker_category', 'TEXT');

  db.exec(`
    CREATE TABLE IF NOT EXISTS executive_kpi_snapshots (
      snapshot_date TEXT NOT NULL,
      task_type     TEXT NOT NULL DEFAULT 'foss-remediation',
      run_id        TEXT,
      kpis_json     TEXT NOT NULL,
      forecast_json TEXT NOT NULL,
      blockers_json TEXT NOT NULL,
      generated_at  TEXT NOT NULL,
      PRIMARY KEY (snapshot_date, task_type)
    );

    CREATE INDEX IF NOT EXISTS idx_findings_exec_effort
      ON findings (snapshot_date, task_type, effort_tier, severity, kev);
    CREATE INDEX IF NOT EXISTS idx_findings_exec_blocker
      ON findings (snapshot_date, task_type, blocker_category)
      WHERE blocker_category IS NOT NULL AND blocker_category != 'NONE';

    DROP VIEW IF EXISTS v_executive_portfolio_kpis;
    DROP VIEW IF EXISTS v_executive_fix_forecast_buckets;
    DROP VIEW IF EXISTS v_executive_blockers_summary;

    CREATE VIEW v_executive_portfolio_kpis AS
    SELECT
      s_agg.snapshot_date,
      s_agg.task_type,
      s_agg.apps_scanned,
      COALESCE(r_latest.catalog_total_apps, s_agg.apps_scanned) AS catalog_total_apps,
      ROUND(
        CASE
          WHEN COALESCE(r_latest.catalog_total_apps, s_agg.apps_scanned) > 0
          THEN (s_agg.apps_scanned * 100.0) / COALESCE(r_latest.catalog_total_apps, s_agg.apps_scanned)
          ELSE 100.0
        END,
        1
      ) AS scan_coverage_pct,
      s_agg.distinct_repos_scanned,
      s_agg.build_verified_apps,
      ROUND(
        CASE WHEN s_agg.apps_scanned > 0 THEN (s_agg.build_verified_apps * 100.0) / s_agg.apps_scanned ELSE 100.0 END,
        1
      ) AS build_verification_pct,
      s_agg.zero_token_apps,
      ROUND(
        CASE WHEN s_agg.apps_scanned > 0 THEN (s_agg.zero_token_apps * 100.0) / s_agg.apps_scanned ELSE 100.0 END,
        1
      ) AS zero_token_automation_pct,
      s_agg.cas_hit_apps,
      s_agg.avg_app_duration_ms,
      COALESCE(r_latest.duration_ms, s_agg.sum_app_duration_ms) AS wall_clock_duration_ms,
      COALESCE(r_latest.peak_concurrency, 1) AS peak_concurrency,
      COALESCE(NULLIF(s_agg.app_tokens_total, 0), r_latest.llm_tokens_total, 0) AS total_llm_tokens,
      ROUND(COALESCE(NULLIF(s_agg.app_cost_usd, 0), r_latest.estimated_cost_usd, 0), 4) AS total_estimated_cost_usd,
      COALESCE(f_agg.total_cves, 0) AS total_cves,
      COALESCE(f_agg.critical_cves, 0) AS critical_cves,
      COALESCE(f_agg.high_cves, 0) AS high_cves,
      COALESCE(f_agg.critical_high_cves, 0) AS critical_high_cves,
      COALESCE(f_agg.medium_cves, 0) AS medium_cves,
      COALESCE(f_agg.low_cves, 0) AS low_cves,
      COALESCE(f_agg.kev_cves, 0) AS kev_cves,
      COALESCE(f_agg.cleared_cves, 0) AS cleared_cves,
      COALESCE(f_agg.pr_ready_cves, 0) AS pr_ready_cves,
      COALESCE(f_agg.quick_wins_total, 0) AS quick_wins_total,
      COALESCE(f_agg.minor_upgrades_count, 0) AS minor_upgrades_count,
      COALESCE(f_agg.dead_removals_count, 0) AS dead_removals_count,
      COALESCE(f_agg.openvex_count, 0) AS openvex_count,
      COALESCE(f_agg.subsumed_count, 0) AS subsumed_count,
      COALESCE(f_agg.major_upgrades_count, 0) AS major_upgrades_count,
      COALESCE(f_agg.no_fix_count, 0) AS no_fix_count,
      COALESCE(f_agg.quick_wins_critical_high, 0) AS quick_wins_critical_high,
      COALESCE(f_agg.quick_wins_kev, 0) AS quick_wins_kev,
      ROUND(
        CASE WHEN COALESCE(f_agg.total_cves, 0) > 0 THEN (f_agg.quick_wins_total * 100.0) / f_agg.total_cves ELSE 0.0 END,
        1
      ) AS quick_win_pct,
      ROUND(
        CASE WHEN COALESCE(f_agg.total_cves, 0) > 0 THEN (f_agg.minor_upgrades_count * 100.0) / f_agg.total_cves ELSE 0.0 END,
        1
      ) AS minor_upgrade_pct,
      ROUND(
        CASE WHEN COALESCE(f_agg.critical_high_cves, 0) > 0 THEN (f_agg.quick_wins_critical_high * 100.0) / f_agg.critical_high_cves ELSE 0.0 END,
        1
      ) AS critical_high_quick_win_reduction_pct,
      COALESCE(f_agg.easy_count, 0) AS easy_remediation_count,
      COALESCE(f_agg.complex_count, 0) AS complex_remediation_count,
      COALESCE(f_agg.quarantined_cves, 0) AS quarantined_cves,
      ROUND(COALESCE(f_agg.total_estimated_dev_hours, 0), 2) AS total_estimated_dev_hours
    FROM (
      SELECT
        s.snapshot_date,
        s.task_type,
        COUNT(*) AS apps_scanned,
        COUNT(DISTINCT COALESCE(NULLIF(a.git_repo_url, ''), s.application_id)) AS distinct_repos_scanned,
        SUM(CASE WHEN s.build_verified = 1 THEN 1 ELSE 0 END) AS build_verified_apps,
        SUM(CASE WHEN s.llm_tokens_total = 0 THEN 1 ELSE 0 END) AS zero_token_apps,
        SUM(CASE WHEN s.cas_hit = 1 THEN 1 ELSE 0 END) AS cas_hit_apps,
        ROUND(AVG(s.duration_ms), 0) AS avg_app_duration_ms,
        SUM(s.duration_ms) AS sum_app_duration_ms,
        SUM(s.llm_tokens_total) AS app_tokens_total,
        SUM(s.estimated_cost_usd) AS app_cost_usd
      FROM app_snapshots s
      LEFT JOIN applications a ON a.application_id = s.application_id
      GROUP BY s.snapshot_date, s.task_type
    ) s_agg
    LEFT JOIN (
      SELECT
        snapshot_date,
        task_type,
        MAX(catalog_total_apps) AS catalog_total_apps,
        MAX(duration_ms) AS duration_ms,
        MAX(peak_concurrency) AS peak_concurrency,
        MAX(llm_tokens_total) AS llm_tokens_total,
        MAX(estimated_cost_usd) AS estimated_cost_usd
      FROM runs
      GROUP BY snapshot_date, task_type
    ) r_latest
      ON r_latest.snapshot_date = s_agg.snapshot_date
     AND r_latest.task_type = s_agg.task_type
    LEFT JOIN (
      SELECT
        snapshot_date,
        task_type,
        COUNT(*) AS total_cves,
        SUM(CASE WHEN UPPER(severity) = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_cves,
        SUM(CASE WHEN UPPER(severity) = 'HIGH' THEN 1 ELSE 0 END) AS high_cves,
        SUM(CASE WHEN UPPER(severity) IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END) AS critical_high_cves,
        SUM(CASE WHEN UPPER(severity) = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_cves,
        SUM(CASE WHEN UPPER(severity) = 'LOW' THEN 1 ELSE 0 END) AS low_cves,
        SUM(CASE WHEN kev = 1 THEN 1 ELSE 0 END) AS kev_cves,
        SUM(CASE WHEN cleared = 1 THEN 1 ELSE 0 END) AS cleared_cves,
        SUM(CASE WHEN pr_ready = 1 THEN 1 ELSE 0 END) AS pr_ready_cves,
        SUM(CASE WHEN track IN ('DEAD_DEPENDENCY_REMOVAL', 'MINOR_OR_PATCH_UPGRADE', 'OPENVEX_NOT_AFFECTED') OR subsumed_by_parent = 1 THEN 1 ELSE 0 END) AS quick_wins_total,
        SUM(CASE WHEN track = 'MINOR_OR_PATCH_UPGRADE' THEN 1 ELSE 0 END) AS minor_upgrades_count,
        SUM(CASE WHEN track = 'DEAD_DEPENDENCY_REMOVAL' THEN 1 ELSE 0 END) AS dead_removals_count,
        SUM(CASE WHEN track = 'OPENVEX_NOT_AFFECTED' THEN 1 ELSE 0 END) AS openvex_count,
        SUM(CASE WHEN subsumed_by_parent = 1 THEN 1 ELSE 0 END) AS subsumed_count,
        SUM(CASE WHEN track = 'MAJOR_UPGRADE_DEEP_DIVE' THEN 1 ELSE 0 END) AS major_upgrades_count,
        SUM(CASE WHEN track = 'NO_FIX_REMEDIATION_PLAN' THEN 1 ELSE 0 END) AS no_fix_count,
        SUM(CASE WHEN (track IN ('DEAD_DEPENDENCY_REMOVAL', 'MINOR_OR_PATCH_UPGRADE', 'OPENVEX_NOT_AFFECTED') OR subsumed_by_parent = 1) AND UPPER(severity) IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END) AS quick_wins_critical_high,
        SUM(CASE WHEN (track IN ('DEAD_DEPENDENCY_REMOVAL', 'MINOR_OR_PATCH_UPGRADE', 'OPENVEX_NOT_AFFECTED') OR subsumed_by_parent = 1) AND kev = 1 THEN 1 ELSE 0 END) AS quick_wins_kev,
        SUM(CASE WHEN effort_tier LIKE 'EASY_%' OR track IN ('DEAD_DEPENDENCY_REMOVAL', 'MINOR_OR_PATCH_UPGRADE', 'OPENVEX_NOT_AFFECTED') THEN 1 ELSE 0 END) AS easy_count,
        SUM(CASE WHEN effort_tier LIKE 'COMPLEX_%' OR track IN ('MAJOR_UPGRADE_DEEP_DIVE', 'NO_FIX_REMEDIATION_PLAN') THEN 1 ELSE 0 END) AS complex_count,
        SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END) AS quarantined_cves,
        SUM(COALESCE(estimated_dev_hours, 1.0)) AS total_estimated_dev_hours
      FROM findings
      GROUP BY snapshot_date, task_type
    ) f_agg
      ON f_agg.snapshot_date = s_agg.snapshot_date
     AND f_agg.task_type = s_agg.task_type;

    CREATE VIEW v_executive_fix_forecast_buckets AS
    SELECT
      snapshot_date,
      task_type,
      COALESCE(effort_tier, 'EASY_QUICK_WIN_NEEDS_UNBLOCK') AS effort_tier,
      COUNT(*) AS cve_count,
      SUM(CASE WHEN UPPER(severity) = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
      SUM(CASE WHEN UPPER(severity) = 'HIGH' THEN 1 ELSE 0 END) AS high_count,
      SUM(CASE WHEN UPPER(severity) IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END) AS critical_high_count,
      SUM(CASE WHEN kev = 1 THEN 1 ELSE 0 END) AS kev_count,
      COUNT(DISTINCT application_id) AS distinct_apps_count,
      ROUND(SUM(COALESCE(estimated_dev_hours, 1.0)), 2) AS total_estimated_dev_hours,
      CASE
        WHEN COALESCE(effort_tier, '') IN ('EASY_AUTO_PR_VERIFIED', 'EASY_OPENVEX_ATTESTATION') THEN 1
        ELSE 0
      END AS eligible_3d_commit,
      CASE
        WHEN COALESCE(effort_tier, '') IN ('EASY_AUTO_PR_VERIFIED', 'EASY_OPENVEX_ATTESTATION', 'EASY_QUICK_WIN_NEEDS_UNBLOCK', 'COMPLEX_MAJOR_UPGRADE') THEN 1
        ELSE 0
      END AS eligible_7d_sprint
    FROM findings
    GROUP BY snapshot_date, task_type, COALESCE(effort_tier, 'EASY_QUICK_WIN_NEEDS_UNBLOCK');

    CREATE VIEW v_executive_blockers_summary AS
    SELECT
      snapshot_date,
      task_type,
      blocker_category,
      COUNT(*) AS affected_cves,
      SUM(CASE WHEN UPPER(severity) IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END) AS critical_high_affected,
      SUM(CASE WHEN kev = 1 THEN 1 ELSE 0 END) AS kev_affected,
      COUNT(DISTINCT application_id) AS affected_apps,
      GROUP_CONCAT(DISTINCT finding_id) AS sample_cves
    FROM findings
    WHERE blocker_category IS NOT NULL AND blocker_category != 'NONE'
    GROUP BY snapshot_date, task_type, blocker_category;
  `);
}

function pct(part, total) {
  if (!total || total <= 0) return 0;
  return Number(((part * 100) / total).toFixed(1));
}

const SPRINT_TIER_ORDER = {
  [EFFORT_TIERS.EASY_AUTO_PR_VERIFIED]: 1,
  [EFFORT_TIERS.EASY_OPENVEX_ATTESTATION]: 2,
  [EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK]: 3,
  [EFFORT_TIERS.COMPLEX_MAJOR_UPGRADE]: 4,
  [EFFORT_TIERS.COMPLEX_NO_FIX_OR_PLATFORM]: 5
};

function compareFindingsForSprint(a, b) {
  const tDiff = (SPRINT_TIER_ORDER[a.effortTier] || 9) - (SPRINT_TIER_ORDER[b.effortTier] || 9);
  if (tDiff !== 0) return tDiff;
  if (Boolean(b.kev) !== Boolean(a.kev)) return b.kev ? 1 : -1;
  const sDiff = (SEVERITY_PRIORITY[b.severity] || 0) - (SEVERITY_PRIORITY[a.severity] || 0);
  if (sDiff !== 0) return sDiff;
  return (a.estimatedDevHours || 1) - (b.estimatedDevHours || 1);
}

function simulateSprintCapacity(findings, { days, developersCount, effectiveHoursPerDay, capacityMultiplier = 1.0, allowTiers, presorted = false }) {
  const totalBudgetHours = Number((days * developersCount * effectiveHoursPerDay * capacityMultiplier).toFixed(2));
  const filtered = findings.filter((f) => allowTiers.has(f.effortTier));
  const candidates = presorted ? filtered : filtered.sort(compareFindingsForSprint);

  let usedHours = 0;
  let fixedTotal = 0;
  let fixedCritical = 0;
  let fixedHigh = 0;
  let fixedKev = 0;
  let fixedQuickWins = 0;
  let fixedMajor = 0;
  const batchedReposSeen = new Set();
  const byTier = {};

  for (const f of candidates) {
    // Repo-level PR batching credit: once a repo's Quick-Win PR is already open for review,
    // each additional ready Quick Win in the same PR adds ~0.15h instead of full 0.35h setup overhead.
    let cost = Number(f.estimatedDevHours ?? 1.0);
    if (f.effortTier === EFFORT_TIERS.EASY_AUTO_PR_VERIFIED) {
      if (batchedReposSeen.has(f.applicationId)) {
        cost = Math.min(cost, 0.15);
      } else {
        batchedReposSeen.add(f.applicationId);
      }
    }
    if (usedHours + cost <= totalBudgetHours + 1e-6) {
      usedHours += cost;
      fixedTotal += 1;
      if (f.severity === 'CRITICAL') fixedCritical += 1;
      if (f.severity === 'HIGH') fixedHigh += 1;
      if (f.kev) fixedKev += 1;
      if (QUICK_WIN_TRACKS.has(f.track) || f.subsumedByParent) fixedQuickWins += 1;
      if (f.track === 'MAJOR_UPGRADE_DEEP_DIVE') fixedMajor += 1;
      byTier[f.effortTier] = (byTier[f.effortTier] || 0) + 1;
    }
  }

  return {
    days,
    developersCount,
    effectiveHoursPerDay,
    capacityMultiplier,
    availableDevHours: totalBudgetHours,
    estimatedHoursConsumed: Number(usedHours.toFixed(2)),
    utilizationPct: totalBudgetHours > 0 ? pct(usedHours, totalBudgetHours) : 0,
    fixableTotalCves: fixedTotal,
    fixableCritical: fixedCritical,
    fixableHigh: fixedHigh,
    fixableCriticalHigh: fixedCritical + fixedHigh,
    fixableKev: fixedKev,
    fixableQuickWins: fixedQuickWins,
    fixableMajorUpgrades: fixedMajor,
    byTier
  };
}

/**
 * Queries SQLite (`v_executive_portfolio_kpis`, `v_executive_fix_forecast_buckets`,
 * `v_executive_blockers_summary`, `dead_letter_queue`, `analysis_remediation_passes`) to produce
 * a complete, auditable Senior-Management KPI & 3-to-7-Day Developer Fix Forecast report.
 */
export function queryExecutiveKpiReport(
  db,
  {
    snapshotDate = null,
    taskType = 'foss-remediation',
    developersCount = null,
    effectiveHoursPerDay = 5.0,
    persistSnapshot = false
  } = {}
) {
  const effectiveDate =
    snapshotDate ||
    db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots WHERE task_type = ?`).get(taskType)?.d ||
    null;

  if (!effectiveDate) {
    return {
      snapshotDate: null,
      taskType,
      hasData: false,
      message: 'No scanned snapshots found in SQLite ledger yet.'
    };
  }

  const kpiRow = db
    .prepare(`SELECT * FROM v_executive_portfolio_kpis WHERE snapshot_date = ? AND task_type = ?`)
    .get(effectiveDate, taskType);
  const bucketRows = db
    .prepare(`SELECT * FROM v_executive_fix_forecast_buckets WHERE snapshot_date = ? AND task_type = ?`)
    .all(effectiveDate, taskType);
  const blockerRows = db
    .prepare(`SELECT * FROM v_executive_blockers_summary WHERE snapshot_date = ? AND task_type = ? ORDER BY affected_cves DESC`)
    .all(effectiveDate, taskType);

  const rawFindings = db
    .prepare(
      `SELECT f.application_id, f.finding_id, f.package_key, f.severity, f.kev, f.track, f.status,
              f.cleared, f.pr_ready, f.blast_risk_tier, f.subsumed_by_parent, f.quarantined,
              f.nexus_status, f.effort_tier, f.estimated_dev_hours, f.blocker_category,
              s.build_verified, s.build_status
       FROM findings f
       LEFT JOIN app_snapshots s
         ON s.snapshot_date = f.snapshot_date AND s.task_type = f.task_type AND s.application_id = f.application_id
       WHERE f.snapshot_date = ? AND f.task_type = ?`
    )
    .all(effectiveDate, taskType);

  const normalizedFindings = rawFindings.map((r) => {
    const fallbackCls = classifyFindingEffortAndBlocker(
      {
        track: r.track,
        status: r.status,
        cleared: Boolean(r.cleared),
        prReady: Boolean(r.pr_ready),
        blastRiskTier: r.blast_risk_tier,
        subsumedByParent: Boolean(r.subsumed_by_parent),
        quarantined: Boolean(r.quarantined),
        nexusStatus: r.nexus_status
      },
      { buildVerified: Boolean(r.build_verified), buildStatus: r.build_status }
    );
    return {
      applicationId: r.application_id,
      findingId: r.finding_id,
      packageKey: r.package_key,
      severity: String(r.severity || 'UNKNOWN').toUpperCase(),
      kev: Boolean(r.kev),
      track: r.track,
      cleared: Boolean(r.cleared),
      prReady: Boolean(r.pr_ready),
      buildVerified: Boolean(r.build_verified),
      subsumedByParent: Boolean(r.subsumed_by_parent || fallbackCls.subsumedByParent),
      quarantined: Boolean(r.quarantined || fallbackCls.quarantined),
      effortTier: r.effort_tier || fallbackCls.effortTier,
      estimatedDevHours: r.estimated_dev_hours != null ? Number(r.estimated_dev_hours) : fallbackCls.estimatedDevHours,
      blockerCategory: r.blocker_category || fallbackCls.blockerCategory
    };
  });

  // Pull OODA pass & DLQ telemetry when tables exist
  let oodaPassesTotal = 0;
  let oodaTokensTotal = 0;
  let oodaDynamicRecoveries = 0;
  try {
    const pRow = db
      .prepare(
        `SELECT COUNT(*) AS cnt, COALESCE(SUM(llm_tokens_used), 0) AS toks,
                SUM(CASE WHEN build_status = 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT' THEN 1 ELSE 0 END) AS rec
         FROM analysis_remediation_passes p
         JOIN analysis_runs r ON r.analysis_id = p.analysis_id
         WHERE r.snapshot_date = ?`
      )
      .get(effectiveDate);
    oodaPassesTotal = pRow?.cnt || 0;
    oodaTokensTotal = pRow?.toks || 0;
    oodaDynamicRecoveries = pRow?.rec || 0;
  } catch {
    // non-fatal on minimal DBs
  }

  let dlqPending = 0;
  try {
    dlqPending =
      db.prepare(`SELECT COUNT(*) AS c FROM dead_letter_queue WHERE task_type = ? AND status = 'PENDING_TRIAGE'`).get(taskType)?.c || 0;
  } catch {
    dlqPending = 0;
  }

  // Wave 3 (B-OPT): Pull structured per-component LLM ROI & KV-cache telemetry from v_llm_roi_by_component
  let llmRoiByComponent = [];
  let invPromptTokens = 0;
  let invCachedTokens = 0;
  let invCompletionTokens = 0;
  let invTotalTokens = 0;
  let invTotalCostUsd = 0;
  let invCacheSavingsUsd = 0;
  try {
    const roiRows = db
      .prepare(
        `SELECT * FROM v_llm_roi_by_component
         WHERE snapshot_date = ? AND task_type = ?
         ORDER BY total_cost_usd DESC, component ASC`
      )
      .all(effectiveDate, taskType);
    llmRoiByComponent = roiRows.map((r) => {
      invPromptTokens += Number(r.prompt_tokens || 0);
      invCachedTokens += Number(r.cached_tokens || 0);
      invCompletionTokens += Number(r.completion_tokens || 0);
      invTotalTokens += Number(r.total_tokens || 0);
      invTotalCostUsd += Number(r.total_cost_usd || 0);
      invCacheSavingsUsd += Number(r.total_cache_savings_usd || 0);
      return {
        component: r.component,
        modelTier: r.model_tier,
        totalInvocations: r.total_invocations,
        succeededInvocations: r.succeeded_invocations,
        successRatePct: r.success_rate_pct,
        escalatedCount: r.escalated_count,
        promptTokens: r.prompt_tokens,
        cachedTokens: r.cached_tokens,
        completionTokens: r.completion_tokens,
        totalTokens: r.total_tokens,
        kvCacheHitPct: r.kv_cache_hit_pct,
        totalCostUsd: r.total_cost_usd,
        totalCacheSavingsUsd: r.total_cache_savings_usd,
        costPerSuccessUsd: r.cost_per_success_usd,
        avgLatencyMs: r.avg_latency_ms
      };
    });
  } catch {
    llmRoiByComponent = [];
  }
  const kvCacheHitPct = invPromptTokens > 0 ? pct(invCachedTokens, invPromptTokens) : 0;

  let iqDegradedApps = 0;
  let failedBuildApps = 0;
  const appDurations = [];
  const snapRows = db
    .prepare(`SELECT application_id, discovery_source, build_status, build_verified, duration_ms FROM app_snapshots WHERE snapshot_date = ? AND task_type = ?`)
    .all(effectiveDate, taskType);
  for (const s of snapRows) {
    if (/DEGRADED|FALLBACK/i.test(String(s.discovery_source || ''))) iqDegradedApps += 1;
    if (!s.build_verified) failedBuildApps += 1;
    appDurations.push(Number(s.duration_ms || 0));
  }
  appDurations.sort((a, b) => a - b);
  const p50Ms = appDurations.length > 0 ? appDurations[Math.floor(appDurations.length * 0.5)] : 0;
  const p95Ms = appDurations.length > 0 ? appDurations[Math.min(appDurations.length - 1, Math.floor(appDurations.length * 0.95))] : 0;

  const totalAppsScanned = kpiRow?.apps_scanned || 0;
  const totalCves = kpiRow?.total_cves || 0;
  const totalCritHigh = kpiRow?.critical_high_cves || 0;
  const totalKev = kpiRow?.kev_cves || 0;
  const quickWinsTotal = kpiRow?.quick_wins_total || 0;
  const quickWinsCritHigh = kpiRow?.quick_wins_critical_high || 0;
  const totalTokens = Math.max(Number(kpiRow?.total_llm_tokens || 0), oodaTokensTotal, invTotalTokens);
  const totalCostUsd =
    invTotalCostUsd > 0
      ? Number(invTotalCostUsd.toFixed(6))
      : Number(kpiRow?.total_estimated_cost_usd || 0) > 0
        ? Number(kpiRow.total_estimated_cost_usd)
        : estimateTokenCostUsd({ totalTokens });

  // Realistic developer capacity assumption: default 1 dev per active repo (capped sensibly if huge) or caller-provided `--devs N`
  const effectiveDevs = Math.max(1, Number(developersCount) || Math.max(1, totalAppsScanned));
  const hrsPerDay = Math.max(1, Number(effectiveHoursPerDay) || 5.0);

  const day3TiersConservative = new Set([EFFORT_TIERS.EASY_AUTO_PR_VERIFIED, EFFORT_TIERS.EASY_OPENVEX_ATTESTATION]);
  const day3TiersExpected = new Set([
    EFFORT_TIERS.EASY_AUTO_PR_VERIFIED,
    EFFORT_TIERS.EASY_OPENVEX_ATTESTATION,
    EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK
  ]);
  const day7TiersExpected = new Set([
    EFFORT_TIERS.EASY_AUTO_PR_VERIFIED,
    EFFORT_TIERS.EASY_OPENVEX_ATTESTATION,
    EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK,
    EFFORT_TIERS.COMPLEX_MAJOR_UPGRADE
  ]);

  normalizedFindings.sort(compareFindingsForSprint);

  const forecast3dConservative = simulateSprintCapacity(normalizedFindings, {
    days: 3,
    developersCount: effectiveDevs,
    effectiveHoursPerDay: hrsPerDay,
    capacityMultiplier: 0.7,
    allowTiers: day3TiersConservative,
    presorted: true
  });
  const forecast3dExpected = simulateSprintCapacity(normalizedFindings, {
    days: 3,
    developersCount: effectiveDevs,
    effectiveHoursPerDay: hrsPerDay,
    capacityMultiplier: 1.0,
    allowTiers: day3TiersExpected,
    presorted: true
  });
  const forecast7dConservative = simulateSprintCapacity(normalizedFindings, {
    days: 7,
    developersCount: effectiveDevs,
    effectiveHoursPerDay: hrsPerDay,
    capacityMultiplier: 0.7,
    allowTiers: day7TiersExpected,
    presorted: true
  });
  const forecast7dExpected = simulateSprintCapacity(normalizedFindings, {
    days: 7,
    developersCount: effectiveDevs,
    effectiveHoursPerDay: hrsPerDay,
    capacityMultiplier: 1.0,
    allowTiers: day7TiersExpected,
    presorted: true
  });

  const report = {
    schemaVersion: '1.0.0',
    hasData: true,
    snapshotDate: effectiveDate,
    taskType,
    generatedAt: new Date().toISOString(),
    coverage: {
      appsScanned: totalAppsScanned,
      catalogTotalApps: kpiRow?.catalog_total_apps || totalAppsScanned,
      scanCoveragePct: kpiRow?.scan_coverage_pct ?? 100,
      distinctReposScanned: kpiRow?.distinct_repos_scanned || totalAppsScanned,
      buildVerifiedApps: kpiRow?.build_verified_apps || 0,
      buildVerificationPct: kpiRow?.build_verification_pct ?? 0,
      failedOrUnverifiedApps: failedBuildApps
    },
    vulnerabilities: {
      totalCves,
      critical: kpiRow?.critical_cves || 0,
      high: kpiRow?.high_cves || 0,
      criticalAndHigh: totalCritHigh,
      medium: kpiRow?.medium_cves || 0,
      low: kpiRow?.low_cves || 0,
      kev: totalKev,
      clearedByHarness: kpiRow?.cleared_cves || 0,
      prReadyCount: kpiRow?.pr_ready_cves || 0
    },
    quickWinsAndReduction: {
      quickWinsTotal,
      quickWinPctOfTotal: pct(quickWinsTotal, totalCves),
      minorUpgradesCount: kpiRow?.minor_upgrades_count || 0,
      minorUpgradePctOfTotal: pct(kpiRow?.minor_upgrades_count || 0, totalCves),
      deadRemovalsCount: kpiRow?.dead_removals_count || 0,
      openVexNotAffectedCount: kpiRow?.openvex_count || 0,
      subsumedByParentCount: kpiRow?.subsumed_count || 0,
      estimatedCvesRemainingAfterQuickWins: Math.max(0, totalCves - quickWinsTotal),
      estimatedTotalCveReductionPct: pct(quickWinsTotal, totalCves),
      estimatedCriticalHighReducedByQuickWins: quickWinsCritHigh,
      estimatedCriticalHighReductionPct: pct(quickWinsCritHigh, totalCritHigh),
      estimatedKevReducedByQuickWins: kpiRow?.quick_wins_kev || 0
    },
    easyVsComplex: {
      easyTotal: kpiRow?.easy_remediation_count || 0,
      easyPct: pct(kpiRow?.easy_remediation_count || 0, totalCves),
      complexTotal: kpiRow?.complex_remediation_count || 0,
      complexPct: pct(kpiRow?.complex_remediation_count || 0, totalCves),
      majorUpgradesCount: kpiRow?.major_upgrades_count || 0,
      noFixOrEolCount: kpiRow?.no_fix_count || 0,
      buckets: bucketRows.map((b) => ({
        effortTier: b.effort_tier,
        cveCount: b.cve_count,
        pctOfTotal: pct(b.cve_count, totalCves),
        criticalHighCount: b.critical_high_count,
        kevCount: b.kev_count,
        distinctApps: b.distinct_apps_count,
        estimatedDevHours: b.total_estimated_dev_hours,
        eligible3dCommit: Boolean(b.eligible_3d_commit),
        eligible7dSprint: Boolean(b.eligible_7d_sprint)
      }))
    },
    harnessPerformance: {
      wallClockDurationMs: kpiRow?.wall_clock_duration_ms || 0,
      avgAppDurationMs: kpiRow?.avg_app_duration_ms || 0,
      p50AppDurationMs: p50Ms,
      p95AppDurationMs: p95Ms,
      peakConcurrency: kpiRow?.peak_concurrency || 1,
      casCacheHitApps: kpiRow?.cas_hit_apps || 0,
      zeroTokenApps: kpiRow?.zero_token_apps || 0,
      zeroTokenAutomationPct: kpiRow?.zero_token_automation_pct ?? 100,
      oodaPassesExecuted: oodaPassesTotal,
      oodaDynamicRecoveries,
      totalLlmTokens: totalTokens,
      llmTokensPrompt: invPromptTokens,
      llmTokensCached: invCachedTokens,
      llmTokensCompletion: invCompletionTokens,
      kvCacheHitPct,
      estimatedCacheSavingsUsd: Number(invCacheSavingsUsd.toFixed(6)),
      estimatedTotalCostUsd: totalCostUsd,
      avgCostPerAppUsd: totalAppsScanned > 0 ? Number((totalCostUsd / totalAppsScanned).toFixed(4)) : 0,
      avgCostPerCveUsd: totalCves > 0 ? Number((totalCostUsd / totalCves).toFixed(4)) : 0
    },
    llmRoiByComponent,
    blockersAndGaps: {
      quarantinedCves: kpiRow?.quarantined_cves || 0,
      unverifiedBuildApps: failedBuildApps,
      iqDegradedFallbackApps: iqDegradedApps,
      pendingDlqApps: dlqPending,
      byCategory: blockerRows.map((b) => ({
        category: b.blocker_category,
        affectedCves: b.affected_cves,
        criticalHighAffected: b.critical_high_affected,
        kevAffected: b.kev_affected,
        affectedApps: b.affected_apps,
        sampleCves: String(b.sample_cves || '').split(',').filter(Boolean).slice(0, 6)
      }))
    },
    developerFixForecast: {
      assumptions: {
        developersAssigned: effectiveDevs,
        effectiveDevHoursPerDay: hrsPerDay,
        effortModelHours: {
          EASY_AUTO_PR_VERIFIED: '0.35h first CVE/repo (0.15h batched same PR / subsumed)',
          EASY_OPENVEX_ATTESTATION: '0.25h AppSec/dev verification (0 code edits)',
          EASY_QUICK_WIN_NEEDS_UNBLOCK: '1.5h build unblock / 2.0h Nexus quarantine unblock',
          COMPLEX_MAJOR_UPGRADE: '4.5h (LOW/MEDIUM blast) – 7.5h (HIGH/CRITICAL blast) with pre-synthesized tests & code-graph',
          COMPLEX_NO_FIX_OR_PLATFORM: '16.0h CAB/Architect/Platform-gated (excluded from 3–7d committed forecast)'
        }
      },
      next3Days: {
        conservative: {
          ...forecast3dConservative,
          reductionPctOfTotal: pct(forecast3dConservative.fixableTotalCves, totalCves),
          reductionPctOfCriticalHigh: pct(forecast3dConservative.fixableCriticalHigh, totalCritHigh)
        },
        expected: {
          ...forecast3dExpected,
          reductionPctOfTotal: pct(forecast3dExpected.fixableTotalCves, totalCves),
          reductionPctOfCriticalHigh: pct(forecast3dExpected.fixableCriticalHigh, totalCritHigh)
        }
      },
      next7Days: {
        conservative: {
          ...forecast7dConservative,
          reductionPctOfTotal: pct(forecast7dConservative.fixableTotalCves, totalCves),
          reductionPctOfCriticalHigh: pct(forecast7dConservative.fixableCriticalHigh, totalCritHigh)
        },
        expected: {
          ...forecast7dExpected,
          reductionPctOfTotal: pct(forecast7dExpected.fixableTotalCves, totalCves),
          reductionPctOfCriticalHigh: pct(forecast7dExpected.fixableCriticalHigh, totalCritHigh)
        }
      }
    }
  };

  if (persistSnapshot) {
    try {
      db.prepare(
        `INSERT INTO executive_kpi_snapshots (snapshot_date, task_type, run_id, kpis_json, forecast_json, blockers_json, generated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(snapshot_date, task_type) DO UPDATE SET
           kpis_json = excluded.kpis_json,
           forecast_json = excluded.forecast_json,
           blockers_json = excluded.blockers_json,
           generated_at = excluded.generated_at`
      ).run(
        effectiveDate,
        taskType,
        null,
        JSON.stringify({
          coverage: report.coverage,
          vulnerabilities: report.vulnerabilities,
          quickWinsAndReduction: report.quickWinsAndReduction,
          easyVsComplex: report.easyVsComplex,
          harnessPerformance: report.harnessPerformance
        }),
        JSON.stringify(report.developerFixForecast),
        JSON.stringify(report.blockersAndGaps),
        report.generatedAt
      );
    } catch {
      // ignore if readonly DB
    }
  }

  return report;
}

/**
 * Renders a concise, boardroom-ready Markdown Executive Evaluation Summary from SQLite execution telemetry.
 */
export function renderExecutiveKpiMarkdown(report) {
  if (!report?.hasData) {
    return '# Executive FOSS Remediation KPI Report\n\n- No execution data recorded yet.\n';
  }
  const c = report.coverage;
  const v = report.vulnerabilities;
  const q = report.quickWinsAndReduction;
  const e = report.easyVsComplex;
  const p = report.harnessPerformance;
  const b = report.blockersAndGaps;
  const f3c = report.developerFixForecast.next3Days.conservative;
  const f3e = report.developerFixForecast.next3Days.expected;
  const f7c = report.developerFixForecast.next7Days.conservative;
  const f7e = report.developerFixForecast.next7Days.expected;

  const lines = [
    `# Executive FOSS Remediation Evaluation & 3–7 Day Fix Forecast (\`${report.snapshotDate}\`)`,
    '',
    '## 1. Executive Scorecard',
    '| Metric | Measured Value | Notes |',
    '| :--- | :---: | :--- |',
    mdTableRow(['**Apps / Repos Scanned & Coverage**', `**${c.appsScanned}/${c.catalogTotalApps} (${c.scanCoveragePct}%)**`, `${c.distinctReposScanned} distinct Git repo(s); **${c.buildVerifiedApps}/${c.appsScanned} (${c.buildVerificationPct}%)** passed real native build/tests`]),
    mdTableRow(['**Total CVEs (Critical / High / KEV)**', `**${v.totalCves}** (**${v.critical}C / ${v.high}H** · **${v.kev} KEV**)`, `${v.medium} Medium, ${v.low} Low; **${v.clearedByHarness}/${v.totalCves}** auto-cleared by harness`]),
    mdTableRow(['**Quick Wins (% of Total)**', `**${q.quickWinsTotal}/${v.totalCves} (${q.quickWinPctOfTotal}%)**`, `Minor/Patch: **${q.minorUpgradesCount} (${q.minorUpgradePctOfTotal}%)** · Dead Removal: **${q.deadRemovalsCount}** · OpenVEX: **${q.openVexNotAffectedCount}** · Parent-Subsumed: **${q.subsumedByParentCount}**`]),
    mdTableRow(['**Estimated CVE Reduction (All Quick Wins)**', `**-${q.estimatedTotalCveReductionPct}%** (${v.totalCves} → ${q.estimatedCvesRemainingAfterQuickWins})`, `Reduces **Critical + High by -${q.estimatedCriticalHighReductionPct}%** (${q.estimatedCriticalHighReducedByQuickWins}/${v.criticalAndHigh}) and **KEV by ${q.estimatedKevReducedByQuickWins}/${v.kev}**`]),
    mdTableRow(['**Easy vs. Complex Remediation**', `**${e.easyPct}% Easy** (${e.easyTotal}) / **${e.complexPct}% Complex** (${e.complexTotal})`, `Complex = **${e.majorUpgradesCount}** Track D Major Upgrades + **${e.noFixOrEolCount}** Track E No-Fix/EOL`]),
    mdTableRow(['**Harness Speed, Automation & Token Cost**', `**${(p.wallClockDurationMs / 1000).toFixed(1)}s** wall · **${p.zeroTokenAutomationPct}%** 0-token · **\\$${p.estimatedTotalCostUsd.toFixed(4)}**`, `Avg **${(p.avgAppDurationMs / 1000).toFixed(1)}s/app** (p95 ${(p.p95AppDurationMs / 1000).toFixed(1)}s), concurrency **${p.peakConcurrency}**, **${p.totalLlmTokens.toLocaleString()}** LLM tokens`]),
    '',
    `## 2. Realistic Developer Fix Forecast — Next 3 to 7 Days (${report.developerFixForecast.assumptions.developersAssigned} Dev(s) @ ${report.developerFixForecast.assumptions.effectiveDevHoursPerDay} effective hrs/day)`,
    '',
    '| Horizon | Realistic Fixable CVEs | Backlog Reduction | Critical + High Fixed | Est. Dev Effort | Scope Included |',
    '| :--- | :---: | :---: | :---: | :---: | :--- |',
    mdTableRow(['**Next 3 Days (Conservative — 70% cap)**', `**${f3c.fixableTotalCves} / ${v.totalCves}**`, `**-${f3c.reductionPctOfTotal}%**`, `**${f3c.fixableCriticalHigh} / ${v.criticalAndHigh}** (-${f3c.reductionPctOfCriticalHigh}%)`, `${f3c.estimatedHoursConsumed}h / ${f3c.availableDevHours}h`, 'Harness-verified Quick-Win PRs + OpenVEX only']),
    mdTableRow(['**Next 3 Days (Expected — 100% cap)**', `**${f3e.fixableTotalCves} / ${v.totalCves}**`, `**-${f3e.reductionPctOfTotal}%**`, `**${f3e.fixableCriticalHigh} / ${v.criticalAndHigh}** (-${f3e.reductionPctOfCriticalHigh}%)`, `${f3e.estimatedHoursConsumed}h / ${f3e.availableDevHours}h`, 'All Quick Wins (incl. minor build/quarantine unblocks)']),
    mdTableRow(['**Next 7 Days (Conservative — 70% cap)**', `**${f7c.fixableTotalCves} / ${v.totalCves}**`, `**-${f7c.reductionPctOfTotal}%**`, `**${f7c.fixableCriticalHigh} / ${v.criticalAndHigh}** (-${f7c.reductionPctOfCriticalHigh}%)`, `${f7c.estimatedHoursConsumed}h / ${f7c.availableDevHours}h`, 'All Quick Wins + prioritized Track D Major Upgrades']),
    mdTableRow(['**Next 7 Days (Expected — 100% cap)**', `**${f7e.fixableTotalCves} / ${v.totalCves}**`, `**-${f7e.reductionPctOfTotal}%**`, `**${f7e.fixableCriticalHigh} / ${v.criticalAndHigh}** (-${f7e.reductionPctOfCriticalHigh}%)`, `${f7e.estimatedHoursConsumed}h / ${f7e.availableDevHours}h`, 'All Quick Wins + Track D Major Upgrades (Track E CAB-gated excluded)']),
    '',
    '## 3. Effort Breakdown (Easy vs. Complex Buckets)',
    '| Effort Bucket | CVEs | % of Total | Crit + High | Est. Dev Hours | 3-Day? | 7-Day? |',
    '| :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
    ...(e.buckets || []).map((bk) =>
      mdTableRow([
        `\`${bk.effortTier}\``,
        `**${bk.cveCount}**`,
        `${bk.pctOfTotal}%`,
        `${bk.criticalHighCount}`,
        `${bk.estimatedDevHours}h`,
        bk.eligible3dCommit ? 'YES' : 'No',
        bk.eligible7dSprint ? 'YES' : 'CAB/Platform'
      ])
    ),
    '',
    '## 4. Outstanding Gaps & Blockers',
    ...(b.byCategory.length === 0
      ? ['- Zero active blockers recorded in this snapshot.']
      : [
          '| Blocker Category | Affected CVEs | Crit + High | Apps | Sample CVEs |',
          '| :--- | :---: | :---: | :---: | :--- |',
          ...b.byCategory.map((bl) =>
            mdTableRow([
              `\`${bl.category}\``,
              `**${bl.affectedCves}**`,
              `${bl.criticalHighAffected}`,
              `${bl.affectedApps}`,
              bl.sampleCves.join(', ')
            ])
          )
        ]),
    ...(Array.isArray(report.llmRoiByComponent) && report.llmRoiByComponent.length > 0
      ? [
          '',
          '## 5. LLM Component ROI & KV-Cache Telemetry',
          '| Component | Model Tier | Calls (OK%) | Prompt / Cached (Hit%) | Completion | Cost USD | Cache Savings | Cost/Success |',
          '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
          ...report.llmRoiByComponent.map((r) =>
            mdTableRow([
              `\`${r.component}\``,
              `\`${r.modelTier}\``,
              `${r.totalInvocations} (${r.successRatePct}%)`,
              `${r.promptTokens.toLocaleString()} / ${r.cachedTokens.toLocaleString()} (${r.kvCacheHitPct}%)`,
              `${r.completionTokens.toLocaleString()}`,
              `\\$${Number(r.totalCostUsd).toFixed(4)}`,
              `\\$${Number(r.totalCacheSavingsUsd).toFixed(4)}`,
              `\\$${Number(r.costPerSuccessUsd).toFixed(4)}`
            ])
          )
        ]
      : []),
    ''
  ];

  return normalizeMarkdown(lines.join('\n'));
}
