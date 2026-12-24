/**
 * Rich SQLite Context Harvester & Composable HTML Dashboard Generator
 *
 * Enables users (and AI agents) to generate brand-new, self-contained, zero-CDN HTML dashboards
 * on demand from ALL rich structured context in `foss-ledger.sqlite` (and reconciled legacy/foreign DBs):
 *
 *   1. Computational Fast Path (0 LLM tokens):
 *      - `extractRichSqliteDashboardContext()` harvests portfolio KPIs, Value Streams (never guessed),
 *        ecosystems, burn-down trends, daily diffs (`daily_diffs`), CISA SSVC matrix, aging buckets,
 *        Top High-Leverage Packages / Parent BOMs, CWE distribution, LLM ROI telemetry (`llm_invocations`),
 *        Operations/Resilience (`dead_letter_queue`, `durable_workflows`, `flaky_tests_registry`,
 *        `verified_codemods`), OODA pass history (`analysis_remediation_passes`), Regulatory Posture,
 *        and per-repo Evidence Bundles — fault-tolerantly skipping any table not present in older DBs!
 *      - 4 Ready-to-Present Presets: `executive` | `ciso-risk` | `engineering-delivery` | `ai-roi-ops`
 *      - Fully Composable `DashboardSpec` JSON selecting from 14 data-bound widgets + 3 visual themes
 *        (`editorial-ivory` | `obsidian-slate` | `cobalt-brief`) + scope filters + executive commentary.
 *
 *   2. Bounded Inferential Path (Inference on Top — Zero Hallucinated Numbers & Zero XSS):
 *      - `buildDashboardGenerationPacket()` emits a 3-zone KV-cache packet describing the live SQLite
 *        context schema & aggregate stats so an LLM can author either a declarative `DashboardSpec` JSON
 *        OR a bespoke custom HTML layout bound to `window.__FOSS_SQLITE_CONTEXT__`.
 *      - `validateCustomDashboardSpec()` verifies declarative specs strictly before 0-error rendering.
 *      - `validateAndHydrateCustomDashboardHtml()` enforces a hard air-gap & security Policy Fence on
 *        custom LLM-authored HTML (blocks external CDN scripts/styles, blocks `eval`/`new Function`/
 *        external network exfiltration, syntax-checks inline `<script>` via Node `vm.Script`, and
 *        safely hydrates the live reconciled SQLite JSON context!).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { DatabaseSync } from 'node:sqlite';
import {
  buildExecutiveDashboardData,
  parseValueStreamMapFile
} from './executive-dashboard.mjs';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import { applySotaSqlitePragmas } from './sqlite-optimizer.mjs';

export const DASHBOARD_THEMES = Object.freeze({
  'editorial-ivory': {
    label: 'Institutional Editorial Ivory',
    bg: '#F6F4EE',
    surface: '#FFFFFF',
    surfaceAlt: '#FAF8F3',
    ink: '#111827',
    muted: '#556070',
    border: '#E3DDD1',
    headerBg: '#0D1B2A',
    headerBg2: '#162B42',
    accent: '#B08A44'
  },
  'obsidian-slate': {
    label: 'Boardroom Obsidian Dark',
    bg: '#0A111D',
    surface: '#121C2D',
    surfaceAlt: '#172338',
    ink: '#F1F5F9',
    muted: '#94A3B8',
    border: '#23334C',
    headerBg: '#060B14',
    headerBg2: '#102038',
    accent: '#D4AF37'
  },
  'cobalt-brief': {
    label: 'CISO Cobalt Precision',
    bg: '#F2F5F9',
    surface: '#FFFFFF',
    surfaceAlt: '#F8FAFC',
    ink: '#0F172A',
    muted: '#475569',
    border: '#CBD5E1',
    headerBg: '#0B2545',
    headerBg2: '#134074',
    accent: '#0284C7'
  }
});

export const AVAILABLE_WIDGETS = Object.freeze([
  { id: 'kpi-strip', title: 'Executive KPI Strip', description: 'Top-level coverage, Critical/High/KEV, 3-tier split, 3-7d forecast, and token ROI cards.' },
  { id: 'executive-commentary', title: 'Executive Briefing Notes', description: 'Structured senior takeaways, highlights, or action directives.' },
  { id: 'value-stream-leaderboard', title: 'Value Stream / Stack Leaderboard', description: 'Value Stream RAG table (when supplemented) or Ecosystem & Build Posture matrix.' },
  { id: 'burndown-trend', title: 'Portfolio Burn-Down Trend (SVG)', description: 'Multi-day Open Critical/High vs. Cleared CVEs interactive line/area chart.' },
  { id: 'tier-delivery-bars', title: '3-Tier PR-Ready Delivery Breakdown', description: 'Stacked Tier 1 Quick Wins / Tier 2 Major / Tier 3 No-Fix-EOL bars.' },
  { id: 'velocity-blockers', title: '3-7 Day Fix Velocity & Blockers', description: 'Effort bucket breakdown + active blockers (Quarantine, Parent BOM, EOL, Build Fail).' },
  { id: 'ssvc-matrix', title: 'CISA SSVC Priority Matrix', description: 'Breakdown of ACT (Out-of-Cycle), ATTEND (3d), TRACK* (7d), and TRACK findings.' },
  { id: 'aging-buckets', title: 'Vulnerability Aging Buckets', description: 'Open CVE age distribution: 0-7d, 8-30d, 31-90d, and >90d SLA breach risk.' },
  { id: 'daily-diff-delta', title: 'Daily Diff & Regression Tracker', description: 'Day T vs T-1 NEW_DISCLOSURE, NEW_DEPENDENCY_COMMIT, RESOLVED, ESCALATED, BUILD_REGRESSED.' },
  { id: 'bom-package-leverage', title: 'High-Leverage Packages & CWE Concentration', description: 'Top packages affecting multiple apps (1 fix -> N apps) plus top CWE categories.' },
  { id: 'llm-roi-breakdown', title: 'Computation vs. Inference Token ROI', description: 'Breakdown of LLM invocations, model tiers, tokens, cost USD, and KV-cache savings.' },
  { id: 'ops-dlq-health', title: 'Harness Operations, DLQ & Distillation Flywheel', description: 'Durable workflows, Dead Letter Queue health, flaky tests quarantined, distilled codemods & OODA pass recovery.' },
  { id: 'app-explorer', title: 'Application Status Table', description: 'Searchable per-application scorecard with build verification, severity counts, and Sonatype IQ links.' },
  { id: 'cve-explorer', title: 'CVE ID Breakdown Explorer', description: 'Searchable, filterable CVE inventory across severity, tier, KEV, SSVC, and remediation status.' }
]);

const VALID_WIDGET_IDS = new Set(AVAILABLE_WIDGETS.map((w) => w.id));

export const DASHBOARD_PRESETS = Object.freeze({
  executive: {
    id: 'executive',
    title: 'FOSS Remediation Executive Command',
    subtitle: 'Overall portfolio posture, 3-tier PR delivery, 3-7 day fix velocity, and value-stream readiness',
    theme: 'editorial-ivory',
    audience: 'Senior Leadership / MD / Engineering Heads',
    sections: [
      { id: 'kpi-strip', span: 2 },
      { id: 'value-stream-leaderboard', span: 1 },
      { id: 'burndown-trend', span: 1 },
      { id: 'tier-delivery-bars', span: 1 },
      { id: 'velocity-blockers', span: 1 },
      { id: 'app-explorer', span: 2 },
      { id: 'cve-explorer', span: 2 }
    ]
  },
  'ciso-risk': {
    id: 'ciso-risk',
    title: 'CISO & AppSec Vulnerability Risk Briefing',
    subtitle: 'CISA SSVC actionability, KEV/Critical aging, daily regressions, and CWE concentration',
    theme: 'cobalt-brief',
    audience: 'CISO / InfoSec / HKMA Risk Committee',
    sections: [
      { id: 'kpi-strip', span: 2 },
      { id: 'ssvc-matrix', span: 1 },
      { id: 'aging-buckets', span: 1 },
      { id: 'daily-diff-delta', span: 1 },
      { id: 'burndown-trend', span: 1 },
      { id: 'bom-package-leverage', span: 2 },
      { id: 'cve-explorer', span: 2 }
    ]
  },
  'engineering-delivery': {
    id: 'engineering-delivery',
    title: 'Engineering Delivery & PR-Ready Sprint Board',
    subtitle: 'Tier-1 quick wins, high-leverage package upgrades, 3-7 day sprint capacity, and build verification',
    theme: 'editorial-ivory',
    audience: 'Tech Leads / Platform & App Engineering Squads',
    sections: [
      { id: 'kpi-strip', span: 2 },
      { id: 'tier-delivery-bars', span: 1 },
      { id: 'velocity-blockers', span: 1 },
      { id: 'bom-package-leverage', span: 1 },
      { id: 'value-stream-leaderboard', span: 1 },
      { id: 'app-explorer', span: 2 },
      { id: 'cve-explorer', span: 2 }
    ]
  },
  'ai-roi-ops': {
    id: 'ai-roi-ops',
    title: 'AI Harness FinOps, Token ROI & Resilience Console',
    subtitle: 'Computation-first 0-token automation, LLM tier spend & KV-cache savings, DLQ, and distillation flywheel',
    theme: 'obsidian-slate',
    audience: 'Platform Architecture / FinOps / SRE',
    sections: [
      { id: 'kpi-strip', span: 2 },
      { id: 'llm-roi-breakdown', span: 1 },
      { id: 'ops-dlq-health', span: 1 },
      { id: 'daily-diff-delta', span: 1 },
      { id: 'burndown-trend', span: 1 },
      { id: 'app-explorer', span: 2 }
    ]
  }
});

function safeQueryAll(db, sql, params = []) {
  try {
    return db.prepare(sql).all(...params);
  } catch {
    return [];
  }
}

function safeQueryGet(db, sql, params = []) {
  try {
    return db.prepare(sql).get(...params) || null;
  } catch {
    return null;
  }
}

function hasTable(db, tableName) {
  return Boolean(
    safeQueryGet(db, `SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name=?`, [tableName])
  );
}

/**
 * Extracts ALL rich structured context from `foss-ledger.sqlite` (or any reconciled legacy/foreign DB)
 * strictly read-only, gracefully tolerating absent optional tables across all schema versions!
 */
export async function extractRichSqliteDashboardContext(
  dbOrPath,
  {
    snapshotDate = null,
    taskType = 'foss-remediation',
    filterValueStream = null,
    filterEcosystem = null,
    minSeverity = null,
    onlyOpen = false,
    valueStreamMapPath = null,
    valueStreamOverlay = null,
    explicitPlan = null,
    schemaReasonerCallback = null,
    ragPolicyPath = null,
    ragThresholds = null
  } = {}
) {
  const overlay = valueStreamOverlay || (valueStreamMapPath ? parseValueStreamMapFile(valueStreamMapPath) : []);
  const base = await buildExecutiveDashboardData(dbOrPath, {
    snapshotDate,
    taskType,
    filterValueStream,
    valueStreamOverlay: overlay,
    explicitPlan,
    schemaReasonerCallback,
    ragPolicyPath,
    ragThresholds
  });

  // Apply optional post-filters cleanly (ecosystem, minSeverity, onlyOpen)
  const sevRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
  const minRank = minSeverity ? (sevRank[String(minSeverity).toUpperCase()] ?? 0) : 0;
  let scopedApps = base.applications || [];
  let scopedFindings = base.findings || [];

  if (filterEcosystem) {
    const ecoNorm = String(filterEcosystem).toLowerCase();
    scopedApps = scopedApps.filter((a) => String(a.ecosystem || '').toLowerCase() === ecoNorm);
    const appSet = new Set(scopedApps.map((a) => a.applicationId));
    scopedFindings = scopedFindings.filter((f) => appSet.has(f.applicationId));
  }
  if (minRank > 0) {
    scopedFindings = scopedFindings.filter((f) => (sevRank[String(f.severity || 'UNKNOWN').toUpperCase()] ?? 0) >= minRank);
  }
  if (onlyOpen) {
    scopedFindings = scopedFindings.filter((f) => !f.cleared);
  }

  // 1. Derive rich analytical aggregations directly from reconciled findings (works even on foreign/flat DBs!)
  const ssvcCounts = { ACT: 0, ATTEND: 0, TRACK_STAR: 0, TRACK: 0, UNCLASSIFIED: 0 };
  const agingBuckets = [
    { bucket: '0-7 days', min: 0, max: 7, count: 0, criticalHigh: 0 },
    { bucket: '8-30 days', min: 8, max: 30, count: 0, criticalHigh: 0 },
    { bucket: '31-90 days', min: 31, max: 90, count: 0, criticalHigh: 0 },
    { bucket: '> 90 days (SLA Risk)', min: 91, max: Infinity, count: 0, criticalHigh: 0 }
  ];
  const pkgLeverageMap = new Map();
  const cweMap = new Map();

  for (const f of scopedFindings) {
    const dec = String(f.ssvcDecision || '').toUpperCase().replace('*', '_STAR');
    if (ssvcCounts[dec] !== undefined) ssvcCounts[dec] += 1;
    else if (f.kev) ssvcCounts.ACT += 1;
    else if (f.severity === 'CRITICAL') ssvcCounts.ATTEND += 1;
    else if (f.severity === 'HIGH') ssvcCounts.TRACK_STAR += 1;
    else ssvcCounts.TRACK += 1;

    if (!f.cleared) {
      const age = Math.max(0, Number(f.ageDays || 0));
      const b = agingBuckets.find((x) => age >= x.min && age <= x.max) || agingBuckets[0];
      b.count += 1;
      if (f.severity === 'CRITICAL' || f.severity === 'HIGH') b.criticalHigh += 1;
    }

    const pkg = String(f.packageKey || '-');
    if (pkg && pkg !== '-') {
      let rec = pkgLeverageMap.get(pkg);
      if (!rec) {
        rec = { packageKey: pkg, apps: new Set(), cves: new Set(), openCount: 0, totalCount: 0, highestSev: 'UNKNOWN', hasKev: false };
        pkgLeverageMap.set(pkg, rec);
      }
      rec.apps.add(f.applicationId);
      rec.cves.add(f.cveId);
      rec.totalCount += 1;
      if (!f.cleared) rec.openCount += 1;
      if (f.kev) rec.hasKev = true;
      if ((sevRank[f.severity] ?? 0) > (sevRank[rec.highestSev] ?? 0)) rec.highestSev = f.severity;
    }

    const cwe = f.cwe ? String(f.cwe).toUpperCase() : null;
    if (cwe) {
      cweMap.set(cwe, (cweMap.get(cwe) || 0) + 1);
    }
  }

  const packageLeverage = Array.from(pkgLeverageMap.values())
    .map((r) => ({
      packageKey: r.packageKey,
      affectedApps: r.apps.size,
      distinctCves: r.cves.size,
      openFindings: r.openCount,
      totalFindings: r.totalCount,
      highestSeverity: r.highestSev,
      hasKev: r.hasKev
    }))
    .sort((a, b) => (b.affectedApps - a.affectedApps) || (b.openFindings - a.openFindings) || (b.totalFindings - a.totalFindings))
    .slice(0, 15);

  const topCwes = Array.from(cweMap.entries())
    .map(([cwe, count]) => ({ cwe, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  // 2. Harvest rich auxiliary SQLite tables (strictly read-only, 100% fault-tolerant on older/foreign DBs!)
  const richSqliteExtras = {
    dailyDiff: { available: false, snapshotDate: base.meta.snapshotDate, summary: {}, recentItems: [] },
    llmRoi: { available: false, totalCalls: 0, totalTokens: 0, cachedTokens: 0, totalCostUsd: 0, cacheSavingsUsd: 0, byComponent: [], byTier: [] },
    operations: {
      dlq: { pending: 0, resolved: 0, dismissed: 0, total: 0, topPatterns: [] },
      workflows: { total: 0, completed: 0, running: 0, failed: 0 },
      flakyTestsQuarantined: 0,
      distilledCodemods: { totalRules: 0, totalReuses: 0, topRules: [] },
      oodaPasses: { totalPasses: 0, dynamicPivots: 0, topPivots: [] },
      evidenceBundlesCount: 0
    },
    tablesPresent: []
  };

  let db = null;
  let owned = false;
  if (typeof dbOrPath === 'string') {
    db = new DatabaseSync(path.resolve(dbOrPath), { readOnly: true });
    applySotaSqlitePragmas(db, { readonly: true });
    owned = true;
  } else if (dbOrPath && typeof dbOrPath.prepare === 'function') {
    db = dbOrPath;
  }

  if (db) {
    try {
      const targetDate = base.meta.snapshotDate;
      richSqliteExtras.tablesPresent = safeQueryAll(
        db,
        `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
      ).map((r) => r.name);

      // Daily Diffs (`daily_diffs`)
      if (hasTable(db, 'daily_diffs')) {
        const diffSummaryRows = safeQueryAll(
          db,
          `SELECT diff_type, COUNT(*) AS cnt FROM daily_diffs WHERE snapshot_date = ? AND task_type = ? GROUP BY diff_type`,
          [targetDate, taskType]
        );
        const diffSummary = {};
        for (const r of diffSummaryRows) diffSummary[r.diff_type] = Number(r.cnt || 0);
        const recentDiffs = safeQueryAll(
          db,
          `SELECT application_id, finding_id, diff_type, cause_classification, curr_severity, curr_kev
           FROM daily_diffs WHERE snapshot_date = ? AND task_type = ?
           ORDER BY curr_kev DESC, diff_type ASC LIMIT 30`,
          [targetDate, taskType]
        );
        richSqliteExtras.dailyDiff = {
          available: diffSummaryRows.length > 0,
          snapshotDate: targetDate,
          summary: diffSummary,
          recentItems: recentDiffs.map((r) => ({
            applicationId: r.application_id,
            findingId: r.finding_id,
            diffType: r.diff_type,
            cause: r.cause_classification || null,
            severity: r.curr_severity || 'UNKNOWN',
            kev: Boolean(r.curr_kev)
          }))
        };
      }

      // LLM Invocation ROI Telemetry (`llm_invocations`)
      if (hasTable(db, 'llm_invocations')) {
        const byComp = safeQueryAll(
          db,
          `SELECT component, model_tier, COUNT(*) AS calls,
                  SUM(total_tokens) AS tokens, SUM(cached_tokens) AS cached,
                  ROUND(SUM(estimated_cost_usd), 4) AS cost_usd,
                  ROUND(SUM(cache_savings_usd), 4) AS savings_usd,
                  ROUND(AVG(latency_ms), 0) AS avg_latency_ms,
                  SUM(CASE WHEN succeeded = 1 THEN 1 ELSE 0 END) AS succeeded_calls
           FROM llm_invocations
           WHERE task_type = ?
           GROUP BY component, model_tier
           ORDER BY cost_usd DESC, calls DESC`,
          [taskType]
        );
        const byTierMap = new Map();
        let totalCalls = 0, totalTokens = 0, cachedTokens = 0, totalCostUsd = 0, cacheSavingsUsd = 0;
        for (const r of byComp) {
          const calls = Number(r.calls || 0);
          const toks = Number(r.tokens || 0);
          const cToks = Number(r.cached || 0);
          const cost = Number(r.cost_usd || 0);
          const sav = Number(r.savings_usd || 0);
          totalCalls += calls;
          totalTokens += toks;
          cachedTokens += cToks;
          totalCostUsd += cost;
          cacheSavingsUsd += sav;
          const tKey = r.model_tier || 'UNKNOWN';
          const prev = byTierMap.get(tKey) || { tier: tKey, calls: 0, tokens: 0, costUsd: 0, savingsUsd: 0 };
          prev.calls += calls;
          prev.tokens += toks;
          prev.costUsd = Number((prev.costUsd + cost).toFixed(4));
          prev.savingsUsd = Number((prev.savingsUsd + sav).toFixed(4));
          byTierMap.set(tKey, prev);
        }
        richSqliteExtras.llmRoi = {
          available: totalCalls > 0,
          totalCalls,
          totalTokens,
          cachedTokens,
          cacheHitPct: totalTokens > 0 ? Number(((cachedTokens * 100) / totalTokens).toFixed(1)) : 0,
          totalCostUsd: Number(totalCostUsd.toFixed(4)),
          cacheSavingsUsd: Number(cacheSavingsUsd.toFixed(4)),
          byComponent: byComp.map((r) => ({
            component: r.component,
            modelTier: r.model_tier,
            calls: Number(r.calls || 0),
            tokens: Number(r.tokens || 0),
            cachedTokens: Number(r.cached || 0),
            costUsd: Number(r.cost_usd || 0),
            savingsUsd: Number(r.savings_usd || 0),
            avgLatencyMs: Number(r.avg_latency_ms || 0),
            successPct: Number(r.calls || 0) > 0 ? Number(((Number(r.succeeded_calls || 0) * 100) / Number(r.calls)).toFixed(1)) : 100
          })),
          byTier: Array.from(byTierMap.values())
        };
      }

      // Operations & Resilience (DLQ, Durable Workflows, Flaky Tests, Distilled Codemods, OODA Passes, Evidence Bundles)
      if (hasTable(db, 'dead_letter_queue')) {
        const dlqRows = safeQueryAll(db, `SELECT status, COUNT(*) AS cnt FROM dead_letter_queue GROUP BY status`);
        const patRows = safeQueryAll(
          db,
          `SELECT failure_pattern, COUNT(*) AS cnt FROM dead_letter_queue WHERE status = 'PENDING_TRIAGE' GROUP BY failure_pattern ORDER BY cnt DESC LIMIT 6`
        );
        for (const r of dlqRows) {
          const cnt = Number(r.cnt || 0);
          richSqliteExtras.operations.dlq.total += cnt;
          if (r.status === 'PENDING_TRIAGE') richSqliteExtras.operations.dlq.pending += cnt;
          else if (r.status === 'RESOLVED') richSqliteExtras.operations.dlq.resolved += cnt;
          else if (r.status === 'DISMISSED') richSqliteExtras.operations.dlq.dismissed += cnt;
        }
        richSqliteExtras.operations.dlq.topPatterns = patRows.map((p) => ({ pattern: p.failure_pattern || 'UNKNOWN', count: Number(p.cnt || 0) }));
      }
      if (hasTable(db, 'durable_workflows')) {
        const wfRows = safeQueryAll(db, `SELECT status, COUNT(*) AS cnt FROM durable_workflows GROUP BY status`);
        for (const r of wfRows) {
          const cnt = Number(r.cnt || 0);
          richSqliteExtras.operations.workflows.total += cnt;
          if (r.status === 'COMPLETED') richSqliteExtras.operations.workflows.completed += cnt;
          else if (r.status === 'RUNNING') richSqliteExtras.operations.workflows.running += cnt;
          else richSqliteExtras.operations.workflows.failed += cnt;
        }
      }
      if (hasTable(db, 'flaky_tests_registry')) {
        const ft = safeQueryGet(db, `SELECT COUNT(*) AS cnt FROM flaky_tests_registry WHERE status = 'QUARANTINED'`);
        richSqliteExtras.operations.flakyTestsQuarantined = Number(ft?.cnt || 0);
      }
      if (hasTable(db, 'verified_codemods')) {
        const cmCols = new Set(safeQueryAll(db, `PRAGMA table_info(verified_codemods)`).map((c) => c.name));
        const countCol = cmCols.has('hit_count') ? 'hit_count' : cmCols.has('reuse_count') ? 'reuse_count' : null;
        const countExpr = countCol ? `COALESCE(SUM(${countCol}), 0)` : '0';
        const cmAgg = safeQueryGet(db, `SELECT COUNT(*) AS rules, ${countExpr} AS reuses FROM verified_codemods`);
        const topCm = safeQueryAll(
          db,
          `SELECT rule_id, ecosystem, package_key, ${countCol ? countCol : '0'} AS reuses FROM verified_codemods ORDER BY reuses DESC LIMIT 6`
        );
        richSqliteExtras.operations.distilledCodemods = {
          totalRules: Number(cmAgg?.rules || 0),
          totalReuses: Number(cmAgg?.reuses || 0),
          topRules: topCm.map((r) => ({ ruleId: r.rule_id, ecosystem: r.ecosystem, packageKey: r.package_key, reuseCount: Number(r.reuses || 0) }))
        };
      }
      if (hasTable(db, 'analysis_remediation_passes')) {
        const passAgg = safeQueryGet(
          db,
          `SELECT COUNT(*) AS total, SUM(CASE WHEN pivot_directive IS NOT NULL AND pivot_directive != '' THEN 1 ELSE 0 END) AS pivots FROM analysis_remediation_passes`
        );
        const topPivots = safeQueryAll(
          db,
          `SELECT pivot_directive, COUNT(*) AS cnt FROM analysis_remediation_passes WHERE pivot_directive IS NOT NULL AND pivot_directive != '' GROUP BY pivot_directive ORDER BY cnt DESC LIMIT 6`
        );
        richSqliteExtras.operations.oodaPasses = {
          totalPasses: Number(passAgg?.total || 0),
          dynamicPivots: Number(passAgg?.pivots || 0),
          topPivots: topPivots.map((r) => ({ pivot: r.pivot_directive, count: Number(r.cnt || 0) }))
        };
      }
      if (hasTable(db, 'repo_evidence_bundles')) {
        const eb = safeQueryGet(db, `SELECT COUNT(DISTINCT repo_slug) AS cnt FROM repo_evidence_bundles`);
        richSqliteExtras.operations.evidenceBundlesCount = Number(eb?.cnt || 0);
      }
    } finally {
      if (owned) {
        try {
          db.close();
        } catch {
          // ignore
        }
      }
    }
  }

  return {
    ...base,
    meta: {
      ...base.meta,
      filtersApplied: {
        valueStream: filterValueStream || null,
        ecosystem: filterEcosystem || null,
        minSeverity: minSeverity || null,
        onlyOpen: Boolean(onlyOpen)
      }
    },
    applications: scopedApps,
    findings: scopedFindings,
    ssvcMatrix: ssvcCounts,
    agingBuckets,
    packageLeverage,
    topCwes,
    richSqliteExtras
  };
}

/**
 * Builds a 3-Zone KV-Cache-Friendly LLM Dashboard Authoring Packet describing the live
 * SQLite context so an LLM can generate either:
 *   - `outputMode: 'spec'`: a declarative `DashboardSpec` JSON (100% immune to hallucinated numbers)
 *   - `outputMode: 'custom-html'`: bespoke standalone HTML/CSS/SVG reading `window.__FOSS_SQLITE_CONTEXT__`
 */
export function buildDashboardGenerationPacket({
  richContext,
  userPrompt = 'Generate a senior executive remediation status dashboard',
  outputMode = 'spec',
  passNumber = 1,
  priorPolicyFenceRejected = false
} = {}) {
  const staticPrefix = [
    '[SQLITE RICH-CONTEXT DASHBOARD AUTHORING PACKET — STATIC PREFIX]',
    'Role: Executive Cyber Visualization & Frontend Architect.',
    'Core Rules:',
    '  1. ZERO external CDN scripts, fonts, or stylesheets (100% air-gapped banking HTML).',
    '  2. NEVER guess or invent value streams when `meta.hasValueStreamData === false`.',
    '  3. NEVER guess or invent RAG status (RED/AMBER/GREEN) when `meta.hasRagPolicy === false` — RAG thresholds must be aligned with senior leadership first.',
    '  4. NEVER invent metrics or fabricate CVE counts — bind strictly to the real SQLite context below.',
    outputMode === 'custom-html'
      ? '  5. Return complete standalone HTML reading live data from `window.__FOSS_SQLITE_CONTEXT__` (or `<script id="foss-dashboard-data" type="application/json">`). NO `eval()`, NO `new Function()`, NO external `fetch()`.'
      : `  5. Return strictly JSON matching DashboardSpec: { "title": "...", "subtitle": "...", "theme": "editorial-ivory|obsidian-slate|cobalt-brief", "executiveCommentary": ["..."], "sections": [{ "id": "<widgetId>", "span": 1|2 }] } using ONLY widget IDs: ${AVAILABLE_WIDGETS.map((w) => w.id).join(', ')}.`
  ].join('\n');

  const sharedWidgetCatalog = [
    '--- AVAILABLE DATA-BOUND WIDGETS & PRESETS ---',
    `Presets: ${Object.keys(DASHBOARD_PRESETS).join(', ')}`,
    ...AVAILABLE_WIDGETS.map((w) => `  - ${w.id}: ${w.description}`)
  ].join('\n');

  const k = richContext?.overallKpis || {};
  const volatileContext = [
    '--- LIVE SQLITE CONTEXT SUMMARY (GROUND TRUTH) ---',
    `User Goal: ${String(userPrompt || '').slice(0, 400)}`,
    `Snapshot Date: ${richContext?.meta?.snapshotDate || 'N/A'} | Available Dates: ${(richContext?.meta?.availableDates || []).length} | Has Value Stream Data: ${Boolean(richContext?.meta?.hasValueStreamData)} | Has Senior-Aligned RAG Policy: ${Boolean(richContext?.meta?.hasRagPolicy)}`,
    `SQLite Tables Present: ${(richContext?.richSqliteExtras?.tablesPresent || []).join(', ') || 'reconciled-projection'}`,
    `Overall KPIs: appsScanned=${k.appsScanned ?? 0}, buildVerificationPct=${k.buildVerificationPct ?? 0}%, totalCves=${k.totalCves ?? 0}, clearedCves=${k.clearedCves ?? 0}, openCritical=${k.openCritical ?? 0}, openHigh=${k.openHigh ?? 0}, openKev=${k.openKev ?? 0}, zeroTokenPct=${k.zeroTokenAutomationPct ?? 0}%, llmCostUsd=$${k.totalEstimatedCostUsd ?? 0}`,
    `3-Tier Split: T1=${richContext?.tierSplit?.tier1QuickWins ?? 0} (${richContext?.tierSplit?.tier1Pct ?? 0}%), T2=${richContext?.tierSplit?.tier2MajorUpgrades ?? 0}, T3=${richContext?.tierSplit?.tier3NoFixEol ?? 0}`,
    `3-7d Forecast: 3d=${richContext?.fixForecast?.fixable3dCount ?? 0}, 7d=${richContext?.fixForecast?.fixable7dCount ?? 0}, openDevHours=${richContext?.fixForecast?.estimatedDevHoursOpen ?? 0}`,
    `SSVC Matrix: ACT=${richContext?.ssvcMatrix?.ACT ?? 0}, ATTEND=${richContext?.ssvcMatrix?.ATTEND ?? 0}, TRACK*=${richContext?.ssvcMatrix?.TRACK_STAR ?? 0}, TRACK=${richContext?.ssvcMatrix?.TRACK ?? 0}`,
    `Value Streams (${(richContext?.valueStreams || []).length}): ${(richContext?.valueStreams || []).map((v) => `${v.valueStream}${richContext?.meta?.hasRagPolicy && v.rag?.configured ? `[${v.rag.code}]` : `(${v.openCritical}C/${v.openHigh}H)`}`).join(', ') || 'NOT_SUPPLEMENTED_YET'}`,
    `Top Packages by App Leverage: ${(richContext?.packageLeverage || []).slice(0, 5).map((p) => `${p.packageKey}(${p.affectedApps} apps)`).join(', ') || 'none'}`,
    `Daily Diff Available: ${Boolean(richContext?.richSqliteExtras?.dailyDiff?.available)} | LLM ROI Rows: ${(richContext?.richSqliteExtras?.llmRoi?.byComponent || []).length} | DLQ Pending: ${richContext?.richSqliteExtras?.operations?.dlq?.pending ?? 0} | Distilled Codemods: ${richContext?.richSqliteExtras?.operations?.distilledCodemods?.totalRules ?? 0}`
  ].join('\n');

  const compactPromptDigest = [staticPrefix, sharedWidgetCatalog, volatileContext].join('\n\n');
  const modelRouting = selectModelForTask({
    component: 'dashboard_authoring',
    passNumber,
    priorPolicyFenceRejected
  });

  return {
    schemaVersion: '1.0',
    outputMode,
    userPrompt,
    modelRouting,
    staticPrefixHash: crypto.createHash('sha256').update(staticPrefix).digest('hex').slice(0, 16),
    estimatedTokens: estimateTokensFromText(compactPromptDigest),
    availablePresets: Object.keys(DASHBOARD_PRESETS),
    availableWidgets: AVAILABLE_WIDGETS,
    contextSummary: {
      snapshotDate: richContext?.meta?.snapshotDate || null,
      hasValueStreamData: Boolean(richContext?.meta?.hasValueStreamData),
      overallKpis: k,
      tierSplit: richContext?.tierSplit || {},
      ssvcMatrix: richContext?.ssvcMatrix || {},
      tablesPresent: richContext?.richSqliteExtras?.tablesPresent || []
    },
    compactPromptDigest
  };
}

/**
 * Deterministically validates a declarative `DashboardSpec` JSON (human or LLM-authored)
 * before compiling HTML.
 */
export function validateCustomDashboardSpec(spec) {
  const violations = [];
  if (!spec || typeof spec !== 'object') {
    return { valid: false, violations: ['DashboardSpec must be a JSON object.'], sanitizedSpec: null };
  }
  const presetBase = DASHBOARD_PRESETS[spec.preset] || DASHBOARD_PRESETS.executive;
  const theme = spec.theme ? String(spec.theme) : presetBase.theme;
  if (!DASHBOARD_THEMES[theme]) {
    violations.push(`Unknown theme "${theme}". Allowed: ${Object.keys(DASHBOARD_THEMES).join(', ')}.`);
  }
  const rawSections = Array.isArray(spec.sections) ? spec.sections : presetBase.sections;
  if (rawSections.length === 0) {
    violations.push('sections[] must include at least 1 valid widget.');
  }
  const cleanSections = [];
  for (const s of rawSections) {
    const id = typeof s === 'string' ? s : s?.id;
    if (!VALID_WIDGET_IDS.has(id)) {
      violations.push(`Unknown widget id "${id}". Allowed: ${Array.from(VALID_WIDGET_IDS).join(', ')}.`);
      continue;
    }
    cleanSections.push({
      id,
      span: Number(s?.span) === 1 ? 1 : Number(s?.span) === 2 ? 2 : ['kpi-strip', 'executive-commentary', 'app-explorer', 'cve-explorer'].includes(id) ? 2 : 1,
      title: s?.title ? String(s.title).slice(0, 100) : null
    });
  }
  const commentary = Array.isArray(spec.executiveCommentary)
    ? spec.executiveCommentary.map((c) => String(c || '').trim()).filter(Boolean).slice(0, 8)
    : [];
  if (commentary.length > 0 && !cleanSections.some((s) => s.id === 'executive-commentary')) {
    cleanSections.splice(cleanSections[0]?.id === 'kpi-strip' ? 1 : 0, 0, { id: 'executive-commentary', span: 2, title: 'Executive Briefing Notes' });
  }

  return {
    valid: violations.length === 0,
    violations,
    sanitizedSpec:
      violations.length === 0
        ? {
            preset: spec.preset || spec.id || 'custom',
            title: String(spec.title || presetBase.title).slice(0, 120),
            subtitle: String(spec.subtitle || presetBase.subtitle).slice(0, 220),
            audience: String(spec.audience || presetBase.audience || 'Executive Stakeholders').slice(0, 100),
            theme,
            executiveCommentary: commentary,
            sections: cleanSections
          }
        : null
  };
}

function serializeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function escHtml(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Renders a brand-new, self-contained, zero-CDN HTML dashboard from ANY validated `DashboardSpec`
 * (or built-in preset) bound directly to the full rich SQLite context!
 */
export function renderCustomDashboardHtml(richContext, specOrPreset = 'executive', { mode = 'static' } = {}) {
  const rawSpec =
    typeof specOrPreset === 'string'
      ? DASHBOARD_PRESETS[specOrPreset] || DASHBOARD_PRESETS.executive
      : specOrPreset || DASHBOARD_PRESETS.executive;
  const check = validateCustomDashboardSpec(rawSpec);
  if (!check.valid) {
    throw new Error(`Invalid DashboardSpec: ${check.violations.join('; ')}`);
  }
  const spec = check.sanitizedSpec;
  const th = DASHBOARD_THEMES[spec.theme] || DASHBOARD_THEMES['editorial-ivory'];
  const payload = serializeJsonForScript({ context: richContext, spec });

  return `<!DOCTYPE html>
<html lang="en" data-mode="${mode === 'live' ? 'live' : 'static'}" data-preset="${escHtml(spec.preset)}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escHtml(spec.title)}</title>
<style>
:root {
  --bg: ${th.bg};
  --surface: ${th.surface};
  --surface-alt: ${th.surfaceAlt};
  --ink: ${th.ink};
  --muted: ${th.muted};
  --border: ${th.border};
  --header-bg: ${th.headerBg};
  --header-bg-2: ${th.headerBg2};
  --accent: ${th.accent};
  --emerald: #0F766E;
  --emerald-bg: rgba(15, 118, 110, 0.14);
  --amber: #B45309;
  --amber-bg: rgba(180, 83, 9, 0.14);
  --crimson: #B91C1C;
  --crimson-bg: rgba(185, 28, 28, 0.16);
  --tier1: #0F766E;
  --tier2: #D97706;
  --tier3: #DC2626;
  --font-display: 'Iowan Old Style', 'Palatino Linotype', Georgia, serif;
  --font-sans: 'Segoe UI Variable', 'SF Pro Text', 'Aptos', -apple-system, BlinkMacSystemFont, sans-serif;
  --font-mono: 'JetBrains Mono', 'Cascadia Code', ui-monospace, SFMono-Regular, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font-family: var(--font-sans); line-height: 1.45; }
.masthead {
  background: radial-gradient(circle at 86% 18%, rgba(212, 175, 55, 0.18), transparent 45%),
              linear-gradient(125deg, var(--header-bg) 0%, var(--header-bg-2) 100%);
  color: #F8FAFC;
  border-bottom: 2px solid var(--accent);
  padding: 20px 28px 18px;
}
.masthead-inner, .container { max-width: 1420px; margin: 0 auto; }
.masthead-inner { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px; }
.kicker { font-family: var(--font-mono); font-size: 11px; letter-spacing: 0.12em; text-transform: uppercase; color: #D7B97A; margin-bottom: 4px; }
h1 { font-family: var(--font-display); font-size: 26px; font-weight: 600; margin: 0; }
.subtitle { font-size: 13px; color: #CBD5E1; margin-top: 4px; }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.btn, .sel {
  font-family: var(--font-sans); font-size: 12.5px; font-weight: 600;
  padding: 7px 12px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.22);
  background: rgba(255,255,255,0.09); color: #F8FAFC; cursor: pointer;
}
.sel option { color: #111827; background: #FFFFFF; }
.container { padding: 20px 28px 48px; }
.board-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.span-2 { grid-column: span 2; }
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 16px 18px; box-shadow: 0 2px 12px rgba(13, 27, 42, 0.05);
}
.panel-head { display: flex; justify-content: space-between; align-items: baseline; gap: 10px; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 12px; }
.panel-title { font-family: var(--font-display); font-size: 18px; font-weight: 600; margin: 0; }
.panel-sub { font-size: 12px; color: var(--muted); }
.kpi-strip { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; }
.kpi-box { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
.kpi-label { font-family: var(--font-mono); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 5px; }
.kpi-val { font-family: var(--font-mono); font-size: 25px; font-weight: 700; font-variant-numeric: tabular-nums; }
.kpi-sub { font-size: 11.5px; color: var(--muted); margin-top: 4px; }
.rag { display: inline-flex; align-items: center; gap: 6px; font-family: var(--font-mono); font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 999px; }
.rag-RED { background: var(--crimson-bg); color: var(--crimson); }
.rag-AMBER { background: var(--amber-bg); color: var(--amber); }
.rag-GREEN { background: var(--emerald-bg); color: var(--emerald); }
.bar-track { display: flex; height: 10px; border-radius: 999px; overflow: hidden; background: var(--border); }
.bar-t1 { background: var(--tier1); }
.bar-t2 { background: var(--tier2); }
.bar-t3 { background: var(--tier3); }
.pill-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
.pill { font-family: var(--font-mono); font-size: 11.5px; padding: 5px 10px; border-radius: 6px; background: var(--surface-alt); border: 1px solid var(--border); }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th { text-align: left; font-family: var(--font-mono); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 8px; border-bottom: 1px solid var(--border); }
td { padding: 8px; border-bottom: 1px solid var(--border); }
.num { font-family: var(--font-mono); font-variant-numeric: tabular-nums; text-align: right; }
.mono { font-family: var(--font-mono); font-size: 11.5px; }
.scroll { overflow-x: auto; max-height: 440px; overflow-y: auto; }
.notice { padding: 9px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); color: var(--muted); font-size: 12px; margin-bottom: 14px; }
.vs-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.vs-btn { padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface); color: var(--ink); font-size: 12px; font-weight: 600; cursor: pointer; }
.vs-btn.active { background: var(--header-bg); color: #FFF; border-color: var(--header-bg); }
.input-ctrl { font-size: 12.5px; padding: 6px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface-alt); color: var(--ink); margin-bottom: 10px; min-width: 240px; }
@media (max-width: 1080px) { .board-grid { grid-template-columns: 1fr; } .span-2 { grid-column: span 1; } .kpi-strip { grid-template-columns: repeat(2, 1fr); } }
@media print { .toolbar, .vs-bar, .input-ctrl { display: none !important; } .scroll { max-height: none; overflow: visible; } .card { box-shadow: none; break-inside: avoid; } }
</style>
</head>
<body>
<header class="masthead">
  <div class="masthead-inner">
    <div>
      <div class="kicker">${escHtml(spec.audience)} · Preset: ${escHtml(spec.preset)} · Snapshot: <span id="snapLbl"></span></div>
      <h1>${escHtml(spec.title)}</h1>
      <div class="subtitle">${escHtml(spec.subtitle)}</div>
    </div>
    <div class="toolbar">
      <select class="sel" id="presetSwitcher" style="display:none" aria-label="Switch Dashboard Lens">
        <option value="executive">Executive Command</option>
        <option value="ciso-risk">CISO Risk & SSVC</option>
        <option value="engineering-delivery">Engineering Delivery</option>
        <option value="ai-roi-ops">AI ROI & Ops</option>
      </select>
      <button class="btn" id="btnCsv">Export CSV</button>
      <button class="btn" id="btnPrint">Print PDF</button>
    </div>
  </div>
</header>

<main class="container">
  <div id="vsArea"></div>
  <div class="board-grid" id="boardGrid"></div>
</main>

<script id="foss-dashboard-data" type="application/json">${payload}</script>
<script>
(function () {
  const MODE = document.documentElement.getAttribute('data-mode') || 'static';
  const BUNDLE = JSON.parse(document.getElementById('foss-dashboard-data').textContent || '{}');
  window.__FOSS_SQLITE_CONTEXT__ = BUNDLE.context || {};
  const CTX = BUNDLE.context || {};
  const SPEC = BUNDLE.spec || { sections: [] };
  let activeVs = null;
  let cveQuery = '';

  function esc(v) {
    return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function ragHtml(r) {
    if (!CTX.meta || !CTX.meta.hasRagPolicy || !r || !r.configured || r.code === 'UNSET') return '';
    return '<span class="rag rag-' + esc(r.code) + '">' + esc(r.label || r.code) + '</span>';
  }
  function appsScoped() {
    const a = CTX.applications || [];
    if (!activeVs || !CTX.meta || !CTX.meta.hasValueStreamData) return a;
    return a.filter(function (x) { return (x.valueStream || 'Unassigned') === activeVs; });
  }
  function findingsScoped() {
    const f = CTX.findings || [];
    if (!activeVs || !CTX.meta || !CTX.meta.hasValueStreamData) return f;
    const s = new Set(appsScoped().map(function (a) { return a.applicationId; }));
    return f.filter(function (x) { return s.has(x.applicationId); });
  }

  function renderWidget(sec) {
    const k = CTX.overallKpis || {};
    const t = CTX.tierSplit || {};
    const fc = CTX.fixForecast || {};
    const ex = CTX.richSqliteExtras || {};
    const title = sec.title || null;

    if (sec.id === 'kpi-strip') {
      const rBadge = ragHtml(CTX.ragStatus);
      return '<div class="kpi-strip">' +
        '<div class="kpi-box"><div class="kpi-label">Scan Coverage & Build</div><div class="kpi-val">' + esc(k.scanCoveragePct ?? 100) + '%</div><div class="kpi-sub">' + (rBadge ? rBadge + ' · ' : '') + esc(k.appsScanned || 0) + ' apps (' + esc(k.buildVerificationPct ?? 100) + '% built)</div></div>' +
        '<div class="kpi-box"><div class="kpi-label">Open Critical / High</div><div class="kpi-val" style="color:' + ((k.openCritical || 0) > 0 ? 'var(--crimson)' : 'var(--emerald)') + '">' + esc(k.openCriticalHigh || 0) + '</div><div class="kpi-sub">' + esc(k.openCritical || 0) + ' Crit · ' + esc(k.openHigh || 0) + ' High · <strong>' + esc(k.openKev || 0) + ' KEV</strong></div></div>' +
        '<div class="kpi-box"><div class="kpi-label">3-Tier Quick Wins</div><div class="kpi-val" style="color:var(--tier1)">' + esc(t.tier1Pct || 0) + '%</div><div class="kpi-sub">T1:' + esc(t.tier1QuickWins || 0) + ' · T2:' + esc(t.tier2MajorUpgrades || 0) + ' · T3:' + esc(t.tier3NoFixEol || 0) + '</div></div>' +
        '<div class="kpi-box"><div class="kpi-label">3-7 Day Fixable</div><div class="kpi-val">' + esc(fc.fixable3dCount || 0) + ' / ' + esc(fc.fixable7dCount || 0) + '</div><div class="kpi-sub">3d / 7d sprint · ' + esc(fc.estimatedDevHoursOpen || 0) + 'h est.</div></div>' +
        '<div class="kpi-box"><div class="kpi-label">0-Token ROI & Cost</div><div class="kpi-val">' + esc(k.zeroTokenAutomationPct ?? 100) + '%</div><div class="kpi-sub">Cleared ' + esc(k.clearanceRatePct ?? 100) + '% · $' + esc(Number(k.totalEstimatedCostUsd || 0).toFixed(2)) + '</div></div>' +
      '</div>';
    }

    if (sec.id === 'executive-commentary') {
      const items = (SPEC.executiveCommentary || []).map(function (c) { return '<li style="margin-bottom:6px">' + esc(c) + '</li>'; }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'Executive Briefing Notes') + '</h2><span class="panel-sub">Grounded in SQLite snapshot ' + esc(CTX.meta && CTX.meta.snapshotDate) + '</span></div>' +
        '<ul style="margin:0;padding-left:18px;font-size:13px">' + (items || '<li>No custom commentary supplied.</li>') + '</ul>';
    }

    if (sec.id === 'value-stream-leaderboard') {
      const hasVs = Boolean(CTX.meta && CTX.meta.hasValueStreamData);
      const showRag = Boolean(CTX.meta && CTX.meta.hasRagPolicy);
      const list = hasVs ? (CTX.valueStreams || []) : (CTX.ecosystems || []);
      const hdr = hasVs ? 'Value Stream Status' : 'Ecosystem & Stack Posture';
      const rows = list.map(function (r) {
        const nm = hasVs ? r.valueStream : r.ecosystem;
        const tot = Math.max(1, (r.tier1Count || 0) + (r.tier2Count || 0) + (r.tier3Count || 0));
        return '<tr><td><strong>' + esc(nm) + '</strong> <span class="mono" style="color:var(--muted)">(' + r.appsCount + ' apps)</span></td>' + (showRag ? '<td>' + ragHtml(r.rag) + '</td>' : '') + '<td class="num">' + r.openCritical + '/' + r.openHigh + '</td><td class="num">' + r.clearanceRatePct + '%</td><td><div class="bar-track"><div class="bar-t1" style="width:' + ((r.tier1Count*100)/tot) + '%"></div><div class="bar-t2" style="width:' + ((r.tier2Count*100)/tot) + '%"></div><div class="bar-t3" style="width:' + ((r.tier3Count*100)/tot) + '%"></div></div></td></tr>';
      }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || hdr) + '</h2><span class="panel-sub">' + (hasVs ? 'Explicit SQLite value_stream rollups' : 'Overall stats grouped by stack') + '</span></div>' +
        '<div class="scroll"><table><thead><tr><th>' + (hasVs ? 'Value Stream' : 'Ecosystem') + '</th>' + (showRag ? '<th>RAG</th>' : '') + '<th class="num">Open C/H</th><th class="num">Cleared</th><th>3-Tier</th></tr></thead><tbody>' + (rows || '<tr><td colspan="5">No data</td></tr>') + '</tbody></table></div>';
    }

    if (sec.id === 'burndown-trend') {
      const hist = CTX.trendHistory || [];
      const W = 520, H = 190, pL = 34, pR = 14, pT = 14, pB = 26;
      const maxY = Math.max(1, ...hist.map(function (d) { return Math.max(d.openCriticalHigh || 0, d.clearedCves || 0); }));
      const x = function (i) { return hist.length <= 1 ? W / 2 : pL + (i * (W - pL - pR)) / (hist.length - 1); };
      const y = function (v) { return H - pB - ((Number(v || 0) / maxY) * (H - pT - pB)); };
      const pOpen = hist.map(function (d, i) { return (i === 0 ? 'M' : 'L') + x(i).toFixed(1) + ',' + y(d.openCriticalHigh).toFixed(1); }).join(' ');
      const pClr = hist.map(function (d, i) { return (i === 0 ? 'M' : 'L') + x(i).toFixed(1) + ',' + y(d.clearedCves).toFixed(1); }).join(' ');
      const pts = hist.map(function (d, i) {
        return '<circle cx="' + x(i).toFixed(1) + '" cy="' + y(d.openCriticalHigh).toFixed(1) + '" r="4" fill="var(--crimson)" />' +
               '<circle cx="' + x(i).toFixed(1) + '" cy="' + y(d.clearedCves).toFixed(1) + '" r="4" fill="var(--emerald)" />';
      }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'Portfolio Burn-Down Trend') + '</h2><span class="panel-sub">' + hist.length + ' snapshot(s)</span></div>' +
        '<svg viewBox="0 0 ' + W + ' ' + H + '" width="100%" height="190">' +
        (hist.length > 1 ? '<path d="' + pOpen + '" fill="none" stroke="var(--crimson)" stroke-width="2.4" />' : '') +
        (hist.length > 1 ? '<path d="' + pClr + '" fill="none" stroke="var(--emerald)" stroke-width="2.4" />' : '') +
        pts + '</svg>';
    }

    if (sec.id === 'tier-delivery-bars') {
      const tot = Math.max(1, (t.tier1QuickWins || 0) + (t.tier2MajorUpgrades || 0) + (t.tier3NoFixEol || 0));
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || '3-Tier PR-Ready Delivery Split') + '</h2><span class="panel-sub">Tier 1 vs Tier 2 (Major) vs Tier 3 (No-Fix/EOL)</span></div>' +
        '<div style="margin-bottom:10px"><div style="display:flex;justify-content:space-between;font-size:12.5px"><span>Tier 1: Quick Wins (Dead Removal + Minor + OpenVEX)</span><strong class="mono">' + (t.tier1QuickWins || 0) + ' (' + (t.tier1Pct || 0) + '%)</strong></div><div class="bar-track"><div class="bar-t1" style="width:' + (((t.tier1QuickWins||0)*100)/tot) + '%"></div></div></div>' +
        '<div style="margin-bottom:10px"><div style="display:flex;justify-content:space-between;font-size:12.5px"><span>Tier 2: Track D Major Upgrades (Includes Tier 1)</span><strong class="mono">' + (t.tier2MajorUpgrades || 0) + ' (' + (t.tier2Pct || 0) + '%)</strong></div><div class="bar-track"><div class="bar-t2" style="width:' + (((t.tier2MajorUpgrades||0)*100)/tot) + '%"></div></div></div>' +
        '<div><div style="display:flex;justify-content:space-between;font-size:12.5px"><span>Tier 3: Track E No-Fix / EOL (Includes Tier 1 Only)</span><strong class="mono">' + (t.tier3NoFixEol || 0) + ' (' + (t.tier3Pct || 0) + '%)</strong></div><div class="bar-track"><div class="bar-t3" style="width:' + (((t.tier3NoFixEol||0)*100)/tot) + '%"></div></div></div>';
    }

    if (sec.id === 'velocity-blockers') {
      const bks = (fc.effortBuckets || []).map(function (b) {
        return '<div style="display:flex;justify-content:space-between;font-size:12px;padding:4px 0;border-bottom:1px solid var(--border)"><span>' + esc(b.label) + '</span><span class="mono">' + b.openCount + ' open (' + b.devHours + 'h)</span></div>';
      }).join('');
      const bl = (CTX.blockers || []).map(function (b) { return '<span class="pill">' + esc(b.category) + ': <strong>' + b.count + '</strong></span>'; }).join('') || '<span class="pill" style="color:var(--emerald)">0 Active Blockers</span>';
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || '3-7 Day Fix Velocity & Blockers') + '</h2><span class="panel-sub">' + esc(fc.estimatedDevHoursOpen || 0) + 'h open effort</span></div>' + bks + '<div class="pill-row">' + bl + '</div>';
    }

    if (sec.id === 'ssvc-matrix') {
      const s = CTX.ssvcMatrix || {};
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'CISA SSVC Priority Matrix') + '</h2><span class="panel-sub">Actionable exploitation urgency</span></div>' +
        '<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px">' +
        '<div class="kpi-box"><div class="kpi-label">ACT (Immediate)</div><div class="kpi-val" style="color:var(--crimson)">' + esc(s.ACT || 0) + '</div></div>' +
        '<div class="kpi-box"><div class="kpi-label">ATTEND (3d)</div><div class="kpi-val" style="color:var(--amber)">' + esc(s.ATTEND || 0) + '</div></div>' +
        '<div class="kpi-box"><div class="kpi-label">TRACK* (7d)</div><div class="kpi-val">' + esc(s.TRACK_STAR || 0) + '</div></div>' +
        '<div class="kpi-box"><div class="kpi-label">TRACK (Routine)</div><div class="kpi-val" style="color:var(--emerald)">' + esc(s.TRACK || 0) + '</div></div>' +
        '</div>';
    }

    if (sec.id === 'aging-buckets') {
      const ab = CTX.agingBuckets || [];
      const maxA = Math.max(1, ...ab.map(function (x) { return x.count || 0; }));
      const bars = ab.map(function (b) {
        return '<div style="margin-bottom:8px"><div style="display:flex;justify-content:space-between;font-size:12px"><span>' + esc(b.bucket) + '</span><span class="mono">' + b.count + ' open (' + b.criticalHigh + ' C/H)</span></div>' +
          '<div class="bar-track"><div class="' + (b.min >= 31 ? 'bar-t3' : b.min >= 8 ? 'bar-t2' : 'bar-t1') + '" style="width:' + ((b.count*100)/maxA) + '%"></div></div></div>';
      }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'Open Vulnerability Aging Buckets') + '</h2><span class="panel-sub">SLA breach exposure</span></div>' + bars;
    }

    if (sec.id === 'daily-diff-delta') {
      const dd = ex.dailyDiff || {};
      const sum = dd.summary || {};
      const pills = Object.keys(sum).length
        ? Object.entries(sum).map(function (kv) { return '<span class="pill">' + esc(kv[0]) + ': <strong>' + kv[1] + '</strong></span>'; }).join('')
        : '<span class="pill">First baseline snapshot (no prior daily_diffs yet)</span>';
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'Daily Diff (Day T vs T-1)') + '</h2><span class="panel-sub">New disclosures, resolutions & regressions</span></div><div class="pill-row">' + pills + '</div>';
    }

    if (sec.id === 'bom-package-leverage') {
      const pkgs = (CTX.packageLeverage || []).slice(0, 8).map(function (p) {
        return '<tr><td class="mono"><strong>' + esc(p.packageKey) + '</strong></td><td class="num">' + p.affectedApps + '</td><td class="num">' + p.distinctCves + '</td><td class="num">' + p.openFindings + '/' + p.totalFindings + '</td><td class="mono">' + esc(p.highestSeverity) + (p.hasKev ? ' (KEV)' : '') + '</td></tr>';
      }).join('');
      const cwes = (CTX.topCwes || []).map(function (c) { return '<span class="pill">' + esc(c.cwe) + ': <strong>' + c.count + '</strong></span>'; }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'High-Leverage Packages & CWE Concentration') + '</h2><span class="panel-sub">Fix 1 shared library -> clear N apps</span></div>' +
        '<div class="scroll"><table><thead><tr><th>Package</th><th class="num">Apps</th><th class="num">CVEs</th><th class="num">Open/Tot</th><th>Severity</th></tr></thead><tbody>' + (pkgs || '<tr><td colspan="5">No package data</td></tr>') + '</tbody></table></div>' +
        (cwes ? '<div class="pill-row">' + cwes + '</div>' : '');
    }

    if (sec.id === 'llm-roi-breakdown') {
      const roi = ex.llmRoi || {};
      const rows = (roi.byComponent || []).map(function (r) {
        return '<tr><td class="mono">' + esc(r.component) + '</td><td class="mono">' + esc(r.modelTier) + '</td><td class="num">' + r.calls + '</td><td class="num">' + r.tokens + '</td><td class="num">$' + r.costUsd.toFixed(4) + '</td><td class="num">$' + r.savingsUsd.toFixed(4) + '</td></tr>';
      }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'LLM Token ROI & KV-Cache Savings') + '</h2><span class="panel-sub">Calls: ' + (roi.totalCalls || 0) + ' · Cache Hit: ' + (roi.cacheHitPct || 0) + '% · Saved: $' + Number(roi.cacheSavingsUsd || 0).toFixed(4) + '</span></div>' +
        '<div class="scroll"><table><thead><tr><th>Component</th><th>Tier</th><th class="num">Calls</th><th class="num">Tokens</th><th class="num">Cost</th><th class="num">Saved</th></tr></thead><tbody>' + (rows || '<tr><td colspan="6">100% Zero-Token Computational run (0 LLM invocations recorded)</td></tr>') + '</tbody></table></div>';
    }

    if (sec.id === 'ops-dlq-health') {
      const ops = ex.operations || {};
      const dlq = ops.dlq || {};
      const wf = ops.workflows || {};
      const cm = ops.distilledCodemods || {};
      const ooda = ops.oodaPasses || {};
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'Harness Operations, DLQ & Distillation Flywheel') + '</h2><span class="panel-sub">Durable execution & 0-token reuse</span></div>' +
        '<div class="pill-row">' +
          '<span class="pill">Durable Workflows: <strong>' + (wf.completed || 0) + '/' + (wf.total || 0) + '</strong></span>' +
          '<span class="pill">DLQ Pending: <strong>' + (dlq.pending || 0) + '</strong> (Resolved: ' + (dlq.resolved || 0) + ')</span>' +
          '<span class="pill">Distilled Codemods: <strong>' + (cm.totalRules || 0) + '</strong> rules (' + (cm.totalReuses || 0) + ' 0-tok reuses)</span>' +
          '<span class="pill">OODA Passes: <strong>' + (ooda.totalPasses || 0) + '</strong> (' + (ooda.dynamicPivots || 0) + ' pivots)</span>' +
          '<span class="pill">Quarantined Flaky Tests: <strong>' + (ops.flakyTestsQuarantined || 0) + '</strong></span>' +
          '<span class="pill">Repo Evidence Bundles: <strong>' + (ops.evidenceBundlesCount || 0) + '</strong></span>' +
        '</div>';
    }

    if (sec.id === 'app-explorer') {
      const apps = appsScoped();
      const showVs = Boolean(CTX.meta && CTX.meta.hasValueStreamData);
      const showRag = Boolean(CTX.meta && CTX.meta.hasRagPolicy);
      const rows = apps.map(function (a) {
        return '<tr><td><strong>' + esc(a.appName) + '</strong></td>' + (showVs ? '<td>' + esc(a.valueStream || 'Unassigned') + '</td>' : '') + '<td class="mono">' + esc(a.ecosystem) + '</td>' + (showRag ? '<td>' + ragHtml(a.rag) + '</td>' : '') + '<td class="mono">' + (a.buildVerified ? 'PASS' : 'CHECK') + '</td><td class="num">' + a.openCritical + '/' + a.openHigh + '/' + a.openMedium + '/' + a.openLow + '</td><td class="num">' + a.clearanceRatePct + '%</td></tr>';
      }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'Applications (' + apps.length + ')') + '</h2><span class="panel-sub">Per-application health scorecard</span></div>' +
        '<div class="scroll"><table><thead><tr><th>Application</th>' + (showVs ? '<th>Value Stream</th>' : '') + '<th>Ecosystem</th>' + (showRag ? '<th>RAG</th>' : '') + '<th>Build</th><th class="num">Open C/H/M/L</th><th class="num">Cleared</th></tr></thead><tbody>' + (rows || '<tr><td colspan="7">No apps</td></tr>') + '</tbody></table></div>';
    }

    if (sec.id === 'cve-explorer') {
      const q = cveQuery.trim().toLowerCase();
      const flist = findingsScoped().filter(function (f) {
        return !q || (f.cveId + ' ' + f.packageKey + ' ' + f.appName + ' ' + f.severity).toLowerCase().includes(q);
      });
      const rows = flist.slice(0, 300).map(function (f) {
        return '<tr><td class="mono"><strong>' + esc(f.cveId) + '</strong>' + (f.kev ? ' [KEV]' : '') + '</td><td>' + esc(f.appName) + '</td><td class="mono">' + esc(f.packageKey) + ' (' + esc(f.installedVersion) + ' -> ' + esc(f.targetVersion || 'N/A') + ')</td><td class="mono">' + esc(f.severity) + '</td><td class="mono">Tier ' + esc(f.tierNumber) + '</td><td class="mono">' + (f.cleared ? 'CLEARED' : esc(f.status)) + '</td></tr>';
      }).join('');
      return '<div class="panel-head"><h2 class="panel-title">' + esc(title || 'CVE ID Breakdown (' + flist.length + ')') + '</h2><span class="panel-sub">Complete SQLite finding inventory</span></div>' +
        '<input class="input-ctrl" id="cveSearch" type="search" placeholder="Filter CVE ID, package, app, severity..." value="' + esc(cveQuery) + '" />' +
        '<div class="scroll"><table><thead><tr><th>CVE ID</th><th>App</th><th>Package</th><th>Severity</th><th>Tier</th><th>Status</th></tr></thead><tbody>' + (rows || '<tr><td colspan="6">No findings</td></tr>') + '</tbody></table></div>';
    }
    return '';
  }

  function render() {
    document.getElementById('snapLbl').textContent = (CTX.meta && CTX.meta.snapshotDate) || 'N/A';
    const sw = document.getElementById('presetSwitcher');
    if (MODE === 'live') {
      sw.style.display = 'inline-block';
      sw.value = SPEC.preset || 'executive';
      sw.onchange = function () { window.location.search = '?preset=' + encodeURIComponent(sw.value); };
    }
    const vsArea = document.getElementById('vsArea');
    if (CTX.meta && CTX.meta.hasValueStreamData) {
      const btns = ['<button class="vs-btn ' + (!activeVs ? 'active' : '') + '" data-v="">All Value Streams</button>'];
      for (const v of CTX.valueStreams || []) {
        btns.push('<button class="vs-btn ' + (activeVs === v.valueStream ? 'active' : '') + '" data-v="' + esc(v.valueStream) + '">' + esc(v.valueStream) + ' (' + v.openCritical + 'C/' + v.openHigh + 'H)</button>');
      }
      vsArea.innerHTML = '<div class="vs-bar">' + btns.join('') + '</div>';
      vsArea.querySelectorAll('.vs-btn').forEach(function (b) {
        b.onclick = function () { activeVs = b.getAttribute('data-v') || null; render(); };
      });
    } else {
      vsArea.innerHTML = '<div class="notice"><strong>Portfolio Stats Mode:</strong> Value stream metadata is not supplemented yet — displaying real SQLite statistics without guessed groupings.</div>';
    }

    const grid = document.getElementById('boardGrid');
    grid.innerHTML = (SPEC.sections || []).map(function (sec) {
      const cls = sec.span === 2 ? 'card span-2' : 'card';
      return '<section class="' + cls + '">' + renderWidget(sec) + '</section>';
    }).join('');

    const inp = document.getElementById('cveSearch');
    if (inp) {
      inp.oninput = function (e) { cveQuery = e.target.value; render(); document.getElementById('cveSearch').focus(); };
    }
  }

  document.getElementById('btnPrint').onclick = function () { window.print(); };
  document.getElementById('btnCsv').onclick = function () {
    const rows = [['cve_id', 'application_id', 'package', 'severity', 'tier', 'status', 'cleared']];
    for (const f of findingsScoped()) rows.push([f.cveId, f.applicationId, f.packageKey, f.severity, 'Tier ' + f.tierNumber, f.status, f.cleared ? 'YES' : 'NO']);
    const csv = rows.map(function (r) { return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(','); }).join('\\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
    a.download = 'foss-dashboard-' + (SPEC.preset || 'custom') + '.csv';
    a.click();
  };

  render();
})();
</script>
</body>
</html>
`;
}

/**
 * Deterministic Air-Gap, Security & Syntax Policy Fence for bespoke custom HTML dashboards
 * authored by a user or LLM. Safely hydrates live SQLite context (`window.__FOSS_SQLITE_CONTEXT__`)
 * and verifies inline `<script>` syntax with Node `vm.Script` BEFORE saving!
 */
export function validateAndHydrateCustomDashboardHtml(rawHtml, richContext) {
  const html = String(rawHtml || '');
  const violations = [];

  if (!/<html[\s>]|<!doctype\s+html/i.test(html)) {
    violations.push('Custom dashboard must be a complete HTML document (<!DOCTYPE html> / <html>).');
  }
  // Air-gap banking invariant: block external CDN scripts, stylesheets, iframes, or external data fetches
  if (/<(?:script|iframe|embed|object)[^>]+src\s*=\s*["']https?:\/\//i.test(html)) {
    violations.push('Air-Gap Policy Fence: external HTTP(S) <script>/<iframe> src blocked — dashboards must be 100% self-contained.');
  }
  if (/<link[^>]+href\s*=\s*["']https?:\/\//i.test(html)) {
    violations.push('Air-Gap Policy Fence: external HTTP(S) <link> stylesheet/font blocked — use zero-CDN embedded CSS.');
  }
  if (/\beval\s*\(|\bnew\s+Function\s*\(/i.test(html)) {
    violations.push('Security Policy Fence: dynamic code execution (`eval` / `new Function`) is forbidden.');
  }
  if (/\bfetch\s*\(\s*["'`]https?:\/\//i.test(html)) {
    violations.push('Security Policy Fence: external network `fetch("http...")` calls are forbidden in offline dashboards.');
  }

  // Syntax-verify every inline JS <script> block (excluding application/json blocks)
  const scriptRe = /<script([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    const attrs = m[1] || '';
    const body = m[2] || '';
    if (/type\s*=\s*["']application\/json["']/i.test(attrs)) continue;
    if (!body.trim()) continue;
    try {
      new vm.Script(body);
    } catch (err) {
      violations.push(`Inline <script> syntax error: ${err.message}`);
    }
  }

  if (violations.length > 0) {
    return { valid: false, violations, hydratedHtml: null };
  }

  // Hydrate authoritative live SQLite context cleanly right before </head> or <body>
  const safeJson = serializeJsonForScript(richContext || {});
  const hydrationBlock =
    `\n<script id="foss-dashboard-data" type="application/json">${safeJson}</script>\n` +
    `<script>window.__FOSS_SQLITE_CONTEXT__ = JSON.parse(document.getElementById('foss-dashboard-data').textContent || '{}');</script>\n`;

  let hydratedHtml = html;
  if (/<script[^>]+id=["']foss-dashboard-data["'][^>]*>[\s\S]*?<\/script>/i.test(hydratedHtml)) {
    hydratedHtml = hydratedHtml.replace(
      /<script[^>]+id=["']foss-dashboard-data["'][^>]*>[\s\S]*?<\/script>/i,
      `<script id="foss-dashboard-data" type="application/json">${safeJson}</script>`
    );
  } else if (/<\/head>/i.test(hydratedHtml)) {
    hydratedHtml = hydratedHtml.replace(/<\/head>/i, `${hydrationBlock}</head>`);
  } else {
    hydratedHtml = `${hydrationBlock}${hydratedHtml}`;
  }

  return {
    valid: true,
    violations: [],
    hydratedHtml,
    bytes: Buffer.byteLength(hydratedHtml, 'utf8')
  };
}

/**
 * End-to-end generator: reads rich SQLite context and generates a new standalone HTML dashboard
 * via preset (`executive` | `ciso-risk` | `engineering-delivery` | `ai-roi-ops`), custom
 * declarative `DashboardSpec`, or validated bespoke custom HTML (with optional LLM callback!).
 */
export async function generateDashboardFromSqlite({
  dbPath,
  outPath,
  preset = 'executive',
  spec = null,
  customHtml = null,
  userPrompt = null,
  dashboardAuthorCallback = null,
  theme = null,
  title = null,
  subtitle = null,
  executiveCommentary = null,
  snapshotDate = null,
  taskType = 'foss-remediation',
  filterValueStream = null,
  filterEcosystem = null,
  minSeverity = null,
  onlyOpen = false,
  valueStreamMapPath = null,
  explicitPlan = null,
  schemaReasonerCallback = null,
  ragPolicyPath = null,
  ragThresholds = null
} = {}) {
  if (!dbPath) throw new Error('dbPath is required to generate dashboard HTML from SQLite');
  const richContext = await extractRichSqliteDashboardContext(dbPath, {
    snapshotDate,
    taskType,
    filterValueStream,
    filterEcosystem,
    minSeverity,
    onlyOpen,
    valueStreamMapPath,
    explicitPlan,
    schemaReasonerCallback,
    ragPolicyPath,
    ragThresholds
  });

  let finalHtml = null;
  let modeUsed = 'PRESET_COMPUTATIONAL';
  let llmInvocations = 0;

  if (customHtml) {
    const val = validateAndHydrateCustomDashboardHtml(customHtml, richContext);
    if (!val.valid) {
      throw new Error(`Custom dashboard HTML rejected by Policy Fence: ${val.violations.join('; ')}`);
    }
    finalHtml = val.hydratedHtml;
    modeUsed = 'CUSTOM_HTML_HYDRATED';
  } else if (typeof dashboardAuthorCallback === 'function' && userPrompt && !spec) {
    const pkt = buildDashboardGenerationPacket({ richContext, userPrompt, outputMode: 'spec' });
    llmInvocations += 1;
    const llmOut = await dashboardAuthorCallback(pkt);
    if (typeof llmOut === 'string') {
      const val = validateAndHydrateCustomDashboardHtml(llmOut, richContext);
      if (!val.valid) throw new Error(`LLM custom HTML rejected by Policy Fence: ${val.violations.join('; ')}`);
      finalHtml = val.hydratedHtml;
      modeUsed = 'LLM_CUSTOM_HTML_VERIFIED';
    } else {
      finalHtml = renderCustomDashboardHtml(richContext, { ...llmOut, ...(theme ? { theme } : {}), ...(title ? { title } : {}) }, { mode: 'static' });
      modeUsed = 'LLM_DECLARATIVE_SPEC';
    }
  } else {
    const baseSpec = spec
      ? { ...(DASHBOARD_PRESETS[spec.preset] || DASHBOARD_PRESETS.executive), ...spec }
      : { ...(DASHBOARD_PRESETS[preset] || DASHBOARD_PRESETS.executive) };
    if (theme) baseSpec.theme = theme;
    if (title) baseSpec.title = title;
    if (subtitle) baseSpec.subtitle = subtitle;
    if (Array.isArray(executiveCommentary) && executiveCommentary.length > 0) {
      baseSpec.executiveCommentary = executiveCommentary;
    }
    finalHtml = renderCustomDashboardHtml(richContext, baseSpec, { mode: 'static' });
    modeUsed = spec ? 'CUSTOM_DECLARATIVE_SPEC' : `PRESET_${String(preset || 'executive').toUpperCase()}`;
  }

  const absOut = path.resolve(outPath || path.join(path.dirname(path.resolve(dbPath)), `DASHBOARD_${preset || 'custom'}.html`));
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  fs.writeFileSync(absOut, finalHtml, 'utf8');

  return {
    outPath: absOut,
    bytes: Buffer.byteLength(finalHtml, 'utf8'),
    modeUsed,
    preset: spec?.preset || preset,
    llmInvocations,
    snapshotDate: richContext.meta.snapshotDate,
    hasValueStreamData: richContext.meta.hasValueStreamData,
    tablesHarvested: richContext.richSqliteExtras.tablesPresent,
    schemaHealth: richContext.schemaHealth
  };
}
