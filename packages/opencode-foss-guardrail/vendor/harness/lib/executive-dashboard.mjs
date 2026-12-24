/**
 * Hybrid Senior Executive Remediation Dashboard (Static Offline Export + Live SQLite HTTP Server)
 *
 * Shared zero-dependency editorial executive UI (no external CDN fonts/scripts; crisp inline SVGs,
 * light/dark boardroom themes, @media print board-pack styling, and CSV export) serving:
 *   - Mode 1 (`export`): Single self-contained `EXECUTIVE_DASHBOARD.html` that works 100% air-gapped via file://
 *   - Mode 2 (`serve`):  Zero-dependency `node:http` read-only server backed by live SQLite via
 *                        `sqlite-schema-reconciler.mjs` (auto-healing schema drift & foreign schemas!)
 *
 * Strict Non-Guessing Rules:
 *   1. Value Streams: NEVER guesses or synthesizes value streams when `value_stream` is not yet provided.
 *   2. RAG Status: NEVER guesses RED/AMBER/GREEN ratings by default — RAG thresholds must be aligned
 *      with senior leadership first and supplied explicitly via `--rag-policy <rag-policy.json>` or
 *      `ragThresholds`. Until then, dashboards display factual metrics only (`meta.hasRagPolicy = false`).
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { classifyRemediationTier } from './excel-exporter.mjs';
import { classifyFindingEffortAndBlocker, EFFORT_TIERS } from './executive-metrics.mjs';
import { applySotaSqlitePragmas } from './sqlite-optimizer.mjs';
import { readReconciledLedgerSnapshot } from './sqlite-schema-reconciler.mjs';

/**
 * Optional reference RAG threshold shape (NEVER applied automatically — must be aligned with
 * senior leadership and passed explicitly via `--rag-policy` or `ragThresholds`).
 */
export const DEFAULT_RAG_THRESHOLDS = null;

export function parseRagPolicyFile(policyPath) {
  if (!policyPath) return null;
  const raw = JSON.parse(fs.readFileSync(path.resolve(policyPath), 'utf8'));
  if (!raw || typeof raw !== 'object' || raw.enabled === false) return null;
  return raw;
}

export function computeRagStatus(
  { openKev = 0, openCritical = 0, openHigh = 0, buildVerificationPct = 100, clearanceRatePct = 100 } = {},
  thresholds = null
) {
  // Never guess RAG! Only classify RED/AMBER/GREEN when senior-aligned thresholds are explicitly supplied.
  if (!thresholds || typeof thresholds !== 'object' || thresholds.enabled === false) {
    return {
      configured: false,
      code: 'UNSET',
      label: 'RAG Pending Alignment',
      reason: 'RAG thresholds not configured yet; align with senior leadership before enabling.'
    };
  }

  const hasRedKev = thresholds.redOpenKevMin != null && Number(openKev) >= Number(thresholds.redOpenKevMin);
  const hasRedCrit = thresholds.redOpenCriticalMin != null && Number(openCritical) >= Number(thresholds.redOpenCriticalMin);
  const hasRedBuild = thresholds.redBuildVerifiedBelowPct != null && Number(buildVerificationPct) < Number(thresholds.redBuildVerifiedBelowPct);
  if (hasRedKev || hasRedCrit || hasRedBuild) {
    return {
      configured: true,
      code: 'RED',
      label: thresholds.redLabel || 'RED',
      reason: hasRedKev
        ? `${openKev} open CISA KEV finding(s)`
        : hasRedCrit
          ? `${openCritical} open Critical CVE(s)`
          : `Build verification at ${buildVerificationPct}% (< ${thresholds.redBuildVerifiedBelowPct}%)`
    };
  }

  const hasAmberHigh = thresholds.amberOpenHighMin != null && Number(openHigh) >= Number(thresholds.amberOpenHighMin);
  const hasAmberBuild = thresholds.amberBuildVerifiedBelowPct != null && Number(buildVerificationPct) < Number(thresholds.amberBuildVerifiedBelowPct);
  const hasAmberClear = thresholds.amberClearanceBelowPct != null && Number(clearanceRatePct) < Number(thresholds.amberClearanceBelowPct);
  if (hasAmberHigh || hasAmberBuild || hasAmberClear) {
    return {
      configured: true,
      code: 'AMBER',
      label: thresholds.amberLabel || 'AMBER',
      reason: hasAmberHigh
        ? `${openHigh} open High CVE(s)`
        : hasAmberBuild
          ? `Build verification at ${buildVerificationPct}% (< ${thresholds.amberBuildVerifiedBelowPct}%)`
          : `Clearance rate at ${clearanceRatePct}% (< ${thresholds.amberClearanceBelowPct}%)`
    };
  }

  return {
    configured: true,
    code: 'GREEN',
    label: thresholds.greenLabel || 'GREEN',
    reason: 'Meets all senior-aligned RAG thresholds'
  };
}

/**
 * Parses an optional supplemental Value Stream mapping file (CSV or JSON) for read-time overlay
 * or writable DB supplementation (`application_id` or `git_repo_url` -> `value_stream`).
 */
export function parseValueStreamMapFile(mapPath) {
  if (!mapPath) return [];
  const abs = path.resolve(mapPath);
  const raw = fs.readFileSync(abs, 'utf8').replace(/^\uFEFF/, '').trim();
  if (!raw) return [];
  if (abs.toLowerCase().endsWith('.json') || raw.startsWith('[') || raw.startsWith('{')) {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed
        .map((r) => ({
          applicationId: r.application_id || r.applicationId || r.app_id || null,
          gitRepoUrl: r.git_repo_url || r.gitRepoUrl || r.repo_url || r.repoUrl || null,
          valueStream: String(r.value_stream || r.valueStream || '').trim()
        }))
        .filter((r) => r.valueStream && (r.applicationId || r.gitRepoUrl));
    }
    return Object.entries(parsed)
      .map(([k, v]) => ({
        applicationId: /^https?:\/\//i.test(k) ? null : k,
        gitRepoUrl: /^https?:\/\//i.test(k) ? k : null,
        valueStream: String(v || '').trim()
      }))
      .filter((r) => r.valueStream);
  }

  // Simple RFC-4180 CSV parser
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];
  const splitCsv = (line) => {
    const out = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQ) {
        if (ch === '"' && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else if (ch === '"') inQ = false;
        else cur += ch;
      } else if (ch === '"') inQ = true;
      else if (ch === ',') {
        out.push(cur.trim());
        cur = '';
      } else cur += ch;
    }
    out.push(cur.trim());
    return out;
  };
  const hdrs = splitCsv(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9]+/g, '_'));
  const idxApp = hdrs.findIndex((h) => ['application_id', 'app_id', 'app_name'].includes(h));
  const idxRepo = hdrs.findIndex((h) => ['git_repo_url', 'repo_url', 'github_url'].includes(h));
  const idxVs = hdrs.findIndex((h) => ['value_stream', 'valuestream', 'value_stream_name'].includes(h));
  if (idxVs < 0) return [];
  const out = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = splitCsv(lines[i]);
    const vs = String(cols[idxVs] || '').trim();
    if (!vs) continue;
    const appId = idxApp >= 0 ? cols[idxApp] || null : null;
    const repoUrl = idxRepo >= 0 ? cols[idxRepo] || null : null;
    if (appId || repoUrl) out.push({ applicationId: appId, gitRepoUrl: repoUrl, valueStream: vs });
  }
  return out;
}

function buildValueStreamOverlayIndex(entries = []) {
  const byApp = new Map();
  const byRepo = new Map();
  for (const e of entries || []) {
    const vs = String(e?.valueStream || e?.value_stream || '').trim();
    if (!vs) continue;
    if (e.applicationId) byApp.set(String(e.applicationId).trim().toLowerCase(), vs);
    if (e.gitRepoUrl) byRepo.set(String(e.gitRepoUrl).trim().toLowerCase(), vs);
  }
  return { byApp, byRepo };
}

function round1(n) {
  return Number((Number(n) || 0).toFixed(1));
}

function aggregateDashboardModel({
  snapshotDate,
  availableDates = [],
  applications = [],
  appSnapshots = [],
  allAppSnapshots = [],
  findings = [],
  allFindings = [],
  runs = [],
  schemaHealth = null,
  valueStreamOverlay = [],
  ragThresholds = DEFAULT_RAG_THRESHOLDS,
  filterValueStream = null,
  parentBomCohorts = [],
  memoryIntelligence = null
} = {}) {
  const overlay = buildValueStreamOverlayIndex(valueStreamOverlay);
  const appMetaById = new Map();
  for (const a of applications) {
    const id = String(a.application_id || a.applicationId || a.appName || '').trim();
    if (!id) continue;
    const explicitVs =
      overlay.byApp.get(id.toLowerCase()) ||
      (a.git_repo_url ? overlay.byRepo.get(String(a.git_repo_url).trim().toLowerCase()) : null) ||
      (a.value_stream ? String(a.value_stream).trim() : null) ||
      (a.valueStream ? String(a.valueStream).trim() : null) ||
      null;
    appMetaById.set(id, {
      applicationId: id,
      appName: a.app_name || a.appName || id,
      gitRepoUrl: a.git_repo_url || a.repoUrl || '',
      ecosystem: a.ecosystem || 'unknown',
      orgUnit: a.org_unit || a.orgUnit || null,
      // Strict user rule: NEVER guess value_stream — stays null until explicitly supplied!
      valueStream: explicitVs || null,
      ownerTeam: a.owner_team || a.ownerTeam || null,
      latestIqReportUrl: a.latest_iq_report_url || a.iqReportUrl || null,
      tier: Number(a.tier || 2)
    });
  }

  // Ensure every appSnapshot has an appMeta record
  for (const s of appSnapshots) {
    const id = String(s.application_id || s.applicationId || s.appName || '').trim();
    if (!id || appMetaById.has(id)) continue;
    const explicitVs = overlay.byApp.get(id.toLowerCase()) || null;
    appMetaById.set(id, {
      applicationId: id,
      appName: s.app_name || id,
      gitRepoUrl: s.git_repo_url || '',
      ecosystem: s.ecosystem || 'unknown',
      orgUnit: null,
      valueStream: explicitVs,
      ownerTeam: null,
      latestIqReportUrl: s.iq_report_url || null,
      tier: 2
    });
  }

  // Build normalized app list for target snapshotDate
  const snapByApp = new Map();
  for (const s of appSnapshots) {
    const id = String(s.application_id || s.applicationId || '').trim();
    if (id) snapByApp.set(id, s);
  }

  const allAppIds = Array.from(new Set([...snapByApp.keys(), ...findings.map((f) => String(f.application_id || f.applicationId || '').trim()).filter(Boolean)]));
  const findingsByApp = new Map();
  for (const f of findings) {
    const id = String(f.application_id || f.applicationId || '').trim() || 'unknown-app';
    if (!findingsByApp.has(id)) findingsByApp.set(id, []);
    findingsByApp.get(id).push(f);
  }

  const normalizedApps = [];
  const normalizedFindings = [];

  for (const appId of allAppIds) {
    const meta = appMetaById.get(appId) || {
      applicationId: appId,
      appName: appId,
      gitRepoUrl: '',
      ecosystem: 'unknown',
      orgUnit: null,
      valueStream: overlay.byApp.get(appId.toLowerCase()) || null,
      ownerTeam: null,
      latestIqReportUrl: null,
      tier: 2
    };
    const snap = snapByApp.get(appId) || {};
    const rawFindings = findingsByApp.get(appId) || [];
    const buildVerified = Boolean(Number(snap.build_verified ?? snap.buildVerified ?? 0));
    const buildStatus = String(snap.build_status || snap.buildStatus || (buildVerified ? 'BUILD_PASSED' : 'UNKNOWN'));
    const iqReportUrl = snap.iq_report_url || meta.latestIqReportUrl || null;

    let openC = 0;
    let openH = 0;
    let openM = 0;
    let openL = 0;
    let openKev = 0;
    let clearedCount = 0;
    let prReadyCount = 0;
    let t1 = 0;
    let t2 = 0;
    let t3 = 0;
    let fix3d = 0;
    let fix7d = 0;
    let openDevHours = 0;

    for (const f of rawFindings) {
      const sev = String(f.severity || 'UNKNOWN').toUpperCase();
      const cleared = Boolean(Number(f.cleared ?? 0));
      const kev = Boolean(Number(f.kev ?? 0));
      const prReady = Boolean(Number(f.pr_ready ?? f.prReady ?? 0));
      const tierInfo = classifyRemediationTier(f);
      const eff =
        f.effort_tier && f.estimated_dev_hours != null
          ? {
              effortTier: f.effort_tier,
              estimatedDevHours: Number(f.estimated_dev_hours),
              blockerCategory: f.blocker_category || 'NONE'
            }
          : classifyFindingEffortAndBlocker(
              { ...f, cleared, prReady },
              { buildVerified, buildStatus }
            );

      if (tierInfo.tierNumber === 1) t1 += 1;
      else if (tierInfo.tierNumber === 2) t2 += 1;
      else t3 += 1;

      if (cleared) {
        clearedCount += 1;
      } else {
        if (sev === 'CRITICAL') openC += 1;
        else if (sev === 'HIGH') openH += 1;
        else if (sev === 'MEDIUM') openM += 1;
        else if (sev === 'LOW') openL += 1;
        if (kev) openKev += 1;
        openDevHours += Number(eff.estimatedDevHours || 0);
        if (
          eff.effortTier === EFFORT_TIERS.EASY_AUTO_PR_VERIFIED ||
          eff.effortTier === EFFORT_TIERS.EASY_OPENVEX_ATTESTATION ||
          eff.effortTier === EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK
        ) {
          fix3d += 1;
          fix7d += 1;
        } else if (eff.effortTier === EFFORT_TIERS.COMPLEX_MAJOR_UPGRADE) {
          fix7d += 1;
        }
      }
      if (prReady) prReadyCount += 1;

      normalizedFindings.push({
        cveId: String(f.finding_id || f.cveId || f.findingId || 'UNKNOWN'),
        applicationId: appId,
        appName: meta.appName,
        valueStream: meta.valueStream,
        ecosystem: meta.ecosystem,
        packageKey: f.package_key || f.packageKey || f.resource_key || '-',
        installedVersion: f.installed_version || f.installedVersion || '-',
        targetVersion: f.target_version || f.targetVersion || null,
        severity: sev,
        cvss: f.cvss != null ? Number(f.cvss) : null,
        kev,
        ssvcDecision: f.ssvc_decision || f.ssvcDecision || null,
        reachability: f.reachability || 'UNKNOWN',
        track: f.track || 'UNKNOWN',
        tierNumber: tierInfo.tierNumber,
        tierLabel: tierInfo.tierLabel,
        status: f.status || (cleared ? 'CLEARED' : 'OPEN'),
        cleared,
        prReady,
        effortTier: eff.effortTier,
        estimatedDevHours: Number(eff.estimatedDevHours || 0),
        blockerCategory: eff.blockerCategory || 'NONE',
        ageDays: Number(f.age_days ?? f.ageDays ?? 0),
        iqReportUrl: f.iq_report_url || iqReportUrl || null
      });
    }

    const totalCves = rawFindings.length || Number(snap.total_findings || 0);
    const effectiveCleared = rawFindings.length > 0 ? clearedCount : Number(snap.cleared_findings || 0);
    const openCves = Math.max(0, totalCves - effectiveCleared);
    if (rawFindings.length === 0) {
      openC = Number(snap.open_critical || 0);
      openH = Number(snap.open_high || 0);
      openM = Number(snap.open_medium || 0);
      openL = Number(snap.open_low || 0);
    }
    const clearanceRatePct = totalCves > 0 ? round1((effectiveCleared * 100) / totalCves) : 100;
    const rag = computeRagStatus(
      { openKev, openCritical: openC, openHigh: openH, buildVerificationPct: buildVerified ? 100 : 0, clearanceRatePct },
      ragThresholds
    );

    normalizedApps.push({
      applicationId: appId,
      appName: meta.appName,
      gitRepoUrl: meta.gitRepoUrl,
      ecosystem: meta.ecosystem,
      valueStream: meta.valueStream,
      orgUnit: meta.orgUnit,
      ownerTeam: meta.ownerTeam,
      buildStatus,
      buildVerified,
      iqReportUrl,
      postIqReportUrl: snap.post_iq_report_url || null,
      totalCves,
      clearedCves: effectiveCleared,
      openCves,
      clearanceRatePct,
      openCritical: openC,
      openHigh: openH,
      openMedium: openM,
      openLow: openL,
      openKev,
      tier1Count: t1,
      tier2Count: t2,
      tier3Count: t3,
      prReadyCount,
      fixable3dCount: fix3d,
      fixable7dCount: fix7d,
      estimatedDevHoursOpen: round1(openDevHours),
      durationMs: Number(snap.duration_ms || 0),
      llmTokensTotal: Number(snap.llm_tokens_total || 0),
      estimatedCostUsd: Number(snap.estimated_cost_usd || 0),
      automationTier: snap.automation_tier || 'ZERO_TOKEN_COMPUTATIONAL',
      rag
    });
  }

  // Strictly detect whether explicit value stream data has been supplied (ZERO guessing!)
  const hasValueStreamData = normalizedApps.some((a) => Boolean(a.valueStream));

  // Optional Value Stream filter (only meaningful when value stream data exists)
  const scopedApps =
    filterValueStream && hasValueStreamData
      ? normalizedApps.filter((a) => String(a.valueStream || 'Unassigned').toLowerCase() === String(filterValueStream).toLowerCase())
      : normalizedApps;
  const scopedAppSet = new Set(scopedApps.map((a) => a.applicationId));
  const scopedFindings =
    filterValueStream && hasValueStreamData
      ? normalizedFindings.filter((f) => scopedAppSet.has(f.applicationId))
      : normalizedFindings;

  // Overall portfolio KPI rollup
  const appsScanned = scopedApps.length;
  const distinctRepos = new Set(scopedApps.map((a) => a.gitRepoUrl || a.applicationId)).size;
  const buildVerifiedApps = scopedApps.filter((a) => a.buildVerified).length;
  const buildVerificationPct = appsScanned > 0 ? round1((buildVerifiedApps * 100) / appsScanned) : 100;
  const zeroTokenApps = scopedApps.filter((a) => Number(a.llmTokensTotal || 0) === 0).length;
  const zeroTokenAutomationPct = appsScanned > 0 ? round1((zeroTokenApps * 100) / appsScanned) : 100;

  const totalCves = scopedApps.reduce((s, a) => s + a.totalCves, 0);
  const clearedCves = scopedApps.reduce((s, a) => s + a.clearedCves, 0);
  const openCves = scopedApps.reduce((s, a) => s + a.openCves, 0);
  const clearanceRatePct = totalCves > 0 ? round1((clearedCves * 100) / totalCves) : 100;
  const openCritical = scopedApps.reduce((s, a) => s + a.openCritical, 0);
  const openHigh = scopedApps.reduce((s, a) => s + a.openHigh, 0);
  const openMedium = scopedApps.reduce((s, a) => s + a.openMedium, 0);
  const openLow = scopedApps.reduce((s, a) => s + a.openLow, 0);
  const openKev = scopedApps.reduce((s, a) => s + a.openKev, 0);

  const tier1Count = scopedApps.reduce((s, a) => s + a.tier1Count, 0);
  const tier2Count = scopedApps.reduce((s, a) => s + a.tier2Count, 0);
  const tier3Count = scopedApps.reduce((s, a) => s + a.tier3Count, 0);
  const prReadyCount = scopedApps.reduce((s, a) => s + a.prReadyCount, 0);
  const fixable3dCount = scopedApps.reduce((s, a) => s + a.fixable3dCount, 0);
  const fixable7dCount = scopedApps.reduce((s, a) => s + a.fixable7dCount, 0);
  const estimatedDevHoursOpen = round1(scopedApps.reduce((s, a) => s + a.estimatedDevHoursOpen, 0));
  const totalLlmTokens = scopedApps.reduce((s, a) => s + a.llmTokensTotal, 0);
  const totalEstimatedCostUsd = Number(scopedApps.reduce((s, a) => s + a.estimatedCostUsd, 0).toFixed(4));
  const avgDurationMs = appsScanned > 0 ? Math.round(scopedApps.reduce((s, a) => s + a.durationMs, 0) / appsScanned) : 0;

  const latestRun = (runs || []).find((r) => String(r.snapshot_date || '').slice(0, 10) === snapshotDate) || runs[runs.length - 1] || null;
  const catalogTotalApps = Math.max(appsScanned, Number(latestRun?.catalog_total_apps || latestRun?.total_apps || appsScanned));
  const scanCoveragePct = catalogTotalApps > 0 ? round1((appsScanned * 100) / catalogTotalApps) : 100;

  // Effort & Blocker rollups
  const effortBuckets = {
    [EFFORT_TIERS.EASY_AUTO_PR_VERIFIED]: { count: 0, openCount: 0, devHours: 0, label: 'Easy: Auto-PR Verified (Tier 1)' },
    [EFFORT_TIERS.EASY_OPENVEX_ATTESTATION]: { count: 0, openCount: 0, devHours: 0, label: 'Easy: OpenVEX Attestation' },
    [EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK]: { count: 0, openCount: 0, devHours: 0, label: 'Easy: Quick Win Needs Unblock' },
    [EFFORT_TIERS.COMPLEX_MAJOR_UPGRADE]: { count: 0, openCount: 0, devHours: 0, label: 'Complex: Major Upgrade (Tier 2)' },
    [EFFORT_TIERS.COMPLEX_NO_FIX_OR_PLATFORM]: { count: 0, openCount: 0, devHours: 0, label: 'Complex: No-Fix / EOL (Tier 3)' }
  };
  const blockerCounts = new Map();
  for (const f of scopedFindings) {
    const b = effortBuckets[f.effortTier];
    if (b) {
      b.count += 1;
      if (!f.cleared) {
        b.openCount += 1;
        b.devHours = round1(b.devHours + (f.estimatedDevHours || 0));
      }
    }
    if (!f.cleared && f.blockerCategory && f.blockerCategory !== 'NONE') {
      blockerCounts.set(f.blockerCategory, (blockerCounts.get(f.blockerCategory) || 0) + 1);
    }
  }
  const blockers = Array.from(blockerCounts.entries())
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count);

  // Value Stream rollups (ONLY built from explicit valueStream values — zero guessing!)
  const valueStreams = [];
  if (hasValueStreamData) {
    const vsMap = new Map();
    for (const app of normalizedApps) {
      const key = app.valueStream || 'Unassigned';
      if (!vsMap.has(key)) vsMap.set(key, []);
      vsMap.get(key).push(app);
    }
    for (const [vsName, list] of vsMap.entries()) {
      const vsApps = list.length;
      const vsRepos = new Set(list.map((a) => a.gitRepoUrl || a.applicationId)).size;
      const vsVerified = list.filter((a) => a.buildVerified).length;
      const vsVerifiedPct = vsApps > 0 ? round1((vsVerified * 100) / vsApps) : 100;
      const vsTotal = list.reduce((s, a) => s + a.totalCves, 0);
      const vsCleared = list.reduce((s, a) => s + a.clearedCves, 0);
      const vsOpen = list.reduce((s, a) => s + a.openCves, 0);
      const vsClearPct = vsTotal > 0 ? round1((vsCleared * 100) / vsTotal) : 100;
      const vsC = list.reduce((s, a) => s + a.openCritical, 0);
      const vsH = list.reduce((s, a) => s + a.openHigh, 0);
      const vsM = list.reduce((s, a) => s + a.openMedium, 0);
      const vsL = list.reduce((s, a) => s + a.openLow, 0);
      const vsKev = list.reduce((s, a) => s + a.openKev, 0);
      const vsT1 = list.reduce((s, a) => s + a.tier1Count, 0);
      const vsT2 = list.reduce((s, a) => s + a.tier2Count, 0);
      const vsT3 = list.reduce((s, a) => s + a.tier3Count, 0);
      const vs3d = list.reduce((s, a) => s + a.fixable3dCount, 0);
      const vs7d = list.reduce((s, a) => s + a.fixable7dCount, 0);
      const vsTeams = Array.from(new Set(list.map((a) => a.ownerTeam).filter(Boolean)));
      const rag = computeRagStatus(
        { openKev: vsKev, openCritical: vsC, openHigh: vsH, buildVerificationPct: vsVerifiedPct, clearanceRatePct: vsClearPct },
        ragThresholds
      );
      valueStreams.push({
        valueStream: vsName,
        assigned: vsName !== 'Unassigned',
        appsCount: vsApps,
        reposCount: vsRepos,
        ownerTeams: vsTeams,
        buildVerifiedApps: vsVerified,
        buildVerificationPct: vsVerifiedPct,
        totalCves: vsTotal,
        clearedCves: vsCleared,
        openCves: vsOpen,
        clearanceRatePct: vsClearPct,
        openCritical: vsC,
        openHigh: vsH,
        openMedium: vsM,
        openLow: vsL,
        openKev: vsKev,
        tier1Count: vsT1,
        tier2Count: vsT2,
        tier3Count: vsT3,
        fixable3dCount: vs3d,
        fixable7dCount: vs7d,
        rag
      });
    }
    const ragOrder = { RED: 3, AMBER: 2, GREEN: 1, UNSET: 0 };
    valueStreams.sort((a, b) => ((ragOrder[b.rag?.code] || 0) - (ragOrder[a.rag?.code] || 0)) || (b.openCritical - a.openCritical) || (b.openHigh - a.openHigh));
  }

  // Ecosystem breakdown (always valuable — and takes primary left panel when value streams aren't supplemented yet!)
  const ecoMap = new Map();
  for (const app of scopedApps) {
    const eco = app.ecosystem || 'unknown';
    if (!ecoMap.has(eco)) ecoMap.set(eco, []);
    ecoMap.get(eco).push(app);
  }
  const ecosystems = Array.from(ecoMap.entries())
    .map(([ecosystem, list]) => {
      const cnt = list.length;
      const ver = list.filter((a) => a.buildVerified).length;
      const tot = list.reduce((s, a) => s + a.totalCves, 0);
      const clr = list.reduce((s, a) => s + a.clearedCves, 0);
      const open = list.reduce((s, a) => s + a.openCves, 0);
      const c = list.reduce((s, a) => s + a.openCritical, 0);
      const h = list.reduce((s, a) => s + a.openHigh, 0);
      const kev = list.reduce((s, a) => s + a.openKev, 0);
      const verPct = cnt > 0 ? round1((ver * 100) / cnt) : 100;
      const clrPct = tot > 0 ? round1((clr * 100) / tot) : 100;
      return {
        ecosystem,
        appsCount: cnt,
        buildVerifiedApps: ver,
        buildVerificationPct: verPct,
        totalCves: tot,
        clearedCves: clr,
        openCves: open,
        clearanceRatePct: clrPct,
        openCritical: c,
        openHigh: h,
        openKev: kev,
        tier1Count: list.reduce((s, a) => s + a.tier1Count, 0),
        tier2Count: list.reduce((s, a) => s + a.tier2Count, 0),
        tier3Count: list.reduce((s, a) => s + a.tier3Count, 0),
        rag: computeRagStatus({ openKev: kev, openCritical: c, openHigh: h, buildVerificationPct: verPct, clearanceRatePct: clrPct }, ragThresholds)
      };
    })
    .sort((a, b) => (b.openCritical - a.openCritical) || (b.openHigh - a.openHigh) || (b.appsCount - a.appsCount));

  // Multi-day burn-down trend across all available dates
  const trendHistory = [];
  const datesToPlot = (availableDates.length > 0 ? availableDates : [snapshotDate]).slice(-30);
  for (const dt of datesToPlot) {
    const dtSnaps = (allAppSnapshots || []).filter((s) => {
      const matchesDt = String(s.snapshot_date || '').slice(0, 10) === dt;
      if (!matchesDt) return false;
      if (filterValueStream && hasValueStreamData) {
        return scopedAppSet.has(String(s.application_id || ''));
      }
      return true;
    });
    const tTot = dtSnaps.reduce((s, r) => s + Number(r.total_findings || 0), 0);
    const tClr = dtSnaps.reduce((s, r) => s + Number(r.cleared_findings || 0), 0);
    const tOpenC = dtSnaps.reduce((s, r) => s + Number(r.open_critical || 0), 0);
    const tOpenH = dtSnaps.reduce((s, r) => s + Number(r.open_high || 0), 0);
    trendHistory.push({
      date: dt,
      totalCves: tTot,
      clearedCves: tClr,
      openCves: Math.max(0, tTot - tClr),
      openCriticalHigh: tOpenC + tOpenH,
      openCritical: tOpenC,
      openHigh: tOpenH
    });
  }

  // Day-over-day delta vs previous snapshot
  const prevTrend = trendHistory.length >= 2 ? trendHistory[trendHistory.length - 2] : null;
  const deltaOpenCritHigh = prevTrend ? (openCritical + openHigh) - prevTrend.openCriticalHigh : null;
  const deltaCleared = prevTrend ? clearedCves - prevTrend.clearedCves : null;

  const overallRag = computeRagStatus(
    { openKev, openCritical, openHigh, buildVerificationPct, clearanceRatePct },
    ragThresholds
  );

  // Sort apps & findings by risk priority
  const sevOrder = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
  scopedApps.sort((a, b) => (b.openKev - a.openKev) || (b.openCritical - a.openCritical) || (b.openHigh - a.openHigh) || a.appName.localeCompare(b.appName));
  scopedFindings.sort((a, b) => Number(a.cleared) - Number(b.cleared) || (Number(b.kev) - Number(a.kev)) || (sevOrder[b.severity] - sevOrder[a.severity]) || a.cveId.localeCompare(b.cveId));

  const hasRagPolicy = Boolean(ragThresholds && typeof ragThresholds === 'object' && ragThresholds.enabled !== false);

  return {
    meta: {
      generatedAt: new Date().toISOString(),
      snapshotDate,
      availableDates: availableDates.length > 0 ? availableDates : [snapshotDate],
      filterValueStream: filterValueStream || null,
      hasValueStreamData,
      hasRagPolicy
    },
    schemaHealth: schemaHealth || {
      reconciled: true,
      strategy: 'IN_MEMORY_PORTFOLIO',
      topology: 'CANONICAL_LEDGER',
      llmInvocations: 0,
      tokensUsed: 0,
      warnings: []
    },
    ragStatus: overallRag,
    overallKpis: {
      appsScanned,
      catalogTotalApps,
      scanCoveragePct,
      distinctRepos,
      buildVerifiedApps,
      buildVerificationPct,
      zeroTokenApps,
      zeroTokenAutomationPct,
      totalCves,
      clearedCves,
      openCves,
      clearanceRatePct,
      openCritical,
      openHigh,
      openMedium,
      openLow,
      openCriticalHigh: openCritical + openHigh,
      openKev,
      deltaOpenCritHigh,
      deltaCleared,
      prReadyCount,
      avgDurationMs,
      totalLlmTokens,
      totalEstimatedCostUsd
    },
    tierSplit: {
      tier1QuickWins: tier1Count,
      tier2MajorUpgrades: tier2Count,
      tier3NoFixEol: tier3Count,
      tier1Pct: totalCves > 0 ? round1((tier1Count * 100) / totalCves) : 0,
      tier2Pct: totalCves > 0 ? round1((tier2Count * 100) / totalCves) : 0,
      tier3Pct: totalCves > 0 ? round1((tier3Count * 100) / totalCves) : 0
    },
    fixForecast: {
      fixable3dCount,
      fixable7dCount,
      fixable3dPctOfOpen: openCves > 0 ? round1((fixable3dCount * 100) / openCves) : 100,
      fixable7dPctOfOpen: openCves > 0 ? round1((fixable7dCount * 100) / openCves) : 100,
      estimatedDevHoursOpen,
      effortBuckets: Object.entries(effortBuckets).map(([id, v]) => ({ id, ...v }))
    },
    valueStreams,
    ecosystems,
    trendHistory,
    blockers,
    parentBomCohorts: Array.isArray(parentBomCohorts) ? parentBomCohorts : [],
    memoryIntelligence: memoryIntelligence || null,
    applications: scopedApps,
    findings: scopedFindings
  };
}

/**
 * Builds the complete Executive Dashboard data model from any SQLite database (canonical,
 * legacy v1-v10, foreign normalized, or flat single-table) through the self-healing reconciler.
 */
export async function buildExecutiveDashboardData(
  dbOrPath,
  {
    snapshotDate = null,
    taskType = 'foss-remediation',
    filterValueStream = null,
    valueStreamMapPath = null,
    valueStreamOverlay = null,
    explicitPlan = null,
    schemaReasonerCallback = null,
    ragPolicyPath = null,
    ragThresholds = null
  } = {}
) {
  const overlayEntries = valueStreamOverlay || (valueStreamMapPath ? parseValueStreamMapFile(valueStreamMapPath) : []);
  const effectiveRagThresholds = ragThresholds || (ragPolicyPath ? parseRagPolicyFile(ragPolicyPath) : null);
  const snap = await readReconciledLedgerSnapshot(dbOrPath, {
    snapshotDate,
    taskType,
    readonly: true,
    explicitPlan,
    schemaReasonerCallback
  });
  let parentBomCohorts = [];
  let memoryIntelligence = null;
  if (typeof dbOrPath === 'string' && fs.existsSync(dbOrPath)) {
    try {
      const { DatabaseSync } = await import('node:sqlite');
      const rdb = new DatabaseSync(dbOrPath, { readOnly: true });
      applySotaSqlitePragmas(rdb, { readonly: true });
      try {
        try {
          const hasMemView = rdb
            .prepare(`SELECT 1 FROM sqlite_master WHERE type = 'view' AND name = 'v_memory_health_summary'`)
            .get();
          if (hasMemView) {
            const m = rdb.prepare(`SELECT * FROM v_memory_health_summary`).get() || {};
            let cm = null;
            const hasCodemods = rdb
              .prepare(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'verified_codemods'`)
              .get();
            if (hasCodemods) {
              const cmCols = new Set(rdb.prepare(`PRAGMA table_info(verified_codemods)`).all().map((c) => c.name));
              const statusExpr = cmCols.has('status') ? `COALESCE(status, 'ACTIVE')` : `'ACTIVE'`;
              const hitsExpr = cmCols.has('hit_count') ? `COALESCE(SUM(hit_count), 0)` : `0`;
              cm = rdb
                .prepare(
                  `SELECT COUNT(*) AS total,
                          SUM(CASE WHEN ${statusExpr} = 'ACTIVE' THEN 1 ELSE 0 END) AS active,
                          SUM(CASE WHEN ${statusExpr} = 'QUARANTINED' THEN 1 ELSE 0 END) AS quarantined,
                          ${hitsExpr} AS total_hits
                   FROM verified_codemods`
                )
                .get();
            }
            memoryIntelligence = {
              totalTrajectories: Number(m.total_trajectories || 0),
              verifiedTrajectories: Number(m.verified_trajectories || 0),
              activeStrategies: Number(m.active_strategies || 0),
              quarantinedStrategies: Number(m.quarantined_strategies || 0),
              trackedRepoProfiles: Number(m.tracked_repo_profiles || 0),
              banditObservations: Number(m.total_bandit_observations || 0),
              paretoRsiProposals: Number(m.pareto_rsi_proposals || 0),
              activeCodemods: Number(cm?.active || 0),
              quarantinedCodemods: Number(cm?.quarantined || 0),
              codemodHits: Number(cm?.total_hits || 0)
            };
          }
        } catch {
          // Non-fatal on older schemas without memory views
        }
        try {
          const hasCohortTbl = rdb
            .prepare(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'parent_bom_cohorts'`)
            .get();
          if (hasCohortTbl) {
            const targetDt =
              snap.snapshotDate ||
              rdb.prepare(`SELECT MAX(snapshot_date) AS d FROM parent_bom_cohorts`).get()?.d ||
              null;
            let rows = targetDt
              ? rdb
                  .prepare(
                    `SELECT * FROM parent_bom_cohorts WHERE snapshot_date = ? ORDER BY affected_repos_count DESC, subsumed_cves_count DESC`
                  )
                  .all(targetDt)
              : [];
            if (rows.length === 0) {
              const latestCohortDt = rdb.prepare(`SELECT MAX(snapshot_date) AS d FROM parent_bom_cohorts`).get()?.d || null;
              if (latestCohortDt) {
                rows = rdb
                  .prepare(
                    `SELECT * FROM parent_bom_cohorts WHERE snapshot_date = ? ORDER BY affected_repos_count DESC, subsumed_cves_count DESC`
                  )
                  .all(latestCohortDt);
              }
            }
            parentBomCohorts = rows.map((r) => ({
              parentKey: r.parent_key,
              installedVersion: r.installed_version,
              recommendedVersion: r.recommended_version,
              availability: r.availability,
              scmRepoUrl: r.scm_repo_url,
              affectedReposCount: Number(r.affected_repos_count || 0),
              subsumedCvesCount: Number(r.subsumed_cves_count || 0),
              criticalHighCleared: Number(r.critical_high_cleared || 0),
              staleOverridesCleaned: Number(r.stale_overrides_cleaned || 0),
              canaryPassRatePct: r.canary_pass_rate_pct != null ? Number(r.canary_pass_rate_pct) : null,
              leverageMultiplier: Number(r.leverage_multiplier || 1)
            }));
          }
        } catch {
          // Non-fatal on foreign/older schemas without parent_bom_cohorts
        }
      } finally {
        rdb.close();
      }
    } catch {
      // Non-fatal if DB cannot be opened
    }
  }
  return aggregateDashboardModel({
    snapshotDate: snap.snapshotDate,
    availableDates: snap.availableDates,
    applications: snap.applications,
    appSnapshots: snap.appSnapshots,
    allAppSnapshots: snap.allAppSnapshots,
    findings: snap.findings,
    allFindings: snap.allFindings,
    runs: snap.runs,
    schemaHealth: snap.schemaHealth,
    valueStreamOverlay: overlayEntries,
    ragThresholds: effectiveRagThresholds,
    filterValueStream,
    parentBomCohorts,
    memoryIntelligence
  });
}

/**
 * Builds the exact same Executive Dashboard data model from an in-memory `portfolio-run` metrics
 * object (so `writeExecutivePortfolioSummary()` auto-emits `EXECUTIVE_DASHBOARD.html` with 0 SQLite dependency!).
 */
export function buildExecutiveDashboardDataFromPortfolio(
  metrics,
  {
    history = [],
    valueStreamOverlay = [],
    ragPolicyPath = null,
    ragThresholds = null
  } = {}
) {
  const effectiveRagThresholds = ragThresholds || (ragPolicyPath ? parseRagPolicyFile(ragPolicyPath) : null);
  const snapshotDate = String(metrics?.generatedAt || new Date().toISOString()).slice(0, 10);
  const apps = [];
  const snaps = [];
  const findings = [];

  for (const app of metrics?.apps || []) {
    const appId = app.applicationId || app.appName || 'app';
    const cves = app.cves || [];
    const cleared = cves.filter((c) => c.cleared).length;
    const openC = cves.filter((c) => !c.cleared && String(c.severity || '').toUpperCase() === 'CRITICAL').length;
    const openH = cves.filter((c) => !c.cleared && String(c.severity || '').toUpperCase() === 'HIGH').length;
    const openM = cves.filter((c) => !c.cleared && String(c.severity || '').toUpperCase() === 'MEDIUM').length;
    const openL = cves.filter((c) => !c.cleared && String(c.severity || '').toUpperCase() === 'LOW').length;

    apps.push({
      application_id: appId,
      app_name: app.appName || appId,
      git_repo_url: app.repoUrl || '',
      ecosystem: app.ecosystem || 'unknown',
      org_unit: app.orgUnit || null,
      value_stream: app.valueStream || null, // Strictly null if not provided — zero guessing!
      owner_team: app.ownerTeam || null,
      latest_iq_report_url: app.iqReportUrl || null
    });
    snaps.push({
      snapshot_date: snapshotDate,
      task_type: 'foss-remediation',
      application_id: appId,
      build_status: app.buildStatus || 'UNKNOWN',
      build_verified: app.buildVerified ? 1 : 0,
      iq_report_url: app.iqReportUrl || null,
      post_iq_report_url: app.postIqReportUrl || null,
      total_findings: cves.length,
      cleared_findings: cleared,
      open_critical: openC,
      open_high: openH,
      open_medium: openM,
      open_low: openL,
      duration_ms: Number(app.durationMs || 0),
      llm_tokens_total: Number(app.llmTokensTotal || 0),
      estimated_cost_usd: Number(app.estimatedCostUsd || 0)
    });
    for (const c of cves) {
      findings.push({
        snapshot_date: snapshotDate,
        task_type: 'foss-remediation',
        application_id: appId,
        finding_id: c.cveId || c.findingId || 'UNKNOWN',
        package_key: c.packageKey || '-',
        installed_version: c.installedVersion || '-',
        target_version: c.targetVersion || null,
        severity: c.severity || 'UNKNOWN',
        cvss: c.cvss ?? null,
        kev: c.kev ? 1 : 0,
        ssvc_decision: c.ssvcDecision || null,
        reachability: typeof c.reachability === 'object' ? c.reachability?.status || 'UNKNOWN' : c.reachability || 'UNKNOWN',
        track: c.track || 'UNKNOWN',
        status: c.status || (c.cleared ? 'CLEARED' : 'OPEN'),
        cleared: c.cleared ? 1 : 0,
        pr_ready: c.prReady ? 1 : 0,
        iq_report_url: c.iqReportUrl || c.sonatypeIqReport || app.iqReportUrl || null
      });
    }
  }

  // Incorporate multi-run history if present
  const histSnaps = [];
  const histDates = [];
  for (const h of history || []) {
    const dt = String(h.generatedAt || h.snapshotDate || '').slice(0, 10) || h.runId;
    if (!dt) continue;
    histDates.push(dt);
    histSnaps.push({
      snapshot_date: dt,
      application_id: '__portfolio__',
      total_findings: Number(h.totalCves || 0),
      cleared_findings: Number(h.clearedTotal || 0),
      open_critical: Number(h.remainingByCriticality?.CRITICAL || 0),
      open_high: Number(h.remainingByCriticality?.HIGH || 0)
    });
  }
  const availableDates = Array.from(new Set([...histDates, snapshotDate])).sort();

  return aggregateDashboardModel({
    snapshotDate,
    availableDates,
    applications: apps,
    appSnapshots: snaps,
    allAppSnapshots: histSnaps.length > 1 ? histSnaps : snaps,
    findings,
    allFindings: findings,
    runs: [{ snapshot_date: snapshotDate, catalog_total_apps: metrics?.totalApps || apps.length }],
    valueStreamOverlay,
    ragThresholds: effectiveRagThresholds,
    parentBomCohorts: metrics?.parentBomCohorts || []
  });
}

function serializeJsonSafelyForHtmlScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Renders the zero-dependency Hybrid Executive Dashboard HTML.
 *   - `mode: 'static'` embeds the full JSON payload inline for 100% offline/air-gapped viewing.
 *   - `mode: 'live'` hydrates live from `/api/dashboard` with date switching & real-time refresh.
 */
export function renderExecutiveDashboardHtml(dashboardData, { mode = 'static', title = 'FOSS Remediation Executive Command' } = {}) {
  const safeTitle = String(title || 'FOSS Remediation Executive Command')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const embeddedJson = serializeJsonSafelyForHtmlScript(dashboardData || {});

  return `<!DOCTYPE html>
<html lang="en" data-theme="light" data-mode="${mode === 'live' ? 'live' : 'static'}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${safeTitle}</title>
<style>
:root {
  --bg: #F6F4EE;
  --surface: #FFFFFF;
  --surface-alt: #FAF8F3;
  --ink: #111827;
  --ink-muted: #556070;
  --border: #E3DDD1;
  --header-bg: #0D1B2A;
  --header-bg-2: #162B42;
  --header-ink: #F8FAFC;
  --brass: #B08A44;
  --emerald: #0F766E;
  --emerald-bg: #ECFDF5;
  --amber: #B45309;
  --amber-bg: #FFFBEB;
  --crimson: #B91C1C;
  --crimson-bg: #FEF2F2;
  --slate-accent: #1E3A5F;
  --tier1: #0F766E;
  --tier2: #C27803;
  --tier3: #9B1C1C;
  --shadow: 0 1px 2px rgba(13, 27, 42, 0.06), 0 8px 24px rgba(13, 27, 42, 0.04);
  --font-display: 'Iowan Old Style', 'Palatino Linotype', 'Book Antiqua', Georgia, serif;
  --font-sans: 'Segoe UI Variable', 'SF Pro Text', 'Aptos', -apple-system, BlinkMacSystemFont, sans-serif;
  --font-mono: 'JetBrains Mono', 'Cascadia Code', ui-monospace, SFMono-Regular, Consolas, monospace;
}
[data-theme="dark"] {
  --bg: #0A111D;
  --surface: #121C2D;
  --surface-alt: #172338;
  --ink: #F1F5F9;
  --ink-muted: #94A3B8;
  --border: #23334C;
  --header-bg: #070D17;
  --header-bg-2: #11223A;
  --header-ink: #F8FAFC;
  --emerald: #2DD4BF;
  --emerald-bg: rgba(15, 118, 110, 0.18);
  --amber: #FBBF24;
  --amber-bg: rgba(180, 83, 9, 0.18);
  --crimson: #F87171;
  --crimson-bg: rgba(185, 28, 28, 0.22);
  --tier1: #14B8A6;
  --tier2: #F59E0B;
  --tier3: #EF4444;
  --shadow: 0 2px 10px rgba(0, 0, 0, 0.35);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
}
.masthead {
  background: radial-gradient(circle at 86% 14%, rgba(176, 138, 68, 0.22), transparent 42%),
              linear-gradient(125deg, var(--header-bg) 0%, var(--header-bg-2) 100%);
  color: var(--header-ink);
  border-bottom: 2px solid var(--brass);
  padding: 20px 28px 18px;
}
.masthead-inner {
  max-width: 1420px;
  margin: 0 auto;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
.brand-kicker {
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: #D7B97A;
  margin-bottom: 4px;
}
.brand-title {
  font-family: var(--font-display);
  font-size: 26px;
  font-weight: 600;
  letter-spacing: -0.01em;
  margin: 0;
}
.masthead-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 8px;
  font-size: 12.5px;
  color: #CBD5E1;
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.btn, .select-ctrl {
  font-family: var(--font-sans);
  font-size: 12.5px;
  font-weight: 600;
  padding: 7px 12px;
  border-radius: 6px;
  border: 1px solid rgba(255, 255, 255, 0.2);
  background: rgba(255, 255, 255, 0.08);
  color: #F8FAFC;
  cursor: pointer;
  transition: background 0.15s ease, transform 0.1s ease;
}
.btn:hover, .select-ctrl:hover { background: rgba(255, 255, 255, 0.16); }
.select-ctrl option { color: #111827; background: #FFFFFF; }
.rag-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
  padding: 3px 10px;
  border-radius: 999px;
}
.rag-RED { background: var(--crimson-bg); color: var(--crimson); border: 1px solid rgba(185, 28, 28, 0.35); }
.rag-AMBER { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(180, 83, 9, 0.35); }
.rag-GREEN { background: var(--emerald-bg); color: var(--emerald); border: 1px solid rgba(15, 118, 110, 0.35); }
.dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; display: inline-block; }
.schema-pill {
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 3px 9px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.11);
  border: 1px solid rgba(255, 255, 255, 0.22);
  color: #E2E8F0;
  cursor: pointer;
}
.container {
  max-width: 1420px;
  margin: 0 auto;
  padding: 20px 28px 48px;
}
.notice-banner {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding: 10px 16px;
  margin-bottom: 18px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  font-size: 12.5px;
  color: var(--ink-muted);
}
.vs-filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 18px;
}
.vs-chip {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 7px 13px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
}
.vs-chip.active {
  background: var(--header-bg);
  color: #FFFFFF;
  border-color: var(--header-bg);
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 14px;
  margin-bottom: 20px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
  box-shadow: var(--shadow);
  animation: fadeRise 0.32s ease both;
}
.kpi-card:nth-child(2) { animation-delay: 0.04s; }
.kpi-card:nth-child(3) { animation-delay: 0.08s; }
.kpi-card:nth-child(4) { animation-delay: 0.12s; }
.kpi-card:nth-child(5) { animation-delay: 0.16s; }
@keyframes fadeRise {
  from { opacity: 0; transform: translateY(6px); }
  to { opacity: 1; transform: translateY(0); }
}
.kpi-label {
  font-family: var(--font-mono);
  font-size: 10.5px;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: var(--ink-muted);
  margin-bottom: 6px;
}
.kpi-value {
  font-family: var(--font-mono);
  font-size: 28px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  line-height: 1.1;
  margin-bottom: 6px;
}
.kpi-sub {
  font-size: 12px;
  color: var(--ink-muted);
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.delta-pill {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  padding: 1px 6px;
  border-radius: 4px;
}
.delta-good { background: var(--emerald-bg); color: var(--emerald); }
.delta-bad { background: var(--crimson-bg); color: var(--crimson); }
.grid-2 {
  display: grid;
  grid-template-columns: 1.15fr 1fr;
  gap: 16px;
  margin-bottom: 18px;
}
.panel-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  margin-bottom: 12px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 9px;
}
.panel-title {
  font-family: var(--font-display);
  font-size: 18px;
  font-weight: 600;
  margin: 0;
}
.panel-sub {
  font-size: 12px;
  color: var(--ink-muted);
}
.segmented {
  display: inline-flex;
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow: hidden;
  background: var(--surface-alt);
}
.segmented button {
  border: none;
  background: transparent;
  color: var(--ink-muted);
  font-size: 11.5px;
  font-weight: 600;
  padding: 4px 10px;
  cursor: pointer;
}
.segmented button.active {
  background: var(--header-bg);
  color: #FFFFFF;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}
th {
  text-align: left;
  font-family: var(--font-mono);
  font-size: 10.5px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--ink-muted);
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
td {
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
tr.clickable:hover { background: var(--surface-alt); cursor: pointer; }
.num { font-family: var(--font-mono); font-variant-numeric: tabular-nums; text-align: right; }
.mono { font-family: var(--font-mono); font-size: 11.5px; }
.mini-bar {
  display: flex;
  height: 8px;
  width: 100%;
  min-width: 90px;
  border-radius: 999px;
  overflow: hidden;
  background: var(--border);
}
.bar-t1 { background: var(--tier1); }
.bar-t2 { background: var(--tier2); }
.bar-t3 { background: var(--tier3); }
.legend {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  font-size: 11.5px;
  color: var(--ink-muted);
  margin-top: 8px;
}
.legend span { display: inline-flex; align-items: center; gap: 5px; }
.swatch { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
.blocker-list { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
.blocker-pill {
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 5px 10px;
  border-radius: 6px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
}
.filters-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
.input-ctrl {
  font-family: var(--font-sans);
  font-size: 12.5px;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--ink);
}
.sev-badge {
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 4px;
}
.sev-CRITICAL { background: var(--crimson-bg); color: var(--crimson); }
.sev-HIGH { background: var(--amber-bg); color: var(--amber); }
.sev-MEDIUM { background: rgba(30, 58, 95, 0.1); color: var(--slate-accent); }
.sev-LOW, .sev-UNKNOWN { background: var(--surface-alt); color: var(--ink-muted); }
.schema-drawer {
  display: none;
  margin-bottom: 16px;
  padding: 12px 16px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
  font-size: 12px;
}
.schema-drawer.open { display: block; }
.svg-wrap { width: 100%; overflow-x: auto; position: relative; }
.tooltip {
  position: fixed;
  pointer-events: none;
  background: var(--header-bg);
  color: #F8FAFC;
  font-family: var(--font-mono);
  font-size: 11.5px;
  padding: 6px 10px;
  border-radius: 6px;
  box-shadow: 0 6px 18px rgba(0,0,0,0.28);
  display: none;
  z-index: 999;
}
.table-scroll { overflow-x: auto; max-height: 520px; overflow-y: auto; }
a.link { color: var(--emerald); text-decoration: none; font-weight: 600; }
a.link:hover { text-decoration: underline; }
@media (max-width: 1120px) {
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid-2 { grid-template-columns: 1fr; }
}
@media print {
  .toolbar, .filters-row, .vs-filter-bar, .schema-drawer { display: none !important; }
  body { background: #FFFFFF; color: #111827; }
  .card { box-shadow: none; break-inside: avoid; }
  .table-scroll { max-height: none; overflow: visible; }
}
</style>
</head>
<body>
<header class="masthead">
  <div class="masthead-inner">
    <div>
      <div class="brand-kicker">Enterprise Cyber Portfolio Briefing · Zero-Dependency Executive Console</div>
      <h1 class="brand-title">${safeTitle}</h1>
      <div class="masthead-meta" id="mastheadMeta"></div>
    </div>
    <div class="toolbar">
      <select class="select-ctrl" id="dateSelect" aria-label="Snapshot Date"></select>
      <button class="btn" id="btnRefresh" style="display:none">Refresh Live</button>
      <button class="btn" id="btnExportCsv">Export CSV</button>
      <button class="btn" id="btnPrint">Print Board Pack</button>
      <button class="btn" id="btnTheme">Dark Mode</button>
    </div>
  </div>
</header>

<main class="container">
  <div id="schemaDrawer" class="schema-drawer"></div>
  <div id="vsStatusArea"></div>
  <section class="kpi-grid" id="kpiGrid"></section>

  <section class="grid-2">
    <div class="card" id="primaryLeftCard"></div>
    <div class="card" id="trendCard"></div>
  </section>

  <section class="grid-2">
    <div class="card" id="tierCard"></div>
    <div class="card" id="velocityBlockersCard"></div>
  </section>

  <section class="card" id="explorerCard"></section>
</main>
<div class="tooltip" id="svgTooltip"></div>

<script id="foss-dashboard-data" type="application/json">${embeddedJson}</script>
<script>
(function () {
  const MODE = document.documentElement.getAttribute('data-mode') || 'static';
  let DATA = JSON.parse(document.getElementById('foss-dashboard-data').textContent || '{}');
  let activeValueStream = null;
  let velocityWindow = '7d';
  let explorerTab = 'apps';
  let searchText = '';
  let sevFilter = 'ALL';
  let tierFilter = 'ALL';
  let statusFilter = 'ALL';

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }
  function fmtDelta(v, inverseGood) {
    if (v == null || Number.isNaN(Number(v))) return '';
    const n = Number(v);
    const sign = n > 0 ? '+' : '';
    const isGood = inverseGood ? n <= 0 : n >= 0;
    return '<span class="delta-pill ' + (isGood ? 'delta-good' : 'delta-bad') + '">' + sign + n + ' vs T-1</span>';
  }
  function ragBadge(rag) {
    if (!DATA.meta || !DATA.meta.hasRagPolicy || !rag || !rag.configured || rag.code === 'UNSET') return '';
    const code = rag.code;
    const label = rag.label || code;
    return '<span class="rag-pill rag-' + esc(code) + '"><span class="dot"></span>' + esc(label) + '</span>';
  }

  function scopedApps() {
    const apps = DATA.applications || [];
    if (!activeValueStream || !DATA.meta || !DATA.meta.hasValueStreamData) return apps;
    return apps.filter(function (a) { return (a.valueStream || 'Unassigned') === activeValueStream; });
  }
  function scopedFindings() {
    const all = DATA.findings || [];
    if (!activeValueStream || !DATA.meta || !DATA.meta.hasValueStreamData) return all;
    const set = new Set(scopedApps().map(function (a) { return a.applicationId; }));
    return all.filter(function (f) { return set.has(f.applicationId); });
  }
  function computeActiveStats() {
    if (!activeValueStream || !DATA.meta || !DATA.meta.hasValueStreamData) {
      return { kpis: DATA.overallKpis || {}, tier: DATA.tierSplit || {}, forecast: DATA.fixForecast || {}, rag: DATA.ragStatus || null };
    }
    const apps = scopedApps();
    const totalApps = apps.length;
    const verified = apps.filter(function (a) { return a.buildVerified; }).length;
    const tot = apps.reduce(function (s, a) { return s + (a.totalCves || 0); }, 0);
    const clr = apps.reduce(function (s, a) { return s + (a.clearedCves || 0); }, 0);
    const open = apps.reduce(function (s, a) { return s + (a.openCves || 0); }, 0);
    const openC = apps.reduce(function (s, a) { return s + (a.openCritical || 0); }, 0);
    const openH = apps.reduce(function (s, a) { return s + (a.openHigh || 0); }, 0);
    const openKev = apps.reduce(function (s, a) { return s + (a.openKev || 0); }, 0);
    const t1 = apps.reduce(function (s, a) { return s + (a.tier1Count || 0); }, 0);
    const t2 = apps.reduce(function (s, a) { return s + (a.tier2Count || 0); }, 0);
    const t3 = apps.reduce(function (s, a) { return s + (a.tier3Count || 0); }, 0);
    const f3 = apps.reduce(function (s, a) { return s + (a.fixable3dCount || 0); }, 0);
    const f7 = apps.reduce(function (s, a) { return s + (a.fixable7dCount || 0); }, 0);
    const hrs = Number(apps.reduce(function (s, a) { return s + (a.estimatedDevHoursOpen || 0); }, 0).toFixed(1));
    const zTok = apps.filter(function (a) { return Number(a.llmTokensTotal || 0) === 0; }).length;
    const cost = Number(apps.reduce(function (s, a) { return s + (a.estimatedCostUsd || 0); }, 0).toFixed(4));
    const vsRec = (DATA.valueStreams || []).find(function (v) { return v.valueStream === activeValueStream; });
    return {
      kpis: {
        appsScanned: totalApps,
        catalogTotalApps: totalApps,
        scanCoveragePct: 100,
        distinctRepos: new Set(apps.map(function (a) { return a.gitRepoUrl || a.applicationId; })).size,
        buildVerifiedApps: verified,
        buildVerificationPct: totalApps > 0 ? Number(((verified * 100) / totalApps).toFixed(1)) : 100,
        zeroTokenAutomationPct: totalApps > 0 ? Number(((zTok * 100) / totalApps).toFixed(1)) : 100,
        totalCves: tot,
        clearedCves: clr,
        openCves: open,
        clearanceRatePct: tot > 0 ? Number(((clr * 100) / tot).toFixed(1)) : 100,
        openCritical: openC,
        openHigh: openH,
        openCriticalHigh: openC + openH,
        openKev: openKev,
        prReadyCount: apps.reduce(function (s, a) { return s + (a.prReadyCount || 0); }, 0),
        totalLlmTokens: apps.reduce(function (s, a) { return s + (a.llmTokensTotal || 0); }, 0),
        totalEstimatedCostUsd: cost
      },
      tier: {
        tier1QuickWins: t1,
        tier2MajorUpgrades: t2,
        tier3NoFixEol: t3,
        tier1Pct: tot > 0 ? Number(((t1 * 100) / tot).toFixed(1)) : 0,
        tier2Pct: tot > 0 ? Number(((t2 * 100) / tot).toFixed(1)) : 0,
        tier3Pct: tot > 0 ? Number(((t3 * 100) / tot).toFixed(1)) : 0
      },
      forecast: {
        fixable3dCount: f3,
        fixable7dCount: f7,
        fixable3dPctOfOpen: open > 0 ? Number(((f3 * 100) / open).toFixed(1)) : 100,
        fixable7dPctOfOpen: open > 0 ? Number(((f7 * 100) / open).toFixed(1)) : 100,
        estimatedDevHoursOpen: hrs,
        effortBuckets: (DATA.fixForecast && DATA.fixForecast.effortBuckets) || []
      },
      rag: (vsRec && vsRec.rag) || DATA.ragStatus || null
    };
  }

  function renderMasthead() {
    const active = computeActiveStats();
    const sh = DATA.schemaHealth || {};
    const meta = DATA.meta || {};
    const scopeLabel = activeValueStream ? 'Value Stream: ' + activeValueStream : 'Overall Portfolio';
    const ragHtml = ragBadge(active.rag);
    document.getElementById('mastheadMeta').innerHTML =
      (ragHtml ? ragHtml : '<span class="schema-pill" style="cursor:default">Factual Stats View · RAG Pending Senior Alignment</span>') +
      '<span>Scope: <strong>' + esc(scopeLabel) + '</strong></span>' +
      '<span>· Snapshot: <strong class="mono">' + esc(meta.snapshotDate || 'N/A') + '</strong></span>' +
      '<span>· Mode: <strong class="mono">' + esc(MODE.toUpperCase()) + '</strong></span>' +
      '<button class="schema-pill" id="btnSchemaInfo">SQLite Schema: ' + esc(sh.strategy || 'CANONICAL') + (sh.llmInvocations ? ' (LLM:' + sh.llmInvocations + ')' : ' (0-tok)') + '</button>';

    document.getElementById('btnSchemaInfo').onclick = function () {
      document.getElementById('schemaDrawer').classList.toggle('open');
    };
    const warnHtml = (sh.warnings || []).length
      ? '<div style="margin-top:6px;color:var(--amber)"><strong>Notes:</strong> ' + sh.warnings.map(esc).join(' · ') + '</div>'
      : '';
    document.getElementById('schemaDrawer').innerHTML =
      '<strong>SQLite Schema Auto-Reconciliation Health</strong> · Strategy: <code class="mono">' + esc(sh.strategy || 'CANONICAL') + '</code> · Topology: <code class="mono">' + esc(sh.topology || 'CANONICAL_LEDGER') + '</code> · Fingerprint: <code class="mono">' + esc(String(sh.schemaFingerprintSha256 || 'n/a').slice(0, 16)) + '</code> · Cache: <code class="mono">' + esc(sh.cacheLayer || 'NONE') + '</code> · LLM Calls: <code class="mono">' + esc(sh.llmInvocations || 0) + '</code>' + warnHtml;

    const sel = document.getElementById('dateSelect');
    const dates = (meta.availableDates || [meta.snapshotDate]).filter(Boolean);
    sel.innerHTML = dates.slice().reverse().map(function (d) {
      return '<option value="' + esc(d) + '"' + (d === meta.snapshotDate ? ' selected' : '') + '>' + esc(d) + '</option>';
    }).join('');
    sel.disabled = MODE !== 'live' || dates.length <= 1;
    document.getElementById('btnRefresh').style.display = MODE === 'live' ? 'inline-block' : 'none';
  }

  function renderValueStreamArea() {
    const el = document.getElementById('vsStatusArea');
    if (!DATA.meta || !DATA.meta.hasValueStreamData) {
      el.innerHTML =
        '<div class="notice-banner">' +
        '<div><strong>Portfolio Statistics View:</strong> Value stream metadata has not been supplemented yet — displaying organization-wide & ecosystem statistics without guessed groupings.</div>' +
        '<div class="mono">Supplement later via <code class="mono">--value-stream-map</code> or <code class="mono">dashboard map-value-streams</code></div>' +
        '</div>';
      return;
    }
    const chips = ['<button class="vs-chip ' + (!activeValueStream ? 'active' : '') + '" data-vs="">All Value Streams (' + (DATA.valueStreams || []).length + ')</button>'];
    const showRag = Boolean(DATA.meta && DATA.meta.hasRagPolicy);
    for (const vs of DATA.valueStreams || []) {
      const isAct = activeValueStream === vs.valueStream;
      const dotHtml = showRag && vs.rag && vs.rag.configured
        ? '<span class="dot" style="color:' + (vs.rag.code === 'RED' ? 'var(--crimson)' : vs.rag.code === 'AMBER' ? 'var(--amber)' : 'var(--emerald)') + '"></span>'
        : '';
      chips.push(
        '<button class="vs-chip ' + (isAct ? 'active' : '') + '" data-vs="' + esc(vs.valueStream) + '">' +
        dotHtml +
        esc(vs.valueStream) + ' <span class="mono">(' + vs.openCritical + 'C/' + vs.openHigh + 'H)</span></button>'
      );
    }
    el.innerHTML = '<div class="vs-filter-bar">' + chips.join('') + '</div>';
    el.querySelectorAll('.vs-chip').forEach(function (btn) {
      btn.onclick = function () {
        activeValueStream = btn.getAttribute('data-vs') || null;
        renderAll();
      };
    });
  }

  function renderKpis() {
    const active = computeActiveStats();
    const k = active.kpis;
    const t = active.tier;
    const f = active.forecast;
    const fixCnt = velocityWindow === '3d' ? f.fixable3dCount : f.fixable7dCount;
    const fixPct = velocityWindow === '3d' ? f.fixable3dPctOfOpen : f.fixable7dPctOfOpen;

    document.getElementById('kpiGrid').innerHTML =
      '<div class="card kpi-card">' +
        '<div class="kpi-label">Scan Coverage & Build Proof</div>' +
        '<div class="kpi-value">' + esc(k.scanCoveragePct ?? 100) + '%</div>' +
        '<div class="kpi-sub"><span>' + esc(k.appsScanned || 0) + '/' + esc(k.catalogTotalApps || 0) + ' apps (' + esc(k.distinctRepos || 0) + ' repos)</span> · <span>Build: <strong>' + esc(k.buildVerificationPct ?? 100) + '%</strong></span></div>' +
      '</div>' +
      '<div class="card kpi-card">' +
        '<div class="kpi-label">Open Critical & High CVEs</div>' +
        '<div class="kpi-value" style="color:' + ((k.openCritical || 0) > 0 ? 'var(--crimson)' : (k.openHigh || 0) > 0 ? 'var(--amber)' : 'var(--emerald)') + '">' + esc(k.openCriticalHigh || 0) + '</div>' +
        '<div class="kpi-sub"><span>' + esc(k.openCritical || 0) + ' Crit · ' + esc(k.openHigh || 0) + ' High · <strong>' + esc(k.openKev || 0) + ' KEV</strong></span> ' + fmtDelta(k.deltaOpenCritHigh, true) + '</div>' +
      '</div>' +
      '<div class="card kpi-card">' +
        '<div class="kpi-label">3-Tier PR-Ready Delivery</div>' +
        '<div class="kpi-value" style="color:var(--tier1)">' + esc(t.tier1Pct || 0) + '% <span style="font-size:13px;font-weight:500;color:var(--ink-muted)">Quick Wins</span></div>' +
        '<div class="kpi-sub"><span>T1: ' + esc(t.tier1QuickWins || 0) + '</span> · <span>T2 Major: ' + esc(t.tier2MajorUpgrades || 0) + '</span> · <span>T3 EOL: ' + esc(t.tier3NoFixEol || 0) + '</span></div>' +
      '</div>' +
      '<div class="card kpi-card">' +
        '<div class="kpi-label">Realistic Fix Forecast (' + (velocityWindow === '3d' ? '3 Days' : '7 Days') + ')</div>' +
        '<div class="kpi-value">' + esc(fixCnt || 0) + ' <span style="font-size:13px;font-weight:500;color:var(--ink-muted)">CVEs</span></div>' +
        '<div class="kpi-sub"><span>' + esc(fixPct || 0) + '% of open backlog</span> · <span>' + esc(f.estimatedDevHoursOpen || 0) + 'h est.</span></div>' +
      '</div>' +
      '<div class="card kpi-card">' +
        '<div class="kpi-label">Harness ROI & Token Cost</div>' +
        '<div class="kpi-value">' + esc(k.zeroTokenAutomationPct ?? 100) + '% <span style="font-size:13px;font-weight:500;color:var(--ink-muted)">0-Tok</span></div>' +
        '<div class="kpi-sub"><span>Cleared: <strong>' + esc(k.clearanceRatePct ?? 100) + '%</strong> (' + esc(k.clearedCves || 0) + '/' + esc(k.totalCves || 0) + ')</span> · <span>$' + esc(Number(k.totalEstimatedCostUsd || 0).toFixed(2)) + '</span></div>' +
      '</div>';
  }

  function renderPrimaryLeft() {
    const card = document.getElementById('primaryLeftCard');
    const showRag = Boolean(DATA.meta && DATA.meta.hasRagPolicy);
    if (DATA.meta && DATA.meta.hasValueStreamData) {
      const rows = (DATA.valueStreams || []).map(function (v) {
        const tot = Math.max(1, v.tier1Count + v.tier2Count + v.tier3Count);
        return '<tr class="clickable" data-vs="' + esc(v.valueStream) + '">' +
          '<td><strong>' + esc(v.valueStream) + '</strong><div style="font-size:11px;color:var(--ink-muted)">' + v.appsCount + ' app(s) · ' + v.reposCount + ' repo(s)</div></td>' +
          (showRag ? '<td>' + ragBadge(v.rag) + '</td>' : '') +
          '<td class="num"><span style="color:var(--crimson);font-weight:700">' + v.openCritical + '</span> / <span style="color:var(--amber);font-weight:700">' + v.openHigh + '</span></td>' +
          '<td class="num">' + v.clearanceRatePct + '%</td>' +
          '<td class="num">' + v.fixable7dCount + '</td>' +
          '<td><div class="mini-bar"><div class="bar-t1" style="width:' + ((v.tier1Count * 100) / tot) + '%"></div><div class="bar-t2" style="width:' + ((v.tier2Count * 100) / tot) + '%"></div><div class="bar-t3" style="width:' + ((v.tier3Count * 100) / tot) + '%"></div></div></td>' +
        '</tr>';
      }).join('');
      card.innerHTML =
        '<div class="panel-head"><h2 class="panel-title">Value Stream Status Leaderboard</h2><span class="panel-sub">Click any row to filter entire dashboard</span></div>' +
        '<div class="table-scroll"><table><thead><tr><th>Value Stream</th>' + (showRag ? '<th>RAG</th>' : '') + '<th class="num">Open C/H</th><th class="num">Cleared</th><th class="num">7d Fix</th><th>3-Tier Split</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
      card.querySelectorAll('tr.clickable').forEach(function (tr) {
        tr.onclick = function () {
          const vs = tr.getAttribute('data-vs');
          activeValueStream = activeValueStream === vs ? null : vs;
          renderAll();
        };
      });
    } else {
      const rows = (DATA.ecosystems || []).map(function (e) {
        const tot = Math.max(1, e.tier1Count + e.tier2Count + e.tier3Count);
        return '<tr>' +
          '<td><strong class="mono">' + esc(e.ecosystem) + '</strong><div style="font-size:11px;color:var(--ink-muted)">' + e.appsCount + ' app(s) · Build ' + e.buildVerificationPct + '%</div></td>' +
          (showRag ? '<td>' + ragBadge(e.rag) + '</td>' : '') +
          '<td class="num"><span style="color:var(--crimson);font-weight:700">' + e.openCritical + '</span> / <span style="color:var(--amber);font-weight:700">' + e.openHigh + '</span></td>' +
          '<td class="num">' + e.clearanceRatePct + '%</td>' +
          '<td><div class="mini-bar"><div class="bar-t1" style="width:' + ((e.tier1Count * 100) / tot) + '%"></div><div class="bar-t2" style="width:' + ((e.tier2Count * 100) / tot) + '%"></div><div class="bar-t3" style="width:' + ((e.tier3Count * 100) / tot) + '%"></div></div></td>' +
        '</tr>';
      }).join('');
      card.innerHTML =
        '<div class="panel-head"><h2 class="panel-title">Technology Stack & Build Posture</h2><span class="panel-sub">Overall portfolio grouped by ecosystem</span></div>' +
        '<div class="table-scroll"><table><thead><tr><th>Ecosystem</th>' + (showRag ? '<th>RAG</th>' : '') + '<th class="num">Open C/H</th><th class="num">Cleared</th><th>3-Tier Split</th></tr></thead><tbody>' +
        (rows || '<tr><td colspan="5" style="color:var(--ink-muted)">No applications recorded in snapshot.</td></tr>') +
        '</tbody></table></div>';
    }
  }

  function renderTrendChart() {
    const card = document.getElementById('trendCard');
    const hist = DATA.trendHistory || [];
    const W = 540, H = 210, padL = 38, padR = 16, padT = 18, padB = 30;
    const maxY = Math.max(1, ...hist.map(function (d) { return Math.max(d.openCriticalHigh || 0, d.clearedCves || 0, d.openCves || 0); }));
    const xAt = function (i) {
      return hist.length <= 1 ? padL + (W - padL - padR) / 2 : padL + (i * (W - padL - padR)) / (hist.length - 1);
    };
    const yAt = function (v) { return H - padB - ((Number(v || 0) / maxY) * (H - padT - padB)); };

    const gridLines = [0, 0.25, 0.5, 0.75, 1].map(function (f) {
      const y = padT + f * (H - padT - padB);
      const val = Math.round(maxY * (1 - f));
      return '<line x1="' + padL + '" y1="' + y + '" x2="' + (W - padR) + '" y2="' + y + '" stroke="var(--border)" stroke-dasharray="3,3" />' +
             '<text x="' + (padL - 6) + '" y="' + (y + 3) + '" text-anchor="end" fill="var(--ink-muted)" font-size="10" font-family="var(--font-mono)">' + val + '</text>';
    }).join('');

    const pathOpen = hist.map(function (d, i) { return (i === 0 ? 'M' : 'L') + xAt(i).toFixed(1) + ',' + yAt(d.openCriticalHigh).toFixed(1); }).join(' ');
    const pathCleared = hist.map(function (d, i) { return (i === 0 ? 'M' : 'L') + xAt(i).toFixed(1) + ',' + yAt(d.clearedCves).toFixed(1); }).join(' ');
    const areaOpen = hist.length > 1
      ? pathOpen + ' L' + xAt(hist.length - 1).toFixed(1) + ',' + (H - padB) + ' L' + xAt(0).toFixed(1) + ',' + (H - padB) + ' Z'
      : '';

    const dots = hist.map(function (d, i) {
      const cx = xAt(i).toFixed(1);
      const label = d.date + ' | Open Crit/High: ' + d.openCriticalHigh + ' | Cleared: ' + d.clearedCves + ' | Total Open: ' + d.openCves;
      const xLbl = (i === 0 || i === hist.length - 1 || i === Math.floor(hist.length / 2))
        ? '<text x="' + cx + '" y="' + (H - 8) + '" text-anchor="middle" fill="var(--ink-muted)" font-size="10" font-family="var(--font-mono)">' + esc(String(d.date).slice(5)) + '</text>'
        : '';
      return xLbl +
        '<circle class="pt" cx="' + cx + '" cy="' + yAt(d.openCriticalHigh).toFixed(1) + '" r="4.5" fill="var(--crimson)" data-tip="' + esc(label) + '" />' +
        '<circle class="pt" cx="' + cx + '" cy="' + yAt(d.clearedCves).toFixed(1) + '" r="4.5" fill="var(--emerald)" data-tip="' + esc(label) + '" />';
    }).join('');

    card.innerHTML =
      '<div class="panel-head"><h2 class="panel-title">Portfolio Burn-Down Trend</h2><span class="panel-sub">Daily snapshots (' + hist.length + ' point' + (hist.length === 1 ? '' : 's') + ')</span></div>' +
      '<div class="svg-wrap"><svg viewBox="0 0 ' + W + ' ' + H + '" width="100%" height="210" role="img" aria-label="Portfolio Burn-Down Chart">' +
        gridLines +
        (areaOpen ? '<path d="' + areaOpen + '" fill="var(--crimson)" opacity="0.09" />' : '') +
        (hist.length > 1 ? '<path d="' + pathOpen + '" fill="none" stroke="var(--crimson)" stroke-width="2.4" />' : '') +
        (hist.length > 1 ? '<path d="' + pathCleared + '" fill="none" stroke="var(--emerald)" stroke-width="2.4" />' : '') +
        dots +
      '</svg></div>' +
      '<div class="legend"><span><i class="swatch" style="background:var(--crimson)"></i>Open Critical + High</span><span><i class="swatch" style="background:var(--emerald)"></i>Cleared CVEs</span></div>';

    const tip = document.getElementById('svgTooltip');
    card.querySelectorAll('.pt').forEach(function (el) {
      el.onmouseenter = function (ev) {
        tip.textContent = el.getAttribute('data-tip') || '';
        tip.style.display = 'block';
        tip.style.left = (ev.clientX + 12) + 'px';
        tip.style.top = (ev.clientY - 28) + 'px';
      };
      el.onmouseleave = function () { tip.style.display = 'none'; };
    });
  }

  function renderTierCard() {
    const card = document.getElementById('tierCard');
    const items = (DATA.meta && DATA.meta.hasValueStreamData)
      ? (DATA.valueStreams || []).slice(0, 8).map(function (v) { return { label: v.valueStream, t1: v.tier1Count, t2: v.tier2Count, t3: v.tier3Count }; })
      : (DATA.ecosystems || []).slice(0, 8).map(function (e) { return { label: e.ecosystem, t1: e.tier1Count, t2: e.tier2Count, t3: e.tier3Count }; });
    const maxSum = Math.max(1, ...items.map(function (x) { return x.t1 + x.t2 + x.t3; }));
    const bars = items.map(function (it) {
      const tot = it.t1 + it.t2 + it.t3;
      const w1 = (it.t1 / maxSum) * 100;
      const w2 = (it.t2 / maxSum) * 100;
      const w3 = (it.t3 / maxSum) * 100;
      return '<div style="margin-bottom:10px">' +
        '<div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px"><strong>' + esc(it.label) + '</strong><span class="mono">' + tot + ' CVEs (T1:' + it.t1 + ' · T2:' + it.t2 + ' · T3:' + it.t3 + ')</span></div>' +
        '<div class="mini-bar" style="height:12px"><div class="bar-t1" style="width:' + w1 + '%"></div><div class="bar-t2" style="width:' + w2 + '%"></div><div class="bar-t3" style="width:' + w3 + '%"></div></div>' +
      '</div>';
    }).join('');
    card.innerHTML =
      '<div class="panel-head"><h2 class="panel-title">3-Tier PR-Ready Delivery Breakdown</h2><span class="panel-sub">' + ((DATA.meta && DATA.meta.hasValueStreamData) ? 'By Value Stream' : 'By Ecosystem') + '</span></div>' +
      (bars || '<div style="color:var(--ink-muted);font-size:12.5px">No CVE findings recorded yet.</div>') +
      '<div class="legend"><span><i class="swatch" style="background:var(--tier1)"></i>Tier 1 Quick Wins</span><span><i class="swatch" style="background:var(--tier2)"></i>Tier 2 Track D Major</span><span><i class="swatch" style="background:var(--tier3)"></i>Tier 3 Track E No-Fix/EOL</span></div>';
  }

  function renderVelocityAndBlockers() {
    const card = document.getElementById('velocityBlockersCard');
    const active = computeActiveStats();
    const buckets = (active.forecast && active.forecast.effortBuckets) || [];
    const maxB = Math.max(1, ...buckets.map(function (b) { return b.count || 0; }));
    const rows = buckets.map(function (b) {
      const pct = ((b.count || 0) / maxB) * 100;
      const isEasy = String(b.id || '').startsWith('EASY');
      return '<div style="margin-bottom:8px">' +
        '<div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:3px"><span>' + esc(b.label) + '</span><span class="mono">' + b.count + ' total · ' + b.openCount + ' open (' + b.devHours + 'h)</span></div>' +
        '<div class="mini-bar" style="height:9px"><div style="width:' + pct + '%;background:' + (isEasy ? 'var(--tier1)' : 'var(--tier2)') + '"></div></div>' +
      '</div>';
    }).join('');
    const blockerHtml = (DATA.blockers || []).length
      ? (DATA.blockers || []).map(function (b) { return '<span class="blocker-pill">' + esc(b.category) + ': <strong>' + b.count + '</strong></span>'; }).join('')
      : '<span class="blocker-pill" style="color:var(--emerald)">0 Active Blockers</span>';

    card.innerHTML =
      '<div class="panel-head"><h2 class="panel-title">3–7 Day Fix Velocity & Blockers</h2>' +
      '<div class="segmented"><button id="btn3d" class="' + (velocityWindow === '3d' ? 'active' : '') + '">3-Day</button><button id="btn7d" class="' + (velocityWindow === '7d' ? 'active' : '') + '">7-Day</button></div></div>' +
      rows +
      '<div style="margin-top:12px;font-family:var(--font-mono);font-size:10.5px;text-transform:uppercase;letter-spacing:0.08em;color:var(--ink-muted)">Top Active Blockers</div>' +
      '<div class="blocker-list">' + blockerHtml + '</div>';

    document.getElementById('btn3d').onclick = function () { velocityWindow = '3d'; renderKpis(); renderVelocityAndBlockers(); };
    document.getElementById('btn7d').onclick = function () { velocityWindow = '7d'; renderKpis(); renderVelocityAndBlockers(); };
  }

  function renderExplorer() {
    const card = document.getElementById('explorerCard');
    const apps = scopedApps();
    const findings = scopedFindings();
    const q = searchText.trim().toLowerCase();

    let tableHtml = '';
    if (explorerTab === 'apps') {
      const filtered = apps.filter(function (a) {
        return !q || (a.appName + ' ' + a.applicationId + ' ' + a.ecosystem + ' ' + (a.valueStream || '')).toLowerCase().includes(q);
      });
      const showVsCol = Boolean(DATA.meta && DATA.meta.hasValueStreamData);
      const showRagCol = Boolean(DATA.meta && DATA.meta.hasRagPolicy);
      tableHtml = '<div class="table-scroll"><table><thead><tr><th>Application</th>' + (showVsCol ? '<th>Value Stream</th>' : '') + '<th>Ecosystem</th>' + (showRagCol ? '<th>RAG</th>' : '') + '<th>Build</th><th class="num">Open C/H/M/L</th><th class="num">T1/T2/T3</th><th class="num">Cleared</th><th>IQ Report</th></tr></thead><tbody>' +
        filtered.map(function (a) {
          const iq = a.iqReportUrl && /^https?:\\/\\//i.test(a.iqReportUrl)
            ? '<a class="link" href="' + esc(a.iqReportUrl) + '" target="_blank" rel="noopener">Open IQ</a>'
            : '<span class="mono" style="color:var(--ink-muted)">-</span>';
          return '<tr>' +
            '<td><strong>' + esc(a.appName) + '</strong><div class="mono" style="color:var(--ink-muted);font-size:11px">' + esc(a.applicationId) + '</div></td>' +
            (showVsCol ? '<td>' + esc(a.valueStream || 'Unassigned') + '</td>' : '') +
            '<td class="mono">' + esc(a.ecosystem) + '</td>' +
            (showRagCol ? '<td>' + ragBadge(a.rag) + '</td>' : '') +
            '<td class="mono">' + (a.buildVerified ? '<span style="color:var(--emerald)">PASS</span>' : '<span style="color:var(--crimson)">CHECK</span>') + '</td>' +
            '<td class="num">' + a.openCritical + '/' + a.openHigh + '/' + a.openMedium + '/' + a.openLow + '</td>' +
            '<td class="num">' + a.tier1Count + '/' + a.tier2Count + '/' + a.tier3Count + '</td>' +
            '<td class="num">' + a.clearanceRatePct + '% (' + a.clearedCves + '/' + a.totalCves + ')</td>' +
            '<td>' + iq + '</td>' +
          '</tr>';
        }).join('') +
        '</tbody></table></div>';
    } else if (explorerTab === 'parents') {
      const cohorts = (DATA.parentBomCohorts || []).filter(function (c) {
        return !q || (c.parentKey + ' ' + (c.installedVersion || '') + ' ' + (c.recommendedVersion || '') + ' ' + (c.availability || '')).toLowerCase().includes(q);
      });
      tableHtml = '<div class="table-scroll"><table><thead><tr><th>Shared Parent POM (FQN)</th><th>Change (From -> To)</th><th>Availability / Gate</th><th class="num">Affected Repos</th><th class="num">Leverage</th><th class="num">Subsumed CVEs</th><th class="num">Stale Scrubbed</th><th class="num">Canary Pass</th></tr></thead><tbody>' +
        cohorts.map(function (c) {
          return '<tr>' +
            '<td class="mono"><strong>' + esc(c.parentKey) + '</strong></td>' +
            '<td class="mono">' + esc(c.installedVersion || '-') + ' -> ' + esc(c.recommendedVersion || 'Pending Platform Release') + '</td>' +
            '<td class="mono">' + esc(c.availability || 'MONITORED') + '</td>' +
            '<td class="num">' + Number(c.affectedReposCount || 0) + '</td>' +
            '<td class="num"><strong>' + Number(c.leverageMultiplier || 1) + 'x</strong></td>' +
            '<td class="num">' + Number(c.subsumedCvesCount || 0) + '</td>' +
            '<td class="num">' + Number(c.staleOverridesCleaned || 0) + '</td>' +
            '<td class="num">' + (c.canaryPassRatePct != null ? c.canaryPassRatePct + '%' : '-') + '</td>' +
          '</tr>';
        }).join('') +
        '</tbody></table></div>';
    } else {
      const filtered = findings.filter(function (f) {
        if (sevFilter !== 'ALL' && f.severity !== sevFilter) return false;
        if (tierFilter !== 'ALL' && String(f.tierNumber) !== tierFilter) return false;
        if (statusFilter === 'OPEN' && f.cleared) return false;
        if (statusFilter === 'CLEARED' && !f.cleared) return false;
        if (statusFilter === 'KEV' && !f.kev) return false;
        return !q || (f.cveId + ' ' + f.packageKey + ' ' + f.appName + ' ' + (f.valueStream || '')).toLowerCase().includes(q);
      });
      tableHtml = '<div class="table-scroll"><table><thead><tr><th>CVE ID</th><th>Application</th><th>Package (From -> To)</th><th>Severity</th><th>Tier</th><th>Status</th><th>Blocker</th></tr></thead><tbody>' +
        filtered.slice(0, 500).map(function (f) {
          return '<tr>' +
            '<td class="mono"><strong>' + esc(f.cveId) + '</strong>' + (f.kev ? ' <span class="sev-badge sev-CRITICAL">KEV</span>' : '') + '</td>' +
            '<td>' + esc(f.appName) + '</td>' +
            '<td class="mono">' + esc(f.packageKey) + ' (' + esc(f.installedVersion) + ' -> ' + esc(f.targetVersion || 'N/A') + ')</td>' +
            '<td><span class="sev-badge sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span></td>' +
            '<td class="mono">Tier ' + esc(f.tierNumber) + '</td>' +
            '<td class="mono" style="color:' + (f.cleared ? 'var(--emerald)' : 'var(--amber)') + '">' + (f.cleared ? 'CLEARED' : esc(f.status)) + '</td>' +
            '<td class="mono">' + esc(f.blockerCategory === 'NONE' ? '-' : f.blockerCategory) + '</td>' +
          '</tr>';
        }).join('') +
        '</tbody></table></div>';
    }

    const parentCohortsList = DATA.parentBomCohorts || [];
    card.innerHTML =
      '<div class="panel-head"><h2 class="panel-title">Application & CVE ID Explorer</h2>' +
      '<div class="segmented"><button id="tabApps" class="' + (explorerTab === 'apps' ? 'active' : '') + '">Applications (' + apps.length + ')</button><button id="tabCves" class="' + (explorerTab === 'cves' ? 'active' : '') + '">CVE ID Breakdown (' + findings.length + ')</button>' +
      (parentCohortsList.length > 0 ? '<button id="tabParents" class="' + (explorerTab === 'parents' ? 'active' : '') + '">Parent BOM Leverage (' + parentCohortsList.length + ')</button>' : '') +
      '</div></div>' +
      '<div class="filters-row">' +
        '<input class="input-ctrl" id="searchInput" type="search" placeholder="Filter app, CVE ID, package..." value="' + esc(searchText) + '" style="min-width:240px" />' +
        (explorerTab === 'cves'
          ? '<select class="input-ctrl" id="sevSel"><option value="ALL">All Severities</option><option value="CRITICAL">CRITICAL</option><option value="HIGH">HIGH</option><option value="MEDIUM">MEDIUM</option><option value="LOW">LOW</option></select>' +
            '<select class="input-ctrl" id="tierSel"><option value="ALL">All Tiers</option><option value="1">Tier 1 Quick Wins</option><option value="2">Tier 2 Major</option><option value="3">Tier 3 No-Fix/EOL</option></select>' +
            '<select class="input-ctrl" id="statSel"><option value="ALL">All Statuses</option><option value="OPEN">Open Only</option><option value="CLEARED">Cleared Only</option><option value="KEV">CISA KEV Only</option></select>'
          : '') +
      '</div>' + tableHtml;

    document.getElementById('tabApps').onclick = function () { explorerTab = 'apps'; renderExplorer(); };
    document.getElementById('tabCves').onclick = function () { explorerTab = 'cves'; renderExplorer(); };
    if (parentCohortsList.length > 0 && document.getElementById('tabParents')) {
      document.getElementById('tabParents').onclick = function () { explorerTab = 'parents'; renderExplorer(); };
    }
    const sIn = document.getElementById('searchInput');
    sIn.oninput = function (e) { searchText = e.target.value; renderExplorer(); document.getElementById('searchInput').focus(); };
    if (explorerTab === 'cves') {
      document.getElementById('sevSel').value = sevFilter;
      document.getElementById('tierSel').value = tierFilter;
      document.getElementById('statSel').value = statusFilter;
      document.getElementById('sevSel').onchange = function (e) { sevFilter = e.target.value; renderExplorer(); };
      document.getElementById('tierSel').onchange = function (e) { tierFilter = e.target.value; renderExplorer(); };
      document.getElementById('statSel').onchange = function (e) { statusFilter = e.target.value; renderExplorer(); };
    }
  }

  function renderAll() {
    renderMasthead();
    renderValueStreamArea();
    renderKpis();
    renderPrimaryLeft();
    renderTrendChart();
    renderTierCard();
    renderVelocityAndBlockers();
    renderExplorer();
  }

  async function fetchLiveDate(dt) {
    if (MODE !== 'live') return;
    const qs = dt ? '?date=' + encodeURIComponent(dt) : '';
    const res = await fetch('/api/dashboard' + qs);
    if (!res.ok) return;
    DATA = await res.json();
    renderAll();
  }

  document.getElementById('dateSelect').onchange = function (e) { fetchLiveDate(e.target.value); };
  document.getElementById('btnRefresh').onclick = function () { fetchLiveDate(document.getElementById('dateSelect').value); };
  document.getElementById('btnPrint').onclick = function () { window.print(); };
  document.getElementById('btnTheme').onclick = function () {
    const cur = document.documentElement.getAttribute('data-theme');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    document.getElementById('btnTheme').textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
  };
  document.getElementById('btnExportCsv').onclick = function () {
    const rows = [['cve_id', 'application_id', 'value_stream', 'ecosystem', 'package', 'installed_version', 'target_version', 'severity', 'kev', 'tier', 'status', 'cleared']];
    for (const f of scopedFindings()) {
      rows.push([f.cveId, f.applicationId, f.valueStream || '', f.ecosystem, f.packageKey, f.installedVersion, f.targetVersion || '', f.severity, f.kev ? 'YES' : 'NO', 'Tier ' + f.tierNumber, f.status, f.cleared ? 'YES' : 'NO']);
    }
    const csv = rows.map(function (r) { return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(','); }).join('\\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'foss-executive-cve-breakdown-' + (DATA.meta && DATA.meta.snapshotDate || 'latest') + '.csv';
    a.click();
  };

  renderAll();
})();
</script>
</body>
</html>
`;
}

/**
 * Mode 1: Exports a 100% self-contained single-file `EXECUTIVE_DASHBOARD.html`.
 */
export function exportExecutiveDashboardHtml(outPath, dashboardData, { title = 'FOSS Remediation Executive Command' } = {}) {
  const absOut = path.resolve(outPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  const html = renderExecutiveDashboardHtml(dashboardData, { mode: 'static', title });
  fs.writeFileSync(absOut, html, 'utf8');
  return {
    outPath: absOut,
    bytes: Buffer.byteLength(html, 'utf8'),
    snapshotDate: dashboardData?.meta?.snapshotDate || null,
    hasValueStreamData: Boolean(dashboardData?.meta?.hasValueStreamData),
    schemaHealth: dashboardData?.schemaHealth || null
  };
}

/**
 * Mode 2: Starts a zero-dependency read-only Node `node:http` live dashboard server backed
 * directly by SQLite through `sqlite-schema-reconciler.mjs`.
 */
export async function startExecutiveDashboardServer({
  dbPath,
  port = 8787,
  host = '127.0.0.1',
  taskType = 'foss-remediation',
  valueStreamMapPath = null,
  valueStreamOverlay = null,
  explicitPlan = null,
  schemaReasonerCallback = null,
  ragPolicyPath = null,
  ragThresholds = null,
  title = 'FOSS Remediation Executive Command'
} = {}) {
  if (!dbPath) throw new Error('dbPath is required to start live executive dashboard server');
  const resolvedDbPath = path.resolve(dbPath);
  const loadData = (opts = {}) =>
    buildExecutiveDashboardData(resolvedDbPath, {
      taskType: opts.taskType || taskType,
      snapshotDate: opts.snapshotDate || null,
      filterValueStream: opts.valueStream || null,
      valueStreamMapPath,
      valueStreamOverlay,
      explicitPlan,
      schemaReasonerCallback,
      ragPolicyPath,
      ragThresholds
    });

  const setSecHeaders = (res, contentType) => {
    res.setHeader('Content-Type', contentType);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'"
    );
  };

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.statusCode = 405;
        res.end(JSON.stringify({ error: 'Method Not Allowed (read-only executive dashboard)' }));
        return;
      }

      const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = urlObj.pathname;
      const dateParam = urlObj.searchParams.get('date') || null;
      const vsParam = urlObj.searchParams.get('valueStream') || urlObj.searchParams.get('value_stream') || null;
      const taskParam = urlObj.searchParams.get('taskType') || taskType;
      const presetParam = urlObj.searchParams.get('preset') || null;

      if (pathname === '/' || pathname === '/index.html') {
        if (presetParam && presetParam !== 'executive') {
          const { extractRichSqliteDashboardContext, renderCustomDashboardHtml } = await import('./dashboard-generator.mjs');
          const richCtx = await extractRichSqliteDashboardContext(resolvedDbPath, {
            snapshotDate: dateParam,
            taskType: taskParam,
            filterValueStream: vsParam,
            valueStreamMapPath,
            valueStreamOverlay,
            explicitPlan,
            schemaReasonerCallback,
            ragPolicyPath,
            ragThresholds
          });
          const html = renderCustomDashboardHtml(richCtx, presetParam, { mode: 'live' });
          setSecHeaders(res, 'text/html; charset=utf-8');
          res.statusCode = 200;
          res.end(html);
          return;
        }
        const data = await loadData({ snapshotDate: dateParam, valueStream: vsParam, taskType: taskParam });
        const html = renderExecutiveDashboardHtml(data, { mode: 'live', title });
        setSecHeaders(res, 'text/html; charset=utf-8');
        res.statusCode = 200;
        res.end(html);
        return;
      }

      if (pathname === '/api/rich-context') {
        const { extractRichSqliteDashboardContext } = await import('./dashboard-generator.mjs');
        const richCtx = await extractRichSqliteDashboardContext(resolvedDbPath, {
          snapshotDate: dateParam,
          taskType: taskParam,
          filterValueStream: vsParam,
          valueStreamMapPath,
          valueStreamOverlay,
          explicitPlan,
          schemaReasonerCallback
        });
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.statusCode = 200;
        res.end(JSON.stringify(richCtx));
        return;
      }

      if (pathname === '/api/dashboard') {
        const data = await loadData({ snapshotDate: dateParam, valueStream: vsParam, taskType: taskParam });
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.statusCode = 200;
        res.end(JSON.stringify(data));
        return;
      }

      if (pathname === '/api/value-streams') {
        const data = await loadData({ snapshotDate: dateParam, taskType: taskParam });
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.statusCode = 200;
        res.end(
          JSON.stringify({
            snapshotDate: data.meta.snapshotDate,
            hasValueStreamData: data.meta.hasValueStreamData,
            valueStreams: data.valueStreams,
            ecosystems: data.ecosystems
          })
        );
        return;
      }

      if (pathname === '/api/dates') {
        const data = await loadData({ taskType: taskParam });
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.statusCode = 200;
        res.end(JSON.stringify({ latestDate: data.meta.snapshotDate, availableDates: data.meta.availableDates }));
        return;
      }

      if (pathname === '/api/schema-health') {
        const data = await loadData({ taskType: taskParam });
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.statusCode = 200;
        res.end(JSON.stringify(data.schemaHealth));
        return;
      }

      if (pathname.startsWith('/api/apps/')) {
        const appId = decodeURIComponent(pathname.slice('/api/apps/'.length));
        const data = await loadData({ snapshotDate: dateParam, taskType: taskParam });
        const app = (data.applications || []).find((a) => a.applicationId.toLowerCase() === appId.toLowerCase());
        setSecHeaders(res, 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        if (!app) {
          res.statusCode = 404;
          res.end(JSON.stringify({ error: `Application not found: ${appId}` }));
          return;
        }
        const appFindings = (data.findings || []).filter((f) => f.applicationId.toLowerCase() === app.applicationId.toLowerCase());
        res.statusCode = 200;
        res.end(JSON.stringify({ snapshotDate: data.meta.snapshotDate, application: app, findings: appFindings }));
        return;
      }

      setSecHeaders(res, 'application/json; charset=utf-8');
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not Found' }));
    } catch (err) {
      setSecHeaders(res, 'application/json; charset=utf-8');
      res.statusCode = 500;
      res.end(JSON.stringify({ error: err.message }));
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(Number(port), host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : Number(port);
  const url = `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${actualPort}`;
  return {
    server,
    host,
    port: actualPort,
    url,
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}
