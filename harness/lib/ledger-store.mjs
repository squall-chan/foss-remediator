import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { sanitizeValidFindings } from './excel-exporter.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { computeDailyDiff, renderDailyDiffMarkdown } from './daily-diff.mjs';
import {
  buildDlqClusterTriagePackets,
  createDurableWorkflowStore,
  initDurableWorkflowSchema
} from './durable-workflow.mjs';
import { estimateInvocationCostUsd, MODEL_TIERS } from './inference-router.mjs';
import {
  applySotaSqlitePragmas,
  createPreparedStatementCache,
  inspectSqliteHealth,
  runSqliteMaintenance
} from './sqlite-optimizer.mjs';
import { repairCanonicalSchemaDriftSync } from './sqlite-schema-reconciler.mjs';
import { evaluateCisaSsvcDecision } from './ssvc-prioritizer.mjs';
import {
  classifyFindingEffortAndBlocker,
  estimateTokenCostUsd,
  initExecutiveMetricsSchema,
  queryExecutiveKpiReport,
  renderExecutiveKpiMarkdown
} from './executive-metrics.mjs';
import {
  canonicalizeGitUrl,
  canonicalizePurl,
  hydrateOntologyFromMountedDir,
  initOntologyAndGraphSchema,
  loadOntologyCore,
  persistCertifiedOntology,
  queryBlastGraph,
  queryBomLeverage,
  queryOntologySchema,
  queryRegulatoryPosture,
  queryToxicCombos,
  registerEntityAlias,
  searchKnowledgeIndex,
  syncEdgesForSource,
  upsertCurrentEdge,
  upsertGraphNode,
  upsertKnowledgeDoc,
  validateOntologyConstraints
} from '../core/intelligence/cyber-ontology.mjs';
import {
  createStructuredAnalysisStore,
  initStructuredAnalysisSchema
} from '../core/intelligence/analysis-store.mjs';
import {
  createMemoryStore,
  initMemoryAndRsiSchema
} from '../core/intelligence/memory-store.mjs';
import {
  MEMORY_SCOPES,
  validateMemoryAdmission
} from '../core/intelligence/memory-sanitizer.mjs';
import {
  queryEndpointExposure,
  selectCanaryCohortPlan,
  simulateUpgradeImpact
} from '../core/intelligence/graph-advisor.mjs';

const SEVERITY_RANK = { UNKNOWN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const QUICK_WIN_TRACKS = new Set(['DEAD_DEPENDENCY_REMOVAL', 'MINOR_OR_PATCH_UPGRADE', 'OPENVEX_NOT_AFFECTED']);
const SCRUTINY_TRACKS = new Set(['MAJOR_UPGRADE_DEEP_DIVE', 'NO_FIX_REMEDIATION_PLAN']);
const CANONICAL_TRACKS = [
  'DEAD_DEPENDENCY_REMOVAL',
  'MINOR_OR_PATCH_UPGRADE',
  'OPENVEX_NOT_AFFECTED',
  'MAJOR_UPGRADE_DEEP_DIVE',
  'NO_FIX_REMEDIATION_PLAN'
];

function emptySeverityCounts() {
  return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
}

function emptyBlastCounts() {
  return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
}

function normalizeSeverityKey(sev) {
  const s = String(sev || 'UNKNOWN').toUpperCase();
  return SEVERITY_RANK[s] !== undefined ? s : 'UNKNOWN';
}

function normalizeBlastKey(tier) {
  const t = String(tier || 'UNKNOWN').toUpperCase();
  return ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(t) ? t : 'UNKNOWN';
}

function buildSingleAppBreakdown(app, { includeFindings = true } = {}) {
  const findings = app.findings || [];
  const sevTotal = emptySeverityCounts();
  const sevOpen = emptySeverityCounts();
  const sevCleared = emptySeverityCounts();
  const blastCounts = emptyBlastCounts();
  const byTrack = {};
  for (const t of CANONICAL_TRACKS) {
    byTrack[t] = { total: 0, open: 0, cleared: 0 };
  }
  const byStatus = {};
  const byReachability = {};
  const pkgMap = new Map();

  let clearedFindings = 0;
  let prReadyCount = 0;
  let kevTotal = 0;
  let kevOpen = 0;
  let quickWinsTotal = 0;
  let scrutinyTotal = 0;
  let maxCvss = null;
  let maxAgeDays = 0;
  const iqUrlSet = new Set();
  if (app.iqReportUrl) iqUrlSet.add(app.iqReportUrl);
  if (app.postIqReportUrl) iqUrlSet.add(app.postIqReportUrl);
  for (const u of app.iqSummary?.reportUrls || []) {
    if (u) iqUrlSet.add(u);
  }

  for (const f of findings) {
    const sev = normalizeSeverityKey(f.severity);
    const isCleared = Boolean(f.cleared);
    const trackKey = CANONICAL_TRACKS.includes(f.track) ? f.track : f.track || 'OTHER';
    const statusKey = f.status || 'UNKNOWN';
    const reachKey = f.reachability || 'UNKNOWN';
    const blastKey = normalizeBlastKey(f.blastRiskTier);

    sevTotal[sev] += 1;
    if (isCleared) {
      clearedFindings += 1;
      sevCleared[sev] += 1;
    } else {
      sevOpen[sev] += 1;
    }
    if (f.prReady) prReadyCount += 1;
    if (f.kev) {
      kevTotal += 1;
      if (!isCleared) kevOpen += 1;
    }
    if (QUICK_WIN_TRACKS.has(trackKey)) quickWinsTotal += 1;
    if (SCRUTINY_TRACKS.has(trackKey)) scrutinyTotal += 1;
    if (f.cvss != null && !Number.isNaN(Number(f.cvss))) {
      maxCvss = maxCvss == null ? Number(f.cvss) : Math.max(maxCvss, Number(f.cvss));
    }
    if (f.ageDays != null && Number(f.ageDays) > maxAgeDays) {
      maxAgeDays = Number(f.ageDays);
    }
    if (f.iqReportUrl) iqUrlSet.add(f.iqReportUrl);

    if (!byTrack[trackKey]) byTrack[trackKey] = { total: 0, open: 0, cleared: 0 };
    byTrack[trackKey].total += 1;
    if (isCleared) byTrack[trackKey].cleared += 1;
    else byTrack[trackKey].open += 1;

    byStatus[statusKey] = (byStatus[statusKey] || 0) + 1;
    byReachability[reachKey] = (byReachability[reachKey] || 0) + 1;
    blastCounts[blastKey] += 1;

    const pkgKey = f.packageKey || f.resourceKey || 'unknown';
    let pkgRec = pkgMap.get(pkgKey);
    if (!pkgRec) {
      pkgRec = {
        packageKey: pkgKey,
        installedVersion: f.installedVersion || null,
        targetVersion: f.targetVersion || null,
        totalCves: 0,
        openCves: 0,
        clearedCves: 0,
        highestSeverity: 'UNKNOWN',
        tracks: new Set(),
        cves: []
      };
      pkgMap.set(pkgKey, pkgRec);
    }
    pkgRec.totalCves += 1;
    if (isCleared) pkgRec.clearedCves += 1;
    else pkgRec.openCves += 1;
    if (!pkgRec.targetVersion && f.targetVersion) pkgRec.targetVersion = f.targetVersion;
    if (SEVERITY_RANK[sev] > SEVERITY_RANK[pkgRec.highestSeverity]) pkgRec.highestSeverity = sev;
    pkgRec.tracks.add(trackKey);
    pkgRec.cves.push(f.cveId || f.findingId);
  }

  const totalFindings = findings.length;
  const openFindings = totalFindings - clearedFindings;
  const clearanceRatePct = totalFindings > 0 ? Math.round((clearedFindings / totalFindings) * 100) : 100;

  const byPackage = Array.from(pkgMap.values())
    .map((p) => ({
      packageKey: p.packageKey,
      installedVersion: p.installedVersion,
      targetVersion: p.targetVersion,
      totalCves: p.totalCves,
      openCves: p.openCves,
      clearedCves: p.clearedCves,
      highestSeverity: p.highestSeverity,
      tracks: Array.from(p.tracks),
      cves: p.cves
    }))
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.highestSeverity] - SEVERITY_RANK[a.highestSeverity] ||
        b.openCves - a.openCves ||
        a.packageKey.localeCompare(b.packageKey)
    );

  const sortedFindings = [...findings].sort(
    (a, b) =>
      Number(Boolean(a.cleared)) - Number(Boolean(b.cleared)) ||
      Number(Boolean(b.kev)) - Number(Boolean(a.kev)) ||
      SEVERITY_RANK[normalizeSeverityKey(b.severity)] - SEVERITY_RANK[normalizeSeverityKey(a.severity)] ||
      String(a.cveId || a.findingId).localeCompare(String(b.cveId || b.findingId))
  );

  return {
    applicationId: app.applicationId,
    appName: app.appName || app.applicationId,
    gitRepoUrl: app.gitRepoUrl || '',
    subpath: app.subpath || null,
    ecosystem: app.ecosystem || 'unknown',
    orgUnit: app.orgUnit || null,
    ownerTeam: app.ownerTeam || null,
    commitSha: app.commitSha || null,
    buildStatus: app.buildStatus || null,
    buildVerified: Boolean(app.buildVerified),
    iqServerUrl: app.iqServerUrl || null,
    iqReportId: app.iqReportId || null,
    iqReportUrl: app.iqReportUrl || Array.from(iqUrlSet)[0] || null,
    postIqReportUrl: app.postIqReportUrl || null,
    iqReportUrls: Array.from(iqUrlSet),
    evidenceBundleDir: app.evidenceBundleDir || null,
    reviewReportPath: app.reviewReportPath || null,
    totals: {
      totalFindings,
      clearedFindings,
      openFindings,
      prReadyCount,
      clearanceRatePct,
      kevTotal,
      kevOpen,
      quickWinsTotal,
      scrutinyTotal,
      maxCvss,
      maxAgeDays
    },
    bySeverity: {
      total: sevTotal,
      open: sevOpen,
      cleared: sevCleared
    },
    byTrack,
    byStatus,
    byReachability,
    byBlastRiskTier: blastCounts,
    byPackage,
    ...(includeFindings
      ? {
          findings: sortedFindings.map((f) => ({
            cveId: f.cveId || f.findingId,
            packageKey: f.packageKey || f.resourceKey || null,
            installedVersion: f.installedVersion || null,
            targetVersion: f.targetVersion || null,
            iqMinFixVersion: f.iqMinFixVersion || null,
            iqMinSameMajorFixVersion: f.iqMinSameMajorFixVersion || null,
            iqAdvisorySource: f.iqAdvisorySource || f.iqAdvisory?.source || null,
            iqAdvisoryUrl: f.iqAdvisoryUrl || f.iqAdvisory?.advisoryUrl || null,
            iqAdvisorySummary: f.iqAdvisorySummary || f.iqAdvisory?.summary || null,
            iqVulnerableVersionRange: f.iqVulnerableVersionRange || f.iqAdvisory?.vulnerableVersionRange || null,
            internalLatestVersion: f.internalLatestVersion || null,
            internalLatestMinorVersion: f.internalLatestMinorVersion || null,
            internalLatestMajorVersion: f.internalLatestMajorVersion || null,
            internalMeetsAdvisoryMin: f.internalMeetsAdvisoryMin != null ? Boolean(f.internalMeetsAdvisoryMin) : null,
            externalFixVersion: f.externalFixVersion || null,
            externalFixUrl: f.externalFixUrl || null,
            externalLatestMinorVersion: f.externalLatestMinorVersion || null,
            externalLatestMajorVersion: f.externalLatestMajorVersion || null,
            externalMinorPackageUrl: f.externalMinorPackageUrl || null,
            externalMajorPackageUrl: f.externalMajorPackageUrl || null,
            externalTierCategory: f.externalTierCategory || 'NONE',
            externalFixRecordOnly: Boolean(f.externalFixRecordOnly),
            triageReasoning: f.triageReasoning || null,
            severity: normalizeSeverityKey(f.severity),
            cvss: f.cvss ?? null,
            kev: Boolean(f.kev),
            epss: f.epss ?? null,
            cwe: f.cwe || null,
            ssvcDecision: f.ssvcDecision || null,
            reachability: f.reachability || null,
            track: f.track || null,
            status: f.status || null,
            cleared: Boolean(f.cleared),
            prReady: Boolean(f.prReady),
            blastRiskTier: f.blastRiskTier || null,
            blastScore: f.blastScore ?? null,
            confidenceScore: f.confidenceScore ?? null,
            firstSeenDate: f.firstSeenDate || null,
            ageDays: f.ageDays ?? 0,
            iqPolicyAction: f.iqPolicyAction || null,
            iqReportUrl: f.iqReportUrl || app.iqReportUrl || null,
            recommendedAction: f.recommendedAction || null,
            plainEnglishSummary: f.plainEnglishSummary || null,
            deepDivePath: f.deepDivePath || null,
            proposalPath: f.proposalPath || null,
            vexPath: f.vexPath || null
          }))
        }
      : {})
  };
}

/**
 * Renders a per-application vulnerability breakdown query result as clean, junior-friendly GFM Markdown
 * with clickable Sonatype IQ Report URLs, severity/track matrices, and per-app CVE breakdowns.
 */
export function renderAppVulnerabilityBreakdownMarkdown(result) {
  const apps = result?.applications || [];
  const pt = result?.portfolioTotals || {};
  const lines = [
    `# Per-Application Vulnerability Breakdown (\`${result?.snapshotDate || 'N/A'}\`)`,
    '',
    `- **Task:** \`${result?.taskType || 'foss-remediation'}\` · **Applications:** **${apps.length}** · **Findings:** **${pt.clearedFindings ?? 0}/${pt.totalFindings ?? 0}** cleared (**${pt.openFindings ?? 0}** open, **${pt.clearanceRatePct ?? 100}%** clearance rate)`,
    `- **Open by Severity:** CRITICAL **${pt.bySeverity?.open?.CRITICAL ?? 0}** · HIGH **${pt.bySeverity?.open?.HIGH ?? 0}** · MEDIUM **${pt.bySeverity?.open?.MEDIUM ?? 0}** · LOW **${pt.bySeverity?.open?.LOW ?? 0}** · Open KEV **${pt.kevOpen ?? 0}**`,
    '',
    '## 1. Application Summary Matrix',
    ''
  ];

  if (apps.length === 0) {
    lines.push('- No matching application snapshots found in the SQLite ledger.', '');
    return normalizeMarkdown(lines.join('\n'));
  }

  lines.push(
    '| Application | Ecosystem | Build | Open (C / H / M / L) | Cleared / Total | Quick Wins / Scrutiny | Sonatype IQ Report |',
    '| :--- | :--- | :---: | :---: | :---: | :---: | :--- |'
  );
  for (const a of apps) {
    const sevOpen = a.bySeverity?.open || {};
    const iqCell = a.iqReportUrl
      ? /^https?:\/\//i.test(a.iqReportUrl)
        ? `[IQ Report](${a.iqReportUrl})${a.postIqReportUrl && /^https?:\/\//i.test(a.postIqReportUrl) ? ` · [Post-Scan](${a.postIqReportUrl})` : ''}`
        : `\`${a.iqReportUrl}\``
      : '-';
    lines.push(
      mdTableRow([
        `**${a.applicationId}**`,
        `\`${a.ecosystem}\``,
        `${a.buildVerified ? 'PASS' : 'CHECK'} (${a.buildStatus || 'N/A'})`,
        a.totals.totalFindings === 0 ? 'No findings' : `${sevOpen.CRITICAL || 0} / ${sevOpen.HIGH || 0} / ${sevOpen.MEDIUM || 0} / ${sevOpen.LOW || 0}`,
        a.totals.totalFindings === 0 ? 'No findings (0 / 0)' : `${a.totals.clearedFindings} / ${a.totals.totalFindings} (${a.totals.clearanceRatePct}%)`,
        a.totals.totalFindings === 0 ? '-' : `${a.totals.quickWinsTotal} / ${a.totals.scrutinyTotal}`,
        iqCell
      ])
    );
  }

  lines.push('', '## 2. Detailed Breakdown by Application', '');
  for (const a of apps) {
    lines.push(`### \`${a.applicationId}\` (${a.appName})`, '');
    lines.push(
      `- **Git Repo:** \`${a.gitRepoUrl || 'N/A'}\`${a.subpath ? ` (subpath \`${a.subpath}\`)` : ''} · **Ecosystem:** \`${a.ecosystem}\` · **Build:** **${a.buildStatus || 'N/A'}** (verified=${a.buildVerified ? 'YES' : 'NO'})`,
      `- **Sonatype IQ Report URL:** ${a.iqReportUrl ? (/^https?:\/\//i.test(a.iqReportUrl) ? `[${a.iqReportUrl}](${a.iqReportUrl})` : `\`${a.iqReportUrl}\``) : 'Not recorded'}${a.postIqReportUrl ? ` · **Post-Remediation IQ URL:** ${/^https?:\/\//i.test(a.postIqReportUrl) ? `[${a.postIqReportUrl}](${a.postIqReportUrl})` : `\`${a.postIqReportUrl}\``}` : ''}`,
      `- **Track Breakdown:** Dead Removal **${a.byTrack.DEAD_DEPENDENCY_REMOVAL?.total || 0}** · Minor/Patch **${a.byTrack.MINOR_OR_PATCH_UPGRADE?.total || 0}** · OpenVEX **${a.byTrack.OPENVEX_NOT_AFFECTED?.total || 0}** · Major Upgrade **${a.byTrack.MAJOR_UPGRADE_DEEP_DIVE?.total || 0}** · No-Fix/EOL **${a.byTrack.NO_FIX_REMEDIATION_PLAN?.total || 0}**`,
      ''
    );
    if (Array.isArray(a.findings) && a.findings.length > 0) {
      lines.push(
        '| CVE | Package & Version | Severity | Blast | Track | Status | Next Step |',
        '| :--- | :--- | :---: | :---: | :--- | :---: | :--- |'
      );
      for (const f of a.findings) {
        lines.push(
          mdTableRow([
            `\`${f.cveId}\``,
            `\`${f.packageKey || '-'}\` (\`${f.installedVersion || '-'} -> ${f.targetVersion || 'N/A'}\`)`,
            `**${f.severity}**${f.kev ? ' (KEV)' : ''}`,
            f.blastRiskTier ? `**${f.blastRiskTier}**` : '-',
            `\`${f.track || '-'}\``,
            f.cleared ? `CLEARED (${f.status || 'DONE'})` : `OPEN (${f.status || 'PENDING'})`,
            f.plainEnglishSummary || f.recommendedAction || '-'
          ])
        );
      }
      lines.push('');
    } else {
      lines.push('- **No findings** — 0 vulnerabilities detected for this application (no PR package required).', '');
    }
  }

  return normalizeMarkdown(lines.join('\n'));
}

function safeSlug(id) {
  return String(id || 'app').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 100);
}

function diffDays(dateA, dateB) {
  if (!dateA || !dateB) return 0;
  const a = Date.parse(`${String(dateA).slice(0, 10)}T00:00:00Z`);
  const b = Date.parse(`${String(dateB).slice(0, 10)}T00:00:00Z`);
  if (Number.isNaN(a) || Number.isNaN(b)) return 0;
  return Math.max(0, Math.round((b - a) / 86400000));
}

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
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

const LEDGER_SCHEMA_VERSION = 14;

function initSchema(db, { sqliteStrategy = null } = {}) {
  applySotaSqlitePragmas(db, { readonly: false, sqliteStrategy });
  db.exec(`

    CREATE TABLE IF NOT EXISTS runs (
      run_id TEXT PRIMARY KEY,
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      started_at TEXT NOT NULL,
      finished_at TEXT,
      status TEXT NOT NULL DEFAULT 'COMPLETED',
      total_apps INTEGER NOT NULL DEFAULT 0,
      build_verified_apps INTEGER NOT NULL DEFAULT 0,
      scheduler_mode TEXT DEFAULT 'EVENT_DRIVEN_DAG'
    );

    CREATE TABLE IF NOT EXISTS applications (
      application_id TEXT PRIMARY KEY,
      app_name TEXT NOT NULL,
      git_repo_url TEXT NOT NULL,
      subpath TEXT,
      default_branch TEXT DEFAULT 'main',
      ecosystem TEXT DEFAULT 'unknown',
      org_unit TEXT,
      owner_team TEXT,
      iq_server_url TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS app_snapshots (
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      commit_sha TEXT,
      discovery_source TEXT,
      iq_report_id TEXT,
      iq_report_url TEXT,
      build_status TEXT,
      build_verified INTEGER NOT NULL DEFAULT 0,
      build_exit_code INTEGER,
      build_log_path TEXT,
      review_report_path TEXT,
      total_findings INTEGER NOT NULL DEFAULT 0,
      cleared_findings INTEGER NOT NULL DEFAULT 0,
      open_critical INTEGER NOT NULL DEFAULT 0,
      open_high INTEGER NOT NULL DEFAULT 0,
      open_medium INTEGER NOT NULL DEFAULT 0,
      open_low INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (snapshot_date, task_type, application_id)
    );

    CREATE TABLE IF NOT EXISTS findings (
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      resource_key TEXT NOT NULL,
      package_key TEXT,
      installed_version TEXT,
      target_version TEXT,
      severity TEXT NOT NULL DEFAULT 'UNKNOWN',
      cvss REAL,
      kev INTEGER NOT NULL DEFAULT 0,
      epss REAL,
      reachability TEXT,
      track TEXT,
      status TEXT,
      cleared INTEGER NOT NULL DEFAULT 0,
      pr_ready INTEGER NOT NULL DEFAULT 0,
      first_seen_date TEXT NOT NULL,
      age_days INTEGER NOT NULL DEFAULT 0,
      iq_policy_action TEXT,
      evidence_path TEXT,
      PRIMARY KEY (snapshot_date, task_type, application_id, finding_id, resource_key)
    );

    CREATE TABLE IF NOT EXISTS daily_diffs (
      snapshot_date TEXT NOT NULL,
      prev_snapshot_date TEXT,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      resource_key TEXT NOT NULL,
      diff_type TEXT NOT NULL,
      cause_classification TEXT,
      prev_severity TEXT,
      curr_severity TEXT,
      prev_kev INTEGER NOT NULL DEFAULT 0,
      curr_kev INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (snapshot_date, task_type, application_id, finding_id, resource_key, diff_type)
    );

    CREATE INDEX IF NOT EXISTS idx_findings_app_date ON findings (application_id, snapshot_date);
    CREATE INDEX IF NOT EXISTS idx_findings_id_date ON findings (finding_id, snapshot_date);
    CREATE INDEX IF NOT EXISTS idx_findings_prior_seen ON findings (task_type, application_id, finding_id, resource_key, snapshot_date);
    CREATE INDEX IF NOT EXISTS idx_app_snapshots_date ON app_snapshots (snapshot_date, task_type);
    CREATE INDEX IF NOT EXISTS idx_app_snapshots_task_date ON app_snapshots (task_type, snapshot_date);
    CREATE INDEX IF NOT EXISTS idx_runs_date_task ON runs (snapshot_date, task_type);
    CREATE INDEX IF NOT EXISTS idx_daily_diffs_date ON daily_diffs (snapshot_date, task_type);

    CREATE TABLE IF NOT EXISTS repo_evidence_bundles (
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      repo_slug TEXT NOT NULL,
      git_repo_url TEXT NOT NULL,
      bundle_dir TEXT NOT NULL,
      manifest_sha256_path TEXT,
      structured_report_path TEXT,
      human_report_path TEXT,
      app_ids_json TEXT,
      summary_json TEXT,
      file_count INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (snapshot_date, task_type, repo_slug)
    );
    CREATE INDEX IF NOT EXISTS idx_repo_bundles_date ON repo_evidence_bundles (snapshot_date, task_type);
  `);

  // Backward-compatible additive migrations so even stripped legacy v1-v12 DBs heal cleanly!
  ensureColumn(db, 'applications', 'subpath', 'TEXT');
  ensureColumn(db, 'applications', 'default_branch', "TEXT DEFAULT 'main'");
  ensureColumn(db, 'applications', 'owner_team', 'TEXT');
  ensureColumn(db, 'applications', 'iq_server_url', 'TEXT');
  ensureColumn(db, 'applications', 'latest_iq_report_url', 'TEXT');
  ensureColumn(db, 'applications', 'tier', 'INTEGER DEFAULT 2');

  ensureColumn(db, 'app_snapshots', 'commit_sha', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'discovery_source', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'iq_report_id', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'iq_report_url', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'build_exit_code', 'INTEGER');
  ensureColumn(db, 'app_snapshots', 'build_log_path', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'review_report_path', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'duration_ms', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'app_snapshots', 'post_iq_report_url', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'evidence_bundle_dir', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'build_evidence_json', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'post_scan_json', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'bom_summary_json', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'iq_summary_json', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'sdlc_context_json', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'quarantine_info_json', 'TEXT');
  ensureColumn(db, 'app_snapshots', 'structured_report_json', 'TEXT');

  ensureColumn(db, 'findings', 'cvss', 'REAL');
  ensureColumn(db, 'findings', 'epss', 'REAL');
  ensureColumn(db, 'findings', 'reachability', 'TEXT');
  ensureColumn(db, 'findings', 'iq_policy_action', 'TEXT');
  ensureColumn(db, 'findings', 'evidence_path', 'TEXT');
  ensureColumn(db, 'findings', 'iq_report_url', 'TEXT');
  ensureColumn(db, 'findings', 'iq_min_fix_version', 'TEXT');
  ensureColumn(db, 'findings', 'iq_min_same_major_fix_version', 'TEXT');
  ensureColumn(db, 'findings', 'iq_recommended_versions_json', 'TEXT');
  ensureColumn(db, 'findings', 'iq_advisory_source', 'TEXT');
  ensureColumn(db, 'findings', 'iq_advisory_url', 'TEXT');
  ensureColumn(db, 'findings', 'iq_advisory_summary', 'TEXT');
  ensureColumn(db, 'findings', 'iq_vulnerable_version_range', 'TEXT');
  ensureColumn(db, 'findings', 'iq_advisory_json', 'TEXT');
  ensureColumn(db, 'findings', 'internal_latest_version', 'TEXT');
  ensureColumn(db, 'findings', 'internal_latest_minor_version', 'TEXT');
  ensureColumn(db, 'findings', 'internal_latest_major_version', 'TEXT');
  ensureColumn(db, 'findings', 'internal_meets_advisory_min', 'INTEGER');
  ensureColumn(db, 'findings', 'external_fix_version', 'TEXT');
  ensureColumn(db, 'findings', 'external_fix_url', 'TEXT');
  ensureColumn(db, 'findings', 'external_latest_minor_version', 'TEXT');
  ensureColumn(db, 'findings', 'external_latest_major_version', 'TEXT');
  ensureColumn(db, 'findings', 'external_minor_package_url', 'TEXT');
  ensureColumn(db, 'findings', 'external_major_package_url', 'TEXT');
  ensureColumn(db, 'findings', 'external_tier_category', 'TEXT');
  ensureColumn(db, 'findings', 'external_fix_record_only', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'findings', 'triage_reasoning_json', 'TEXT');
  ensureColumn(db, 'findings', 'internal_nexus_exhaustion_json', 'TEXT');
  ensureColumn(db, 'findings', 'blast_risk_tier', 'TEXT');
  ensureColumn(db, 'findings', 'blast_score', 'INTEGER');
  ensureColumn(db, 'findings', 'confidence_score', 'REAL');
  ensureColumn(db, 'findings', 'recommended_action', 'TEXT');
  ensureColumn(db, 'findings', 'plain_english_summary', 'TEXT');
  ensureColumn(db, 'findings', 'deep_dive_path', 'TEXT');
  ensureColumn(db, 'findings', 'proposal_path', 'TEXT');
  ensureColumn(db, 'findings', 'vex_path', 'TEXT');
  ensureColumn(db, 'findings', 'advisory_status', 'TEXT');
  ensureColumn(db, 'findings', 'nexus_status', 'TEXT');
  ensureColumn(db, 'findings', 'cwe', 'TEXT');
  ensureColumn(db, 'findings', 'ssvc_decision', 'TEXT');
  ensureColumn(db, 'findings', 'detail_json', 'TEXT');

  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_findings_iq_min_fix ON findings (snapshot_date, task_type, iq_min_fix_version);

    -- SOTA v10 (Schema v13): Materialized WITHOUT ROWID Latest-Snapshot Pointer Table + ACID Triggers
    -- Eliminates O(history) GROUP BY scans in v_latest_app_findings & v_latest_app_vulnerability_breakdown!
    CREATE TABLE IF NOT EXISTS task_latest_snapshots (
      task_type TEXT PRIMARY KEY,
      latest_snapshot_date TEXT NOT NULL,
      latest_run_id TEXT,
      updated_at TEXT NOT NULL
    ) WITHOUT ROWID;

    INSERT INTO task_latest_snapshots (task_type, latest_snapshot_date, latest_run_id, updated_at)
    SELECT task_type, MAX(snapshot_date), MAX(run_id), datetime('now')
    FROM app_snapshots
    GROUP BY task_type
    ON CONFLICT(task_type) DO UPDATE SET
      latest_snapshot_date = excluded.latest_snapshot_date,
      latest_run_id = excluded.latest_run_id,
      updated_at = excluded.updated_at;

    DROP TRIGGER IF EXISTS trg_app_snapshots_latest_ai;
    DROP TRIGGER IF EXISTS trg_app_snapshots_latest_au;
    DROP TRIGGER IF EXISTS trg_app_snapshots_latest_ad;

    CREATE TRIGGER trg_app_snapshots_latest_ai
    AFTER INSERT ON app_snapshots
    BEGIN
      INSERT INTO task_latest_snapshots (task_type, latest_snapshot_date, latest_run_id, updated_at)
      VALUES (NEW.task_type, NEW.snapshot_date, NEW.run_id, datetime('now'))
      ON CONFLICT(task_type) DO UPDATE SET
        latest_snapshot_date = CASE
          WHEN excluded.latest_snapshot_date >= task_latest_snapshots.latest_snapshot_date
          THEN excluded.latest_snapshot_date
          ELSE task_latest_snapshots.latest_snapshot_date
        END,
        latest_run_id = CASE
          WHEN excluded.latest_snapshot_date >= task_latest_snapshots.latest_snapshot_date
          THEN excluded.latest_run_id
          ELSE task_latest_snapshots.latest_run_id
        END,
        updated_at = datetime('now');
    END;

    CREATE TRIGGER trg_app_snapshots_latest_au
    AFTER UPDATE OF snapshot_date, task_type, run_id ON app_snapshots
    BEGIN
      INSERT INTO task_latest_snapshots (task_type, latest_snapshot_date, latest_run_id, updated_at)
      VALUES (NEW.task_type, NEW.snapshot_date, NEW.run_id, datetime('now'))
      ON CONFLICT(task_type) DO UPDATE SET
        latest_snapshot_date = CASE
          WHEN excluded.latest_snapshot_date >= task_latest_snapshots.latest_snapshot_date
          THEN excluded.latest_snapshot_date
          ELSE task_latest_snapshots.latest_snapshot_date
        END,
        latest_run_id = CASE
          WHEN excluded.latest_snapshot_date >= task_latest_snapshots.latest_snapshot_date
          THEN excluded.latest_run_id
          ELSE task_latest_snapshots.latest_run_id
        END,
        updated_at = datetime('now');
    END;

    CREATE TRIGGER trg_app_snapshots_latest_ad
    AFTER DELETE ON app_snapshots
    BEGIN
      DELETE FROM task_latest_snapshots WHERE task_type = OLD.task_type;
      INSERT INTO task_latest_snapshots (task_type, latest_snapshot_date, latest_run_id, updated_at)
      SELECT OLD.task_type, MAX(snapshot_date), MAX(run_id), datetime('now')
      FROM app_snapshots
      WHERE task_type = OLD.task_type
      HAVING MAX(snapshot_date) IS NOT NULL;
    END;

    -- SOTA Expression Indexes (makes case-insensitive LOWER()/UPPER() lookups 100% SARGable!)
    CREATE INDEX IF NOT EXISTS idx_apps_id_lower ON applications (LOWER(application_id));
    CREATE INDEX IF NOT EXISTS idx_apps_repo_lower ON applications (LOWER(git_repo_url));
    CREATE INDEX IF NOT EXISTS idx_apps_org_lower ON applications (LOWER(COALESCE(org_unit, '')), application_id);
    CREATE INDEX IF NOT EXISTS idx_app_snap_date_task_app_lower ON app_snapshots (snapshot_date, task_type, LOWER(application_id));
    CREATE INDEX IF NOT EXISTS idx_app_snap_task_app_lower_date ON app_snapshots (task_type, LOWER(application_id), snapshot_date DESC);
    CREATE INDEX IF NOT EXISTS idx_findings_date_task_app_lower ON findings (snapshot_date, task_type, LOWER(application_id), cleared);
    CREATE INDEX IF NOT EXISTS idx_findings_date_task_id_upper ON findings (snapshot_date, task_type, UPPER(finding_id), cleared);
    CREATE INDEX IF NOT EXISTS idx_findings_pkg_lower ON findings (snapshot_date, task_type, LOWER(package_key));
    CREATE INDEX IF NOT EXISTS idx_daily_diffs_date_task_app_lower ON daily_diffs (snapshot_date, task_type, LOWER(application_id), diff_type);
    CREATE INDEX IF NOT EXISTS idx_repo_bundles_date_task_slug_lower ON repo_evidence_bundles (snapshot_date, task_type, LOWER(repo_slug));

    -- SOTA Partial (Filtered) Indexes for High-Selectivity Urgent Triage & Gap Queries
    CREATE INDEX IF NOT EXISTS idx_findings_open_hot
      ON findings (snapshot_date, task_type, application_id, severity, kev, track)
      WHERE cleared = 0;
    CREATE INDEX IF NOT EXISTS idx_findings_kev_open
      ON findings (snapshot_date, task_type, application_id, finding_id)
      WHERE kev = 1 AND cleared = 0;
    CREATE INDEX IF NOT EXISTS idx_findings_external_only
      ON findings (snapshot_date, task_type, application_id, package_key, external_fix_version)
      WHERE external_fix_record_only = 1;
    CREATE INDEX IF NOT EXISTS idx_findings_advisory_gap
      ON findings (snapshot_date, task_type, application_id, package_key, iq_min_fix_version, internal_latest_version)
      WHERE internal_meets_advisory_min = 0;
  `);

  // Native SQLite views for instant 1-line SQL querying of per-application vulnerability breakdowns & IQ report URLs
  db.exec(`
    DROP VIEW IF EXISTS v_latest_app_vulnerability_breakdown;
    DROP VIEW IF EXISTS v_app_vulnerability_breakdown;
    DROP VIEW IF EXISTS v_latest_app_findings;

    CREATE VIEW v_app_vulnerability_breakdown AS
    SELECT
      s.snapshot_date,
      s.task_type,
      s.application_id,
      COALESCE(a.app_name, s.application_id) AS app_name,
      a.git_repo_url,
      a.subpath,
      COALESCE(a.ecosystem, 'unknown') AS ecosystem,
      a.org_unit,
      a.owner_team,
      a.iq_server_url,
      s.commit_sha,
      s.discovery_source,
      s.iq_report_id,
      COALESCE(s.iq_report_url, a.latest_iq_report_url) AS iq_report_url,
      s.post_iq_report_url,
      s.build_status,
      s.build_verified,
      s.evidence_bundle_dir,
      s.review_report_path,
      s.total_findings,
      s.cleared_findings,
      (s.total_findings - s.cleared_findings) AS open_findings,
      s.open_critical,
      s.open_high,
      s.open_medium,
      s.open_low,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS total_critical,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'HIGH' THEN 1 ELSE 0 END), 0) AS total_high,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS total_medium,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'LOW' THEN 1 ELSE 0 END), 0) AS total_low,
      COALESCE(SUM(CASE WHEN f.kev = 1 THEN 1 ELSE 0 END), 0) AS kev_total,
      COALESCE(SUM(CASE WHEN f.kev = 1 AND f.cleared = 0 THEN 1 ELSE 0 END), 0) AS kev_open,
      COALESCE(SUM(CASE WHEN f.track = 'DEAD_DEPENDENCY_REMOVAL' THEN 1 ELSE 0 END), 0) AS track_dead_removal,
      COALESCE(SUM(CASE WHEN f.track = 'MINOR_OR_PATCH_UPGRADE' THEN 1 ELSE 0 END), 0) AS track_minor_upgrade,
      COALESCE(SUM(CASE WHEN f.track = 'OPENVEX_NOT_AFFECTED' THEN 1 ELSE 0 END), 0) AS track_openvex,
      COALESCE(SUM(CASE WHEN f.track = 'MAJOR_UPGRADE_DEEP_DIVE' THEN 1 ELSE 0 END), 0) AS track_major_upgrade,
      COALESCE(SUM(CASE WHEN f.track = 'NO_FIX_REMEDIATION_PLAN' THEN 1 ELSE 0 END), 0) AS track_no_fix,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS blast_critical,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'HIGH' THEN 1 ELSE 0 END), 0) AS blast_high,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS blast_medium,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'LOW' THEN 1 ELSE 0 END), 0) AS blast_low,
      COALESCE(SUM(CASE WHEN f.pr_ready = 1 THEN 1 ELSE 0 END), 0) AS pr_ready_count,
      MAX(f.cvss) AS max_cvss,
      COALESCE(MAX(f.age_days), 0) AS max_age_days
    FROM app_snapshots s
    LEFT JOIN applications a ON a.application_id = s.application_id
    LEFT JOIN findings f
      ON f.snapshot_date = s.snapshot_date
     AND f.task_type = s.task_type
     AND f.application_id = s.application_id
    GROUP BY s.snapshot_date, s.task_type, s.application_id;

    -- SOTA Pushdown View: Joins task_latest_snapshots BEFORE GROUP BY so SQLite seeks ONLY
    -- the latest snapshot_date directly via B-tree / covering index (eliminates full-history co-routine scan!)
    CREATE VIEW v_latest_app_vulnerability_breakdown AS
    SELECT
      s.snapshot_date,
      s.task_type,
      s.application_id,
      COALESCE(a.app_name, s.application_id) AS app_name,
      a.git_repo_url,
      a.subpath,
      COALESCE(a.ecosystem, 'unknown') AS ecosystem,
      a.org_unit,
      a.owner_team,
      a.iq_server_url,
      s.commit_sha,
      s.discovery_source,
      s.iq_report_id,
      COALESCE(s.iq_report_url, a.latest_iq_report_url) AS iq_report_url,
      s.post_iq_report_url,
      s.build_status,
      s.build_verified,
      s.evidence_bundle_dir,
      s.review_report_path,
      s.total_findings,
      s.cleared_findings,
      (s.total_findings - s.cleared_findings) AS open_findings,
      s.open_critical,
      s.open_high,
      s.open_medium,
      s.open_low,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS total_critical,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'HIGH' THEN 1 ELSE 0 END), 0) AS total_high,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS total_medium,
      COALESCE(SUM(CASE WHEN UPPER(f.severity) = 'LOW' THEN 1 ELSE 0 END), 0) AS total_low,
      COALESCE(SUM(CASE WHEN f.kev = 1 THEN 1 ELSE 0 END), 0) AS kev_total,
      COALESCE(SUM(CASE WHEN f.kev = 1 AND f.cleared = 0 THEN 1 ELSE 0 END), 0) AS kev_open,
      COALESCE(SUM(CASE WHEN f.track = 'DEAD_DEPENDENCY_REMOVAL' THEN 1 ELSE 0 END), 0) AS track_dead_removal,
      COALESCE(SUM(CASE WHEN f.track = 'MINOR_OR_PATCH_UPGRADE' THEN 1 ELSE 0 END), 0) AS track_minor_upgrade,
      COALESCE(SUM(CASE WHEN f.track = 'OPENVEX_NOT_AFFECTED' THEN 1 ELSE 0 END), 0) AS track_openvex,
      COALESCE(SUM(CASE WHEN f.track = 'MAJOR_UPGRADE_DEEP_DIVE' THEN 1 ELSE 0 END), 0) AS track_major_upgrade,
      COALESCE(SUM(CASE WHEN f.track = 'NO_FIX_REMEDIATION_PLAN' THEN 1 ELSE 0 END), 0) AS track_no_fix,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS blast_critical,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'HIGH' THEN 1 ELSE 0 END), 0) AS blast_high,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS blast_medium,
      COALESCE(SUM(CASE WHEN UPPER(COALESCE(f.blast_risk_tier, '')) = 'LOW' THEN 1 ELSE 0 END), 0) AS blast_low,
      COALESCE(SUM(CASE WHEN f.pr_ready = 1 THEN 1 ELSE 0 END), 0) AS pr_ready_count,
      MAX(f.cvss) AS max_cvss,
      COALESCE(MAX(f.age_days), 0) AS max_age_days
    FROM task_latest_snapshots latest
    INNER JOIN app_snapshots s
      ON s.task_type = latest.task_type
     AND s.snapshot_date = latest.latest_snapshot_date
    LEFT JOIN applications a ON a.application_id = s.application_id
    LEFT JOIN findings f
      ON f.snapshot_date = s.snapshot_date
     AND f.task_type = s.task_type
     AND f.application_id = s.application_id
    GROUP BY s.snapshot_date, s.task_type, s.application_id;

    CREATE VIEW v_latest_app_findings AS
    SELECT
      f.snapshot_date,
      f.task_type,
      f.application_id,
      COALESCE(a.app_name, f.application_id) AS app_name,
      a.git_repo_url,
      a.ecosystem,
      a.org_unit,
      a.owner_team,
      f.finding_id,
      f.resource_key,
      f.package_key,
      f.installed_version,
      f.target_version,
      f.iq_min_fix_version,
      f.iq_min_same_major_fix_version,
      f.iq_advisory_source,
      f.iq_advisory_url,
      f.iq_advisory_summary,
      f.iq_vulnerable_version_range,
      f.internal_latest_version,
      f.internal_latest_minor_version,
      f.internal_latest_major_version,
      f.internal_meets_advisory_min,
      f.external_fix_version,
      f.external_fix_url,
      f.external_latest_minor_version,
      f.external_latest_major_version,
      f.external_minor_package_url,
      f.external_major_package_url,
      f.external_tier_category,
      f.external_fix_record_only,
      f.triage_reasoning_json,
      f.nexus_status,
      f.severity,
      f.cvss,
      f.kev,
      f.epss,
      f.cwe,
      f.reachability,
      f.track,
      f.status,
      f.cleared,
      f.pr_ready,
      f.first_seen_date,
      f.age_days,
      f.iq_policy_action,
      COALESCE(f.iq_report_url, s.iq_report_url, a.latest_iq_report_url) AS iq_report_url,
      s.post_iq_report_url,
      f.blast_risk_tier,
      f.blast_score,
      f.confidence_score,
      f.recommended_action,
      f.plain_english_summary,
      f.deep_dive_path,
      f.proposal_path,
      f.vex_path,
      s.build_status,
      s.build_verified,
      s.evidence_bundle_dir
    FROM findings f
    INNER JOIN task_latest_snapshots latest
      ON latest.task_type = f.task_type
     AND latest.latest_snapshot_date = f.snapshot_date
    LEFT JOIN applications a ON a.application_id = f.application_id
    LEFT JOIN app_snapshots s
      ON s.snapshot_date = f.snapshot_date
     AND s.task_type = f.task_type
     AND s.application_id = f.application_id;

    -- Schema v8 (Wave 3 B-OPT): Negative Repair Memory (cross-pass & cross-repo DO NOT RETRY memory)
    CREATE TABLE IF NOT EXISTS negative_repair_memory (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      snapshot_date TEXT NOT NULL,
      application_id TEXT,
      ecosystem TEXT NOT NULL DEFAULT 'unknown',
      error_signature_id TEXT NOT NULL,
      package_key TEXT,
      attempted_version TEXT,
      attempted_action TEXT NOT NULL,
      rejection_reason TEXT NOT NULL,
      outcome_type TEXT NOT NULL DEFAULT 'BUILD_FAILED',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_neg_repair_sig ON negative_repair_memory (error_signature_id, ecosystem);
    CREATE INDEX IF NOT EXISTS idx_neg_repair_pkg ON negative_repair_memory (package_key, attempted_version);

    -- Schema v8 (Wave 3 B-OPT): Structured LLM Invocation ROI Telemetry & Pre-Aggregated Component View
    CREATE TABLE IF NOT EXISTS llm_invocations (
      invocation_id TEXT PRIMARY KEY,
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT,
      cve_id TEXT,
      component TEXT NOT NULL,
      model_tier TEXT NOT NULL,
      model_name TEXT NOT NULL,
      pass_number INTEGER NOT NULL DEFAULT 1,
      escalated INTEGER NOT NULL DEFAULT 0,
      escalation_reason TEXT,
      prompt_tokens INTEGER NOT NULL DEFAULT 0,
      cached_tokens INTEGER NOT NULL DEFAULT 0,
      completion_tokens INTEGER NOT NULL DEFAULT 0,
      total_tokens INTEGER NOT NULL DEFAULT 0,
      estimated_cost_usd REAL NOT NULL DEFAULT 0,
      cache_savings_usd REAL NOT NULL DEFAULT 0,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      succeeded INTEGER NOT NULL DEFAULT 1,
      outcome_code TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_llm_inv_date_comp ON llm_invocations (snapshot_date, task_type, component);
    CREATE INDEX IF NOT EXISTS idx_llm_inv_tier ON llm_invocations (model_tier, component);

    DROP VIEW IF EXISTS v_llm_roi_by_component;
    CREATE VIEW v_llm_roi_by_component AS
    SELECT
      snapshot_date,
      task_type,
      component,
      model_tier,
      COUNT(*) AS total_invocations,
      SUM(CASE WHEN succeeded = 1 THEN 1 ELSE 0 END) AS succeeded_invocations,
      ROUND(
        CASE WHEN COUNT(*) > 0 THEN (SUM(CASE WHEN succeeded = 1 THEN 1 ELSE 0 END) * 100.0) / COUNT(*) ELSE 0.0 END,
        1
      ) AS success_rate_pct,
      SUM(CASE WHEN escalated = 1 THEN 1 ELSE 0 END) AS escalated_count,
      SUM(prompt_tokens) AS prompt_tokens,
      SUM(cached_tokens) AS cached_tokens,
      SUM(completion_tokens) AS completion_tokens,
      SUM(total_tokens) AS total_tokens,
      ROUND(
        CASE WHEN SUM(prompt_tokens) > 0 THEN (SUM(cached_tokens) * 100.0) / SUM(prompt_tokens) ELSE 0.0 END,
        1
      ) AS kv_cache_hit_pct,
      ROUND(SUM(estimated_cost_usd), 6) AS total_cost_usd,
      ROUND(SUM(cache_savings_usd), 6) AS total_cache_savings_usd,
      ROUND(
        CASE WHEN SUM(CASE WHEN succeeded = 1 THEN 1 ELSE 0 END) > 0
          THEN SUM(estimated_cost_usd) / SUM(CASE WHEN succeeded = 1 THEN 1 ELSE 0 END)
          ELSE SUM(estimated_cost_usd)
        END,
        6
      ) AS cost_per_success_usd,
      ROUND(AVG(latency_ms), 0) AS avg_latency_ms
    FROM llm_invocations
    GROUP BY snapshot_date, task_type, component, model_tier;

    -- Schema v9 (Wave 4 C->I): Distillation Flywheel, Symbol/Migration Intel, Watchdog Inbox & Team Conventions
    CREATE TABLE IF NOT EXISTS verified_codemods (
      rule_id TEXT PRIMARY KEY,
      ecosystem TEXT NOT NULL,
      package_key TEXT NOT NULL,
      from_major INTEGER NOT NULL,
      to_major INTEGER NOT NULL,
      extensions_json TEXT NOT NULL,
      operations_json TEXT NOT NULL,
      replay_verified INTEGER NOT NULL DEFAULT 1,
      source_repo TEXT,
      cve_id TEXT,
      rationale TEXT,
      hit_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_verified_codemods_lookup
      ON verified_codemods (ecosystem, package_key, from_major, to_major);

    CREATE TABLE IF NOT EXISTS learned_cohesive_families (
      family_id TEXT PRIMARY KEY,
      ecosystem TEXT NOT NULL,
      member_packages_json TEXT NOT NULL,
      source_signature_id TEXT,
      verified_count INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_learned_cohesive_eco ON learned_cohesive_families (ecosystem);

    CREATE TABLE IF NOT EXISTS cve_symbol_intel (
      cve_id TEXT NOT NULL,
      ecosystem TEXT NOT NULL DEFAULT 'unknown',
      package_key TEXT NOT NULL DEFAULT '',
      import_prefixes_json TEXT NOT NULL,
      vulnerable_classes_json TEXT NOT NULL,
      vulnerable_methods_json TEXT NOT NULL,
      safe_sibling_apis_json TEXT NOT NULL,
      exploit_preconditions TEXT,
      source TEXT NOT NULL DEFAULT 'LLM_VERIFIED',
      auto_vex_blocked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      PRIMARY KEY (cve_id, ecosystem, package_key)
    );
    CREATE INDEX IF NOT EXISTS idx_cve_symbol_intel_cve ON cve_symbol_intel (cve_id);

    CREATE TABLE IF NOT EXISTS library_migration_intel (
      package_key TEXT NOT NULL,
      ecosystem TEXT NOT NULL DEFAULT 'unknown',
      from_version TEXT NOT NULL,
      to_version TEXT NOT NULL,
      method_impacts_json TEXT NOT NULL,
      release_notes_url TEXT,
      verified_quotes_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      PRIMARY KEY (package_key, ecosystem, from_version, to_version)
    );

    CREATE TABLE IF NOT EXISTS watchdog_control_inbox (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      run_id TEXT NOT NULL DEFAULT 'default',
      directives_json TEXT NOT NULL,
      source_agent TEXT NOT NULL DEFAULT 'tier2-supervisor',
      rationale TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      rejection_reason TEXT,
      applied_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_watchdog_inbox_pending ON watchdog_control_inbox (run_id, status);

    CREATE TABLE IF NOT EXISTS repo_team_conventions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      application_id TEXT,
      repo_slug TEXT NOT NULL,
      category TEXT NOT NULL,
      rule_text TEXT NOT NULL,
      source_pr TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_repo_conventions_slug ON repo_team_conventions (repo_slug, application_id);

    -- Schema v10 (Wave v6.0): Pre-Existing Flaky Test Quarantine Registry
    CREATE TABLE IF NOT EXISTS flaky_tests_registry (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      application_id TEXT,
      repo_slug TEXT NOT NULL,
      test_name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'QUARANTINED',
      flake_count INTEGER NOT NULL DEFAULT 1,
      last_attempts_to_pass INTEGER NOT NULL DEFAULT 1,
      note TEXT,
      updated_at TEXT NOT NULL,
      UNIQUE(repo_slug, test_name)
    );
    CREATE INDEX IF NOT EXISTS idx_flaky_tests_repo ON flaky_tests_registry (repo_slug, status);
  `);

  // Optional Value Stream column (kept NULL until explicitly provided or supplemented later — never guessed!)
  ensureColumn(db, 'applications', 'value_stream', 'TEXT');
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_apps_value_stream ON applications (value_stream);

    CREATE TABLE IF NOT EXISTS schema_reconciliation_cache (
      fingerprint TEXT PRIMARY KEY,
      plan_json TEXT NOT NULL,
      strategy TEXT NOT NULL,
      reconciled_at TEXT NOT NULL,
      verified INTEGER NOT NULL DEFAULT 1
    );

    DROP VIEW IF EXISTS v_value_stream_status;
    CREATE VIEW v_value_stream_status AS
    SELECT
      s.snapshot_date,
      s.task_type,
      NULLIF(TRIM(COALESCE(a.value_stream, '')), '') AS value_stream,
      COUNT(DISTINCT s.application_id) AS apps_count,
      COUNT(DISTINCT COALESCE(NULLIF(a.git_repo_url, ''), s.application_id)) AS repos_count,
      SUM(CASE WHEN s.build_verified = 1 THEN 1 ELSE 0 END) AS build_verified_apps,
      ROUND(
        CASE WHEN COUNT(DISTINCT s.application_id) > 0
          THEN (SUM(CASE WHEN s.build_verified = 1 THEN 1 ELSE 0 END) * 100.0) / COUNT(DISTINCT s.application_id)
          ELSE 100.0 END,
        1
      ) AS build_verification_pct,
      COALESCE(SUM(s.total_findings), 0) AS total_cves,
      COALESCE(SUM(s.cleared_findings), 0) AS cleared_cves,
      COALESCE(SUM(s.total_findings - s.cleared_findings), 0) AS open_cves,
      COALESCE(SUM(s.open_critical), 0) AS open_critical,
      COALESCE(SUM(s.open_high), 0) AS open_high,
      COALESCE(SUM(s.open_medium), 0) AS open_medium,
      COALESCE(SUM(s.open_low), 0) AS open_low,
      COALESCE(SUM(s.llm_tokens_total), 0) AS total_llm_tokens,
      ROUND(COALESCE(SUM(s.estimated_cost_usd), 0), 4) AS total_estimated_cost_usd
    FROM app_snapshots s
    LEFT JOIN applications a ON a.application_id = s.application_id
    GROUP BY s.snapshot_date, s.task_type, NULLIF(TRIM(COALESCE(a.value_stream, '')), '');

    CREATE TABLE IF NOT EXISTS parent_bom_cohorts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      run_id TEXT NOT NULL,
      snapshot_date TEXT NOT NULL,
      parent_key TEXT NOT NULL,
      installed_version TEXT NOT NULL,
      recommended_version TEXT,
      availability TEXT NOT NULL DEFAULT 'MONITORED',
      scm_repo_url TEXT,
      affected_repos_count INTEGER NOT NULL DEFAULT 0,
      subsumed_cves_count INTEGER NOT NULL DEFAULT 0,
      critical_high_cleared INTEGER NOT NULL DEFAULT 0,
      stale_overrides_cleaned INTEGER NOT NULL DEFAULT 0,
      canary_pass_rate_pct REAL,
      leverage_multiplier INTEGER NOT NULL DEFAULT 1,
      proposed_pom_patch_xml TEXT,
      affected_repos_json TEXT,
      updated_at TEXT NOT NULL,
      UNIQUE(run_id, parent_key, installed_version)
    );
    CREATE INDEX IF NOT EXISTS idx_parent_bom_cohorts_date ON parent_bom_cohorts (snapshot_date, affected_repos_count DESC);

    DROP VIEW IF EXISTS v_parent_bom_fleet_leverage;
    CREATE VIEW v_parent_bom_fleet_leverage AS
    SELECT
      snapshot_date,
      parent_key,
      installed_version,
      recommended_version,
      availability,
      scm_repo_url,
      affected_repos_count,
      subsumed_cves_count,
      critical_high_cleared,
      stale_overrides_cleaned,
      canary_pass_rate_pct,
      leverage_multiplier,
      proposed_pom_patch_xml
    FROM parent_bom_cohorts
    WHERE snapshot_date = (SELECT MAX(snapshot_date) FROM parent_bom_cohorts)
    ORDER BY affected_repos_count DESC, subsumed_cves_count DESC;
  `);

  initExecutiveMetricsSchema(db, ensureColumn);

  // SOTA Covering Indexes (created AFTER initExecutiveMetricsSchema adds telemetry columns so
  // v_app_vulnerability_breakdown, v_executive_portfolio_kpis, queryTrend & resume checks run index-only!)
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_findings_breakdown_cover
      ON findings (snapshot_date, task_type, application_id, cleared, severity, kev, track, blast_risk_tier, pr_ready, cvss, age_days, subsumed_by_parent, effort_tier, estimated_dev_hours, quarantined);
    CREATE INDEX IF NOT EXISTS idx_app_snapshots_kpi_cover
      ON app_snapshots (task_type, snapshot_date DESC, application_id, build_verified, total_findings, cleared_findings, open_critical, open_high, open_medium, open_low, duration_ms, llm_tokens_total, estimated_cost_usd, cas_hit, build_status);
  `);
}

/**
 * Resolves persistent ledger & co-located ontology paths so sandboxed OpenCode / CI runners can mount
 * ONE external persistent folder for the SQLite DB file, persisted ontology files, and daily snapshots.
 *
 * Precedence for SQLite DB file:
 *   1. Explicit `dbPath` (`--db-path`)
 *   2. `CYBER_LEDGER_DB_PATH` or `FOSS_LEDGER_DB_PATH` env var
 *   3. `<dataDir>/foss-ledger.sqlite`
 *
 * Precedence for Snapshot Data Directory:
 *   1. Explicit `dataDir` (`--data-dir` / `--store`)
 *   2. `CYBER_DATA_DIR` or `FOSS_DATA_DIR` env var
 *   3. Parent directory of explicit `dbPath` (when provided)
 *   4. `.foss-remediator/cyber-ledger`
 *
 * Precedence for Co-Located Persisted Ontology Directory:
 *   1. Explicit `ontologyDir` (`--ontology-dir`)
 *   2. `CYBER_ONTOLOGY_DIR` or `FOSS_ONTOLOGY_DIR` env var
 *   3. `<dirname(resolvedDbPath)>/ontology` (always co-located alongside the mounted SQLite DB file!)
 */
export function resolveLedgerPaths({ dataDir = null, dbPath = null, ontologyDir = null, env = process.env } = {}) {
  const rawDb = dbPath || env?.CYBER_LEDGER_DB_PATH || env?.FOSS_LEDGER_DB_PATH || null;
  const rawDir = dataDir || env?.CYBER_DATA_DIR || env?.FOSS_DATA_DIR || null;
  const rawOnt = ontologyDir || env?.CYBER_ONTOLOGY_DIR || env?.FOSS_ONTOLOGY_DIR || null;

  let resolvedDbPath = null;
  if (rawDb) {
    const absDb = path.resolve(String(rawDb));
    const looksLikeFile = /\.(sqlite|sqlite3|db)$/i.test(absDb) || (fs.existsSync(absDb) && fs.statSync(absDb).isFile());
    resolvedDbPath = looksLikeFile ? absDb : path.join(absDb, 'foss-ledger.sqlite');
  }

  const resolvedDataDir = rawDir
    ? path.resolve(String(rawDir))
    : resolvedDbPath
      ? path.dirname(resolvedDbPath)
      : path.resolve('.foss-remediator/cyber-ledger');

  if (!resolvedDbPath) {
    resolvedDbPath = path.join(resolvedDataDir, 'foss-ledger.sqlite');
  }

  const resolvedOntologyDir = rawOnt
    ? path.resolve(String(rawOnt))
    : path.join(path.dirname(resolvedDbPath), 'ontology');

  return {
    dataDir: resolvedDataDir,
    dbPath: resolvedDbPath,
    ontologyDir: resolvedOntologyDir
  };
}

/**
 * Structured, queryable SQLite WAL Cyber Ledger + Operational Ontology + Delta-Edge Knowledge Graph +
 * Built-in FTS5 Index + Immutable Daily Snapshot Manager.
 */
export function openCyberLedger(
  dataDir = null,
  { readonly = false, dbPath = null, ontologyDir = null, sqliteStrategy = null, env = process.env } = {}
) {
  const resolved = resolveLedgerPaths({ dataDir, dbPath, ontologyDir, env });
  const absDir = resolved.dataDir;
  const finalDbPath = resolved.dbPath;
  const finalOntologyDir = resolved.ontologyDir;
  let workingDbPath = finalDbPath;
  let stagedLocalDir = null;

  if (!readonly) {
    fs.mkdirSync(absDir, { recursive: true });
    fs.mkdirSync(path.dirname(finalDbPath), { recursive: true });
    fs.mkdirSync(finalOntologyDir, { recursive: true });

    // Hyper-V / 9p / DrvFs local staging: operate SQLite WAL on fast local tmpdir and sync back on close/finalize!
    if (sqliteStrategy?.stageLocallyOnFastFs) {
      stagedLocalDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-ledger-stage-'));
      workingDbPath = path.join(stagedLocalDir, path.basename(finalDbPath));
      if (fs.existsSync(finalDbPath)) {
        fs.copyFileSync(finalDbPath, workingDbPath);
      }
    }
  }
  const db = new DatabaseSync(workingDbPath, readonly ? { readOnly: true } : {});
  const syncStagedDbToMounted = () => {
    if (!stagedLocalDir || readonly) return;
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // ignore if DELETE journal or already closed
    }
    try {
      if (fs.existsSync(workingDbPath)) {
        const tmpDst = `${finalDbPath}.sync-${process.pid}-${Date.now()}`;
        fs.copyFileSync(workingDbPath, tmpDst);
        fs.renameSync(tmpDst, finalDbPath);
      }
    } catch {
      // non-fatal best-effort sync
    }
  };
  let ontologyHydration = null;
  let stmtCache = null;
  let hasTaskLatestTable = false;
  let durable = null;
  let analysis = null;
  let memory = null;
  try {
    if (!readonly) {
      applySotaSqlitePragmas(db, { readonly: false, sqliteStrategy });
      const currentSchemaVersion = Number(db.prepare('PRAGMA user_version').get()?.user_version || 0);
      const hasCoreOntologyTable = Boolean(
        db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='ontology_classes'`).get()
      );
      const hasMemoryTable = Boolean(
        db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='memory_trajectories'`).get()
      );
      const hasLatestPointerTable = Boolean(
        db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='task_latest_snapshots'`).get()
      );
      if (currentSchemaVersion < LEDGER_SCHEMA_VERSION || !hasCoreOntologyTable || !hasMemoryTable || !hasLatestPointerTable) {
        initSchema(db, { sqliteStrategy });
        initOntologyAndGraphSchema(db);
        initStructuredAnalysisSchema(db, { disableMmap: Boolean(sqliteStrategy?.disableMmap) });
        initDurableWorkflowSchema(db);
        initMemoryAndRsiSchema(db);
        db.exec(`PRAGMA user_version = ${LEDGER_SCHEMA_VERSION};`);
        runSqliteMaintenance(db, { readonly: false, fullAnalyze: false });
      } else {
        // Tier-0 0-token self-healing: repair any missing canonical column drift even if user_version is current
        repairCanonicalSchemaDriftSync(db);
      }
      ontologyHydration = hydrateOntologyFromMountedDir(db, finalOntologyDir, { readonly: false });
    } else {
      applySotaSqlitePragmas(db, { readonly: true, sqliteStrategy });
    }
    stmtCache = createPreparedStatementCache(db, { maxEntries: 256 });
    hasTaskLatestTable = Boolean(
      db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='task_latest_snapshots'`).get()
    );
    durable = createDurableWorkflowStore(db);
    analysis = createStructuredAnalysisStore(db);
    memory = createMemoryStore(db);
  } catch (initErr) {
    try {
      db.close();
    } catch {
      // ignore close error during init rollback
    }
    throw initErr;
  }
  const resolveLatestSnapshotDate = (taskType = 'foss-remediation') => {
    if (hasTaskLatestTable) {
      const ptr = stmtCache
        .prepare(`SELECT latest_snapshot_date AS d FROM task_latest_snapshots WHERE task_type = ?`)
        .get(taskType);
      if (ptr?.d) return ptr.d;
    }
    return (
      stmtCache
        .prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots WHERE task_type = ?`)
        .get(taskType)?.d || null
    );
  };

  const promoteFileToLatest = (srcPath, dstPath, fallbackContent) => {
    try {
      const tmpLink = `${dstPath}.tmp-${process.pid}-${Date.now()}`;
      try {
        if (fs.existsSync(tmpLink)) fs.unlinkSync(tmpLink);
        fs.linkSync(srcPath, tmpLink);
        fs.renameSync(tmpLink, dstPath);
        return;
      } catch {
        try {
          if (fs.existsSync(tmpLink)) fs.unlinkSync(tmpLink);
        } catch {
          // ignore
        }
      }
    } catch {
      // Fall through to atomic write
    }
    atomicWriteFileSync(dstPath, fallbackContent);
  };

  const getAppSnapshotWithFindings = (
    snapshotDate,
    taskType,
    { applicationId = null, orgUnit = null, onlyOpen = false, includeBlobs = true } = {}
  ) => {
    const appConds = ['s.snapshot_date = ?', 's.task_type = ?'];
    const appParams = [snapshotDate, taskType];
    if (applicationId) {
      appConds.push('LOWER(s.application_id) = LOWER(?)');
      appParams.push(String(applicationId));
    }
    if (orgUnit) {
      appConds.push('LOWER(COALESCE(a.org_unit, \'\')) = LOWER(?)');
      appParams.push(String(orgUnit));
    }

    const appCols = includeBlobs
      ? `s.*, a.app_name, a.git_repo_url, a.subpath, a.default_branch, a.ecosystem, a.org_unit, a.owner_team, a.iq_server_url, a.latest_iq_report_url`
      : `s.snapshot_date, s.task_type, s.application_id, s.run_id, s.commit_sha, s.discovery_source, s.iq_report_id, s.iq_report_url, s.post_iq_report_url, s.iq_summary_json, s.build_status, s.build_verified, s.build_exit_code, s.build_log_path, s.review_report_path, s.evidence_bundle_dir, s.total_findings, s.cleared_findings, s.open_critical, s.open_high, s.open_medium, s.open_low, s.duration_ms, a.app_name, a.git_repo_url, a.subpath, a.default_branch, a.ecosystem, a.org_unit, a.owner_team, a.iq_server_url, a.latest_iq_report_url`;

    const appRows = stmtCache
      .prepare(
        `SELECT ${appCols}
         FROM app_snapshots s
         LEFT JOIN applications a ON a.application_id = s.application_id
         WHERE ${appConds.join(' AND ')}
         ORDER BY s.application_id`
      )
      .all(...appParams);

    if (appRows.length === 0) return [];

    // 1 single batched query for all findings across all returned apps (eliminates N+1 query storm!)
    const fConds = ['snapshot_date = ?', 'task_type = ?'];
    const fParams = [snapshotDate, taskType];
    if (applicationId) {
      fConds.push('LOWER(application_id) = LOWER(?)');
      fParams.push(String(applicationId));
    }
    if (onlyOpen) {
      fConds.push('cleared = 0');
    }
    const fCols = includeBlobs
      ? '*'
      : `application_id, finding_id, resource_key, package_key, installed_version, target_version, iq_min_fix_version, iq_min_same_major_fix_version, iq_advisory_source, iq_advisory_url, iq_advisory_summary, iq_vulnerable_version_range, internal_latest_version, internal_latest_minor_version, internal_latest_major_version, internal_meets_advisory_min, external_fix_version, external_fix_url, external_latest_minor_version, external_latest_major_version, external_minor_package_url, external_major_package_url, external_tier_category, external_fix_record_only, triage_reasoning_json, severity, cvss, kev, epss, cwe, ssvc_decision, reachability, track, status, cleared, pr_ready, first_seen_date, age_days, iq_policy_action, iq_report_url, blast_risk_tier, blast_score, confidence_score, advisory_status, nexus_status, recommended_action, plain_english_summary, evidence_path, deep_dive_path, proposal_path, vex_path`;

    const allFindingRows = stmtCache
      .prepare(`SELECT ${fCols} FROM findings WHERE ${fConds.join(' AND ')} ORDER BY application_id, finding_id, resource_key`)
      .all(...fParams);

    const findingsByApp = new Map();
    for (const f of allFindingRows) {
      let arr = findingsByApp.get(f.application_id);
      if (!arr) {
        arr = [];
        findingsByApp.set(f.application_id, arr);
      }
      arr.push(f);
    }

    return appRows.map((row) => {
      const fRows = findingsByApp.get(row.application_id) || [];
      const iqSummaryObj = safeJsonParse(row.iq_summary_json, null);
      const postScanObj = includeBlobs ? safeJsonParse(row.post_scan_json, null) : null;
      const effectiveIqReportUrl =
        row.iq_report_url ||
        row.latest_iq_report_url ||
        iqSummaryObj?.primaryReportUrl ||
        iqSummaryObj?.reportUrls?.[0] ||
        fRows.find((f) => f.iq_report_url)?.iq_report_url ||
        null;
      const effectivePostIqReportUrl = row.post_iq_report_url || postScanObj?.reportUrl || null;
      return {
        applicationId: row.application_id,
        appName: row.app_name || row.application_id,
        gitRepoUrl: row.git_repo_url,
        subpath: row.subpath || null,
        defaultBranch: row.default_branch || 'main',
        ecosystem: row.ecosystem || 'unknown',
        orgUnit: row.org_unit || null,
        ownerTeam: row.owner_team || null,
        iqServerUrl: row.iq_server_url || null,
        snapshotDate: row.snapshot_date,
        taskType: row.task_type,
        runId: row.run_id,
        commitSha: row.commit_sha || null,
        discoverySource: row.discovery_source || null,
        iqReportId: row.iq_report_id || null,
        iqReportUrl: effectiveIqReportUrl,
        postIqReportUrl: effectivePostIqReportUrl,
        buildStatus: row.build_status,
        buildVerified: Boolean(row.build_verified),
        buildExitCode: row.build_exit_code,
        buildLogPath: row.build_log_path || null,
        reviewReportPath: row.review_report_path || null,
        evidenceBundleDir: row.evidence_bundle_dir || null,
        buildEvidence: includeBlobs ? safeJsonParse(row.build_evidence_json, null) : null,
        postRemediationScan: postScanObj,
        bomSummary: includeBlobs ? safeJsonParse(row.bom_summary_json, null) : null,
        iqSummary: iqSummaryObj,
        sdlcContextSummary: includeBlobs ? safeJsonParse(row.sdlc_context_json, null) : null,
        quarantineInfo: includeBlobs ? safeJsonParse(row.quarantine_info_json, null) : null,
        structuredReport: includeBlobs ? safeJsonParse(row.structured_report_json, null) : null,
        totalFindings: row.total_findings,
        clearedFindings: row.cleared_findings,
        openByCriticality: {
          CRITICAL: row.open_critical,
          HIGH: row.open_high,
          MEDIUM: row.open_medium,
          LOW: row.open_low
        },
        durationMs: row.duration_ms,
        findings: fRows.map((f) => ({
          findingId: f.finding_id,
          cveId: f.finding_id,
          resourceKey: f.resource_key,
          packageUrl: f.resource_key,
          packageKey: f.package_key,
          installedVersion: f.installed_version,
          targetVersion: f.target_version,
          iqMinFixVersion: f.iq_min_fix_version || null,
          iqMinSameMajorFixVersion: f.iq_min_same_major_fix_version || null,
          iqRecommendedVersions: includeBlobs ? safeJsonParse(f.iq_recommended_versions_json, null) : null,
          iqAdvisorySource: f.iq_advisory_source || null,
          iqAdvisoryUrl: f.iq_advisory_url || null,
          iqAdvisorySummary: f.iq_advisory_summary || null,
          iqVulnerableVersionRange: f.iq_vulnerable_version_range || null,
          iqAdvisory: includeBlobs ? safeJsonParse(f.iq_advisory_json, null) : null,
          internalLatestVersion: f.internal_latest_version || null,
          internalLatestMinorVersion: f.internal_latest_minor_version || null,
          internalLatestMajorVersion: f.internal_latest_major_version || null,
          internalMeetsAdvisoryMin: f.internal_meets_advisory_min != null ? Boolean(f.internal_meets_advisory_min) : null,
          externalFixVersion: f.external_fix_version || null,
          externalFixUrl: f.external_fix_url || null,
          externalLatestMinorVersion: f.external_latest_minor_version || null,
          externalLatestMajorVersion: f.external_latest_major_version || null,
          externalMinorPackageUrl: f.external_minor_package_url || null,
          externalMajorPackageUrl: f.external_major_package_url || null,
          externalTierCategory: f.external_tier_category || 'NONE',
          externalFixRecordOnly: Boolean(f.external_fix_record_only),
          triageReasoning: safeJsonParse(f.triage_reasoning_json, null),
          internalNexusExhaustion: includeBlobs ? safeJsonParse(f.internal_nexus_exhaustion_json, null) : null,
          severity: f.severity,
          cvss: f.cvss,
          kev: Boolean(f.kev),
          epss: f.epss,
          cwe: f.cwe || null,
          ssvcDecision: f.ssvc_decision || null,
          reachability: f.reachability,
          track: f.track,
          status: f.status,
          cleared: Boolean(f.cleared),
          prReady: Boolean(f.pr_ready),
          firstSeenDate: f.first_seen_date,
          ageDays: f.age_days,
          iqPolicyAction: f.iq_policy_action,
          iqReportUrl: f.iq_report_url || effectiveIqReportUrl || null,
          blastRiskTier: f.blast_risk_tier || null,
          blastScore: f.blast_score ?? null,
          confidenceScore: f.confidence_score ?? null,
          advisoryStatus: f.advisory_status || null,
          nexusComparisonStatus: f.nexus_status || null,
          recommendedAction: f.recommended_action || null,
          plainEnglishSummary: f.plain_english_summary || null,
          evidencePath: f.evidence_path || null,
          deepDivePath: f.deep_dive_path || null,
          proposalPath: f.proposal_path || null,
          vexPath: f.vex_path || null,
          detail: includeBlobs ? safeJsonParse(f.detail_json, null) : null
        }))
      };
    });
  };

  return {
    dataDir: absDir,
    dbPath: finalDbPath,
    ontologyDir: finalOntologyDir,
    ontologyHydration,
    durable,
    memory,
    stmtCache,
    db,

    /**
     * Executes `fn()` inside an atomic SQLite `BEGIN IMMEDIATE ... COMMIT` transaction (re-entrant safe
     * via `SAVEPOINT` if already inside a transaction). Eliminates per-row WAL autocommit storms.
     */
    withTransaction(fn) {
      if (readonly || typeof fn !== 'function') return typeof fn === 'function' ? fn() : null;
      const inTx = Boolean(db.isTransaction);
      if (!inTx) {
        db.exec('BEGIN IMMEDIATE;');
        try {
          const out = fn();
          db.exec('COMMIT;');
          return out;
        } catch (err) {
          try {
            db.exec('ROLLBACK;');
          } catch {
            // ignore
          }
          throw err;
        }
      }
      const sp = `sp_tx_${Math.random().toString(36).slice(2, 8)}`;
      db.exec(`SAVEPOINT ${sp};`);
      try {
        const out = fn();
        db.exec(`RELEASE SAVEPOINT ${sp};`);
        return out;
      } catch (err) {
        try {
          db.exec(`ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp};`);
        } catch {
          // ignore
        }
        throw err;
      }
    },

    /**
     * Runs incremental SQLite query-planner optimization (`PRAGMA optimize`), optional full `ANALYZE`,
     * WAL checkpoint, and incremental vacuum for sustained sub-millisecond query performance.
     */
    optimizeDatabase({ fullAnalyze = false, walCheckpoint = false, checkpointMode = 'PASSIVE', incrementalVacuumPages = 0 } = {}) {
      return runSqliteMaintenance(db, {
        readonly,
        fullAnalyze,
        walCheckpoint,
        checkpointMode,
        incrementalVacuumPages
      });
    },

    /**
     * Inspects SQLite engine tuning, index/trigger inventory, `sqlite_stat1` status, prepared-statement
     * cache hit rate, and verifies `EXPLAIN QUERY PLAN` across all canonical hot queries.
     */
    inspectDatabaseHealth({ snapshotDate = null, taskType = 'foss-remediation' } = {}) {
      const probeDate = snapshotDate || resolveLatestSnapshotDate(taskType) || '2026-01-01';
      const canonicalQueries = [
        {
          name: 'latest_pointer_lookup',
          sql: 'SELECT latest_snapshot_date FROM task_latest_snapshots WHERE task_type = ?',
          params: [taskType]
        },
        {
          name: 'v_latest_app_findings',
          sql: 'SELECT finding_id, package_key, severity FROM v_latest_app_findings WHERE task_type = ? LIMIT 50',
          params: [taskType]
        },
        {
          name: 'v_latest_app_vulnerability_breakdown',
          sql: 'SELECT application_id, open_critical, open_high FROM v_latest_app_vulnerability_breakdown WHERE task_type = ?',
          params: [taskType]
        },
        {
          name: 'findings_by_app_case_insensitive',
          sql: 'SELECT finding_id, severity, track FROM findings WHERE snapshot_date = ? AND task_type = ? AND LOWER(application_id) = LOWER(?)',
          params: [probeDate, taskType, 'app-1']
        },
        {
          name: 'findings_by_cve_case_insensitive',
          sql: 'SELECT application_id, package_key FROM findings WHERE snapshot_date = ? AND task_type = ? AND UPPER(finding_id) = UPPER(?)',
          params: [probeDate, taskType, 'CVE-2026-0001']
        },
        {
          name: 'findings_open_kev_partial',
          sql: 'SELECT application_id, finding_id FROM findings WHERE snapshot_date = ? AND task_type = ? AND kev = 1 AND cleared = 0',
          params: [probeDate, taskType]
        },
        {
          name: 'findings_external_record_only_partial',
          sql: 'SELECT application_id, package_key, external_fix_version FROM findings WHERE snapshot_date = ? AND task_type = ? AND external_fix_record_only = 1',
          params: [probeDate, taskType]
        },
        {
          name: 'findings_advisory_gap_partial',
          sql: 'SELECT application_id, package_key, iq_min_fix_version FROM findings WHERE snapshot_date = ? AND task_type = ? AND internal_meets_advisory_min = 0',
          params: [probeDate, taskType]
        },
        {
          name: 'app_snapshots_kpi_covering',
          sql: 'SELECT snapshot_date, COUNT(*), SUM(build_verified), SUM(open_critical) FROM app_snapshots WHERE task_type = ? GROUP BY snapshot_date',
          params: [taskType]
        },
        {
          name: 'memory_strategies_active_partial',
          sql: "SELECT strategy_id, title FROM memory_strategies WHERE context_fingerprint = ? AND status = 'ACTIVE' AND scope = 'ORG_UNIT' AND scope_key = ?",
          params: ['fp-demo', 'default-org']
        }
      ];
      return {
        dbPath: finalDbPath,
        readonly,
        preparedStmtCache: stmtCache.stats(),
        ...inspectSqliteHealth(db, { canonicalQueries })
      };
    },

    /**
     * Crash-safe `--resume` lookup: returns application_ids already persisted in SQLite WAL for
     * `(snapshotDate, taskType)` that did NOT fail with a retryable infra/timeout status.
     */
    getCompletedAppIdsForDate({ snapshotDate, taskType = 'foss-remediation' } = {}) {
      if (!snapshotDate) return new Set();
      const rows = stmtCache
        .prepare(
          `SELECT application_id FROM app_snapshots
           WHERE snapshot_date = ? AND task_type = ?
             AND COALESCE(build_status, '') NOT IN ('TIMED_OUT_RETRYABLE', 'INFRA_ERROR_RETRYABLE')`
        )
        .all(snapshotDate, taskType);
      return new Set(rows.map((r) => r.application_id));
    },

    close() {
      if (!readonly) {
        runSqliteMaintenance(db, { readonly: false, fullAnalyze: false });
      }
      stmtCache.clear();
      syncStagedDbToMounted();
      try {
        db.close();
      } catch {
        // ignore double-close
      }
      if (stagedLocalDir) {
        try {
          if (fs.existsSync(workingDbPath)) {
            fs.copyFileSync(workingDbPath, finalDbPath);
          }
          fs.rmSync(stagedLocalDir, { recursive: true, force: true });
        } catch {
          // ignore cleanup errors
        }
      }
    },

    /**
     * Idempotently persists a single application's daily scan result into SQLite WAL.
     * Safe for repeated same-day runs/retries (UPSERTs cleanly without duplicating rows).
     */
    upsertAppResult({
      runId,
      snapshotDate,
      taskType = 'foss-remediation',
      app
    }) {
      const nowIso = new Date().toISOString();
      const appId = String(app.applicationId || app.appName || app.repoUrl);
      const findings = sanitizeValidFindings(app.findings || app.cves || []);
      const resolvedIqReportUrl =
        app.iqReportUrl ||
        app.sonatypeIqReportUrl ||
        app.sonatypeIqReport ||
        app.iqSummary?.primaryReportUrl ||
        app.iqSummary?.reportUrls?.[0] ||
        findings.find((f) => f.iqReportUrl)?.iqReportUrl ||
        findings.find((f) => f.sonatypeIqReport)?.sonatypeIqReport ||
        null;
      const resolvedPostIqReportUrl = app.postIqReportUrl || app.postRemediationScan?.reportUrl || null;

      // Wrap entire app snapshot + findings + ontology/graph + FTS5 upsert in ONE atomic SQLite transaction (1 WAL sync instead of 50-300!)
      db.exec('BEGIN IMMEDIATE;');
      try {
      stmtCache.prepare(
        `INSERT INTO applications (application_id, app_name, git_repo_url, subpath, default_branch, ecosystem, org_unit, value_stream, owner_team, iq_server_url, latest_iq_report_url, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(application_id) DO UPDATE SET
           app_name = excluded.app_name,
           git_repo_url = excluded.git_repo_url,
           subpath = excluded.subpath,
           default_branch = excluded.default_branch,
           ecosystem = excluded.ecosystem,
           org_unit = COALESCE(excluded.org_unit, applications.org_unit),
           value_stream = COALESCE(excluded.value_stream, applications.value_stream),
           owner_team = COALESCE(excluded.owner_team, applications.owner_team),
           iq_server_url = COALESCE(excluded.iq_server_url, applications.iq_server_url),
           latest_iq_report_url = COALESCE(excluded.latest_iq_report_url, applications.latest_iq_report_url),
           updated_at = excluded.updated_at`
      ).run(
        appId,
        app.appName || appId,
        app.gitRepoUrl || app.repoUrl || '',
        app.subpath || null,
        app.defaultBranch || app.branch || 'main',
        app.ecosystem || 'unknown',
        app.orgUnit || null,
        app.valueStream ? String(app.valueStream).trim() || null : null,
        app.ownerTeam || null,
        app.iqServerUrl || null,
        resolvedIqReportUrl,
        nowIso
      );

      let openC = 0;
      let openH = 0;
      let openM = 0;
      let openL = 0;
      let clearedCount = 0;
      for (const f of findings) {
        if (f.cleared) {
          clearedCount++;
          continue;
        }
        const s = String(f.severity || 'UNKNOWN').toUpperCase();
        if (s === 'CRITICAL') openC++;
        else if (s === 'HIGH') openH++;
        else if (s === 'MEDIUM') openM++;
        else if (s === 'LOW') openL++;
      }

      const structuredReportObj = {
        quickWinCount: app.quickWinCount ?? 0,
        scrutinyCount: app.scrutinyCount ?? 0,
        iqReportUrl: resolvedIqReportUrl,
        postIqReportUrl: resolvedPostIqReportUrl,
        buildDetail: app.buildDetail || null,
        repoEvidencePackagePath: app.repoEvidencePackagePath || null,
        repoReviewReportPath: app.repoReviewReportPath || null,
        manifestSha256Path: app.manifestSha256Path || null,
        parallelTelemetry: app.parallelTelemetry || null,
        buildRepairHints: app.buildRepairHints || [],
        learnedPlaybooks: app.learnedPlaybooks || []
      };

      const promptTokens = Number(app.llmTokensPrompt ?? app.tokenUsage?.promptTokens ?? 0);
      const completionTokens = Number(app.llmTokensCompletion ?? app.tokenUsage?.completionTokens ?? 0);
      const totalTokens = Math.max(promptTokens + completionTokens, Number(app.llmTokensTotal ?? app.tokenUsage?.totalTokens ?? 0));
      const costUsd =
        app.estimatedCostUsd != null
          ? Number(app.estimatedCostUsd)
          : estimateTokenCostUsd({ promptTokens, completionTokens, totalTokens });
      const casHit = Boolean(app.casCacheHit || app.casHit || app.casSkipped);
      const automationTier =
        app.automationTier ||
        (totalTokens > 0
          ? 'BOUNDED_INFERENTIAL'
          : findings.some((f) => f.track === 'NO_FIX_REMEDIATION_PLAN' || f.track === 'MAJOR_UPGRADE_DEEP_DIVE')
            ? 'HYBRID_PARTIAL_HUMAN_GATE'
            : 'ZERO_TOKEN_COMPUTATIONAL');

      stmtCache.prepare(
        `INSERT INTO app_snapshots (
           snapshot_date, task_type, application_id, run_id, commit_sha, discovery_source,
           iq_report_id, iq_report_url, post_iq_report_url, build_status, build_verified, build_exit_code,
           build_log_path, review_report_path, evidence_bundle_dir,
           build_evidence_json, post_scan_json, bom_summary_json, iq_summary_json,
           sdlc_context_json, quarantine_info_json, structured_report_json,
           total_findings, cleared_findings,
           open_critical, open_high, open_medium, open_low, duration_ms,
           llm_tokens_prompt, llm_tokens_completion, llm_tokens_total, estimated_cost_usd, cas_hit, automation_tier
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(snapshot_date, task_type, application_id) DO UPDATE SET
           run_id = excluded.run_id,
           commit_sha = excluded.commit_sha,
           discovery_source = excluded.discovery_source,
           iq_report_id = excluded.iq_report_id,
           iq_report_url = excluded.iq_report_url,
           post_iq_report_url = excluded.post_iq_report_url,
           build_status = excluded.build_status,
           build_verified = excluded.build_verified,
           build_exit_code = excluded.build_exit_code,
           build_log_path = excluded.build_log_path,
           review_report_path = excluded.review_report_path,
           evidence_bundle_dir = excluded.evidence_bundle_dir,
           build_evidence_json = excluded.build_evidence_json,
           post_scan_json = excluded.post_scan_json,
           bom_summary_json = excluded.bom_summary_json,
           iq_summary_json = excluded.iq_summary_json,
           sdlc_context_json = excluded.sdlc_context_json,
           quarantine_info_json = excluded.quarantine_info_json,
           structured_report_json = excluded.structured_report_json,
           total_findings = excluded.total_findings,
           cleared_findings = excluded.cleared_findings,
           open_critical = excluded.open_critical,
           open_high = excluded.open_high,
           open_medium = excluded.open_medium,
           open_low = excluded.open_low,
           duration_ms = excluded.duration_ms,
           llm_tokens_prompt = excluded.llm_tokens_prompt,
           llm_tokens_completion = excluded.llm_tokens_completion,
           llm_tokens_total = excluded.llm_tokens_total,
           estimated_cost_usd = excluded.estimated_cost_usd,
           cas_hit = excluded.cas_hit,
           automation_tier = excluded.automation_tier`
      ).run(
        snapshotDate,
        taskType,
        appId,
        runId,
        app.commitSha || null,
        app.discoverySource || 'SONATYPE_IQ_BUILD',
        app.iqReportId || null,
        resolvedIqReportUrl,
        resolvedPostIqReportUrl,
        app.buildStatus || 'BUILD_NOT_EXECUTED_UNVERIFIED',
        app.buildVerified ? 1 : 0,
        app.buildEvidence?.exitCode ?? null,
        app.buildEvidence?.logPath || null,
        app.reviewReportPath || null,
        app.evidenceBundleDir || null,
        app.buildEvidence ? JSON.stringify(app.buildEvidence) : null,
        app.postRemediationScan ? JSON.stringify(app.postRemediationScan) : null,
        app.bomSummary ? JSON.stringify(app.bomSummary) : null,
        app.iqSummary ? JSON.stringify(app.iqSummary) : null,
        app.sdlcContextSummary ? JSON.stringify(app.sdlcContextSummary) : null,
        app.quarantineInfo ? JSON.stringify(app.quarantineInfo) : null,
        JSON.stringify(structuredReportObj),
        findings.length,
        clearedCount,
        openC,
        openH,
        openM,
        openL,
        app.durationMs || 0,
        promptTokens,
        completionTokens,
        totalTokens,
        costUsd,
        casHit ? 1 : 0,
        automationTier
      );

      // Replace today's findings for this (snapshot_date, task_type, application_id) idempotently,
      // loading ALL prior `first_seen_date` values for this app in ONE batched SQL query!
      const priorFirstSeenMap = new Map();
      if (findings.length > 0) {
        const priorRows = stmtCache
          .prepare(
            `SELECT finding_id, resource_key, MIN(first_seen_date) AS first_seen
             FROM findings
             WHERE task_type = ? AND application_id = ? AND snapshot_date < ?
             GROUP BY finding_id, resource_key`
          )
          .all(taskType, appId, snapshotDate);
        for (const pr of priorRows) {
          priorFirstSeenMap.set(`${pr.finding_id}::${pr.resource_key}`, pr.first_seen);
        }
      }
      stmtCache.prepare(`DELETE FROM findings WHERE snapshot_date = ? AND task_type = ? AND application_id = ?`).run(
        snapshotDate,
        taskType,
        appId
      );

      const insertFindingStmt = stmtCache.prepare(
        `INSERT INTO findings (
           snapshot_date, task_type, application_id, finding_id, resource_key,
           package_key, installed_version, target_version, severity, cvss, kev, epss,
           reachability, track, status, cleared, pr_ready, first_seen_date, age_days,
           iq_policy_action, iq_report_url, evidence_path,
           blast_risk_tier, blast_score, confidence_score, recommended_action,
           plain_english_summary, deep_dive_path, proposal_path, vex_path,
           advisory_status, nexus_status, cwe, detail_json,
           subsumed_by_parent, effort_tier, estimated_dev_hours, quarantined, blocker_category,
           ssvc_decision,
           iq_min_fix_version, iq_min_same_major_fix_version, iq_recommended_versions_json,
           external_fix_version, external_fix_url, external_fix_record_only, internal_nexus_exhaustion_json,
           iq_advisory_source, iq_advisory_url, iq_advisory_summary, iq_vulnerable_version_range,
           iq_advisory_json, internal_latest_version, internal_meets_advisory_min,
           internal_latest_minor_version, internal_latest_major_version,
           external_latest_minor_version, external_latest_major_version,
           external_minor_package_url, external_major_package_url,
           external_tier_category, triage_reasoning_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const f of findings) {
        const findingId = String(f.findingId || f.cveId || 'UNKNOWN').toUpperCase();
        const resourceKey = String(f.packageUrl || f.resourceKey || f.packageKey || 'unknown');
        const firstSeenDate = priorFirstSeenMap.get(`${findingId}::${resourceKey}`) || f.firstSeenDate || snapshotDate;
        const ageDays = f.ageDays != null && !priorFirstSeenMap.has(`${findingId}::${resourceKey}`)
          ? Number(f.ageDays)
          : diffDays(firstSeenDate, snapshotDate);
        const findingIqReportUrl = f.iqReportUrl || f.sonatypeIqReport || resolvedIqReportUrl || null;
        const detailPayload = f.detail || (f.juniorGuide || f.graphIntelligence || f.iqDetail
          ? {
              juniorGuide: f.juniorGuide || null,
              graphIntelligence: f.graphIntelligence || null,
              iqDetail: f.iqDetail || null
            }
          : null);
        const effCls = classifyFindingEffortAndBlocker(
          {
            ...f,
            blastRiskTier: f.blastRiskTier || f.detail?.architecturalImpact?.riskTier || null,
            nexusStatus: f.nexusComparisonStatus || f.nexusStatus || null
          },
          app
        );
        const ssvcEval = f.ssvcDecision
          ? { decision: String(f.ssvcDecision).toUpperCase() }
          : evaluateCisaSsvcDecision({
              kev: f.kev,
              epss: f.epss,
              cvss: f.cvss,
              severity: f.severity,
              cweId: f.cwe || f.iqDetail?.cwe || null,
              reachability: f.reachability,
              hasPublicEndpoint: Boolean(f.hasPublicEndpoint ?? app.hasPublicEndpoint ?? false),
              appTier: app.tier ?? 2,
              cleared: Boolean(f.cleared)
            });
        insertFindingStmt.run(
          snapshotDate,
          taskType,
          appId,
          findingId,
          resourceKey,
          f.packageKey || resourceKey,
          f.installedVersion || null,
          f.targetVersion || null,
          String(f.severity || 'UNKNOWN').toUpperCase(),
          f.cvss ?? null,
          f.kev ? 1 : 0,
          f.epss ?? null,
          f.reachability || null,
          f.track || null,
          f.status || null,
          f.cleared ? 1 : 0,
          f.prReady ? 1 : 0,
          firstSeenDate,
          ageDays,
          f.iqPolicyAction || null,
          findingIqReportUrl,
          f.evidencePath || f.deepDivePath || null,
          f.blastRiskTier || f.detail?.architecturalImpact?.riskTier || null,
          f.blastScore ?? f.detail?.architecturalImpact?.structuralBlastScore ?? null,
          f.confidenceScore ?? null,
          f.recommendedAction || null,
          f.plainEnglishSummary || f.juniorGuide?.headline || f.recommendedAction || null,
          f.deepDivePath || null,
          f.proposalPath || null,
          f.vexPath || null,
          f.advisoryStatus || null,
          f.nexusComparisonStatus || null,
          f.cwe || f.iqDetail?.cwe || null,
          detailPayload ? JSON.stringify(detailPayload) : null,
          effCls.subsumedByParent ? 1 : 0,
          effCls.effortTier,
          effCls.estimatedDevHours,
          effCls.quarantined ? 1 : 0,
          effCls.blockerCategory,
          ssvcEval.decision,
          f.iqMinFixVersion || f.detail?.nexusReconciliation?.iqMinFixVersion || f.iqDetail?.remediationVersions?.minFixVersion || null,
          f.iqMinSameMajorFixVersion || f.detail?.nexusReconciliation?.iqMinSameMajorFixVersion || f.iqDetail?.remediationVersions?.minSameMajorFixVersion || null,
          f.iqRecommendedVersions || f.iqDetail?.remediationVersions
            ? JSON.stringify(f.iqRecommendedVersions || f.iqDetail?.remediationVersions)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalFixVersion || f.detail?.nexusReconciliation?.externalFixVersion || null)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalFixUrl || f.detail?.nexusReconciliation?.externalFixUrl || null)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion && Boolean(f.externalFixRecordOnly || f.detail?.nexusReconciliation?.externalFixRecordOnly)
            ? 1
            : 0,
          f.internalNexusExhaustion || f.detail?.nexusReconciliation?.internalNexusExhaustion
            ? JSON.stringify(f.internalNexusExhaustion || f.detail?.nexusReconciliation?.internalNexusExhaustion)
            : null,
          (f.iqAdvisory || f.iqDetail?.advisory || f.detail?.nexusReconciliation?.iqAdvisory)?.source || f.iqAdvisorySource || null,
          (f.iqAdvisory || f.iqDetail?.advisory || f.detail?.nexusReconciliation?.iqAdvisory)?.advisoryUrl || f.iqAdvisoryUrl || f.iqDetail?.advisoryUrl || null,
          (f.iqAdvisory || f.iqDetail?.advisory || f.detail?.nexusReconciliation?.iqAdvisory)?.summary || f.iqAdvisorySummary || null,
          (f.iqAdvisory || f.iqDetail?.advisory || f.detail?.nexusReconciliation?.iqAdvisory)?.vulnerableVersionRange || f.iqVulnerableVersionRange || null,
          (f.iqAdvisory || f.iqDetail?.advisory || f.detail?.nexusReconciliation?.iqAdvisory)
            ? JSON.stringify(f.iqAdvisory || f.iqDetail?.advisory || f.detail?.nexusReconciliation?.iqAdvisory)
            : null,
          f.internalLatestVersion || f.detail?.nexusReconciliation?.latestInternalVersion || null,
          f.internalMeetsAdvisoryMin != null
            ? (f.internalMeetsAdvisoryMin ? 1 : 0)
            : f.detail?.nexusReconciliation?.internalMeetsAdvisoryRequirement != null
              ? (f.detail.nexusReconciliation.internalMeetsAdvisoryRequirement ? 1 : 0)
              : null,
          f.internalLatestMinorVersion || f.detail?.nexusReconciliation?.internalLatestMinorVersion || f.detail?.nexusReconciliation?.latestInternalSameMajorVersion || null,
          f.internalLatestMajorVersion || f.detail?.nexusReconciliation?.internalLatestMajorVersion || null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalLatestMinorVersion || f.detail?.nexusReconciliation?.externalLatestMinorVersion || null)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalLatestMajorVersion || f.detail?.nexusReconciliation?.externalLatestMajorVersion || null)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalMinorPackageUrl || f.detail?.nexusReconciliation?.externalMinorPackageUrl || null)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalMajorPackageUrl || f.detail?.nexusReconciliation?.externalMajorPackageUrl || null)
            : null,
          !f.targetVersion && !f.detail?.nexusReconciliation?.selectedVersion
            ? (f.externalTierCategory || f.detail?.nexusReconciliation?.externalTierCategory || 'NONE')
            : 'NONE',
          Array.isArray(f.triageReasoning || f.detail?.nexusReconciliation?.triageReasoning)
            ? JSON.stringify(f.triageReasoning || f.detail?.nexusReconciliation?.triageReasoning)
            : null
        );
      }

      // Synchronize Operational Ontology & Delta-Edge Knowledge Graph (`graph_nodes`, `entity_aliases`, `graph_edges_current`, `graph_edge_history`)
      const appNodeId = `app:${appId}`;
      const appTier = Number(app.tier ?? 2);
      const appRegion = String(app.region || 'HK').toUpperCase();
      const appJurisdictions = Array.isArray(app.jurisdictions) && app.jurisdictions.length > 0
        ? app.jurisdictions
        : appRegion === 'HK'
          ? ['GLOBAL-CORE', 'HK-HKMA']
          : ['GLOBAL-CORE'];
      const appNodeType = appTier === 1 ? 'CriticalOperationAsset' : 'Application';

      upsertGraphNode(db, {
        nodeId: appNodeId,
        nodeType: appNodeType,
        label: app.appName || appId,
        props: {
          applicationId: appId,
          gitRepoUrl: app.gitRepoUrl || app.repoUrl || '',
          subpath: app.subpath || null,
          ecosystem: app.ecosystem || 'unknown',
          orgUnit: app.orgUnit || null,
          ownerTeam: app.ownerTeam || null,
          region: appRegion,
          legalEntity: app.legalEntity || null,
          jurisdictions: appJurisdictions,
          tier: appTier,
          testFileCount: app.reachabilitySubgraph?.testFileCount ?? app.testFileCount ?? 0,
          lastIndexedCommitSha: app.commitSha || null,
          buildVerified: Boolean(app.buildVerified),
          buildStatus: app.buildStatus || 'BUILD_NOT_EXECUTED_UNVERIFIED'
        },
        updatedAt: nowIso
      });

      // Canonical entity aliases (Git URL + subpath -> appNodeId)
      const gitAlias = canonicalizeGitUrl(app.gitRepoUrl || app.repoUrl, app.subpath);
      if (gitAlias) {
        registerEntityAlias(db, { aliasKey: gitAlias, canonicalNodeId: appNodeId, sourceSystem: 'catalog', updatedAt: nowIso });
      }
      registerEntityAlias(db, { aliasKey: `appid:${appId.toLowerCase()}`, canonicalNodeId: appNodeId, sourceSystem: 'sonatype-iq', updatedAt: nowIso });

      const appEdges = [];

      // Region & OwnerTeam edges
      const regionNodeId = `region:${appRegion.toLowerCase()}`;
      upsertGraphNode(db, { nodeId: regionNodeId, nodeType: 'Region', label: appRegion, props: { region: appRegion }, updatedAt: nowIso });
      appEdges.push({ srcId: appNodeId, dstId: regionNodeId, relType: 'IN_REGION', props: { region: appRegion } });

      if (app.ownerTeam) {
        const teamNodeId = `team:${String(app.ownerTeam).toLowerCase()}`;
        upsertGraphNode(db, { nodeId: teamNodeId, nodeType: 'OwnerTeam', label: app.ownerTeam, props: { orgUnit: app.orgUnit || null }, updatedAt: nowIso });
        appEdges.push({ srcId: appNodeId, dstId: teamNodeId, relType: 'OWNED_BY', props: {} });
      }

      // Parent POM / Imported BOM edges (enables multi-tier `bom-leverage` & `blast-graph`!)
      const bomParentList = [];
      if (app.bomGraph?.parent?.packageKey) {
        bomParentList.push({
          packageKey: app.bomGraph.parent.packageKey,
          version: app.bomGraph.parent.version || null,
          relType: 'INHERITS_PARENT',
          ownership: app.bomGraph.parent.ownership || 'OSS'
        });
      }
      for (const imp of app.bomGraph?.importedBoms || []) {
        if (imp?.packageKey) {
          bomParentList.push({
            packageKey: imp.packageKey,
            version: imp.version || null,
            relType: 'IMPORTS_BOM',
            ownership: imp.ownership || 'OSS'
          });
        }
      }
      for (const pb of app.parentBoms || []) {
        if (pb?.packageKey) {
          bomParentList.push({
            packageKey: pb.packageKey,
            version: pb.version || null,
            relType: pb.relType || 'INHERITS_PARENT',
            ownership: pb.ownership || 'CORPORATE'
          });
        }
      }
      for (const bp of bomParentList) {
        const bomPurl = canonicalizePurl(bp.packageKey, app.ecosystem || 'java-maven', bp.version);
        const bomNodeId = `comp:${bomPurl}`;
        const bomClass = String(bp.ownership || '').toUpperCase() === 'CORPORATE' ? 'CorpParentBOM' : 'OSSParentBOM';
        upsertGraphNode(db, {
          nodeId: bomNodeId,
          nodeType: bomClass,
          label: bp.version ? `${bp.packageKey}@${bp.version}` : bp.packageKey,
          props: { packageKey: bp.packageKey, version: bp.version, ownership: bp.ownership, purl: bomPurl },
          updatedAt: nowIso
        });
        appEdges.push({ srcId: appNodeId, dstId: bomNodeId, relType: bp.relType, props: { version: bp.version } });
      }

      // BuildLogEvidence node (STOP-003)
      const buildEvNodeId = `evidence:build:${appId}:${snapshotDate}`;
      upsertGraphNode(db, {
        nodeId: buildEvNodeId,
        nodeType: 'BuildLogEvidence',
        label: `${app.appName || appId} build (${app.buildStatus || 'UNVERIFIED'})`,
        props: {
          passed: Boolean(app.buildVerified),
          buildStatus: app.buildStatus || 'BUILD_NOT_EXECUTED_UNVERIFIED',
          exitCode: app.buildEvidence?.exitCode ?? null,
          logPath: app.buildEvidence?.logPath || null
        },
        updatedAt: nowIso
      });

      // Findings + Component + CWE Weakness + Evidence edges
      const coreOntology = loadOntologyCore();
      const findingClass =
        taskType === 'secret-hygiene' ? 'SecretFinding' : taskType === 'sast' ? 'SastFinding' : 'VulnerabilityFinding';

      for (const f of findings) {
        const fid = String(f.findingId || f.cveId || 'UNKNOWN').toUpperCase();
        const findingNodeId = `finding:${appId}:${fid}`;
        const sev = String(f.severity || 'UNKNOWN').toUpperCase();
        upsertGraphNode(db, {
          nodeId: findingNodeId,
          nodeType: findingClass,
          label: fid,
          props: {
            findingId: fid,
            applicationId: appId,
            taskType,
            severity: sev,
            cvss: f.cvss ?? null,
            kev: Boolean(f.kev),
            track: f.track || null,
            status: f.status || null,
            cleared: Boolean(f.cleared)
          },
          updatedAt: nowIso
        });
        appEdges.push({
          srcId: appNodeId,
          dstId: findingNodeId,
          relType: 'HAS_FINDING',
          props: { severity: sev, cleared: f.cleared ? 1 : 0, track: f.track || null }
        });

        const pkgKey = f.packageKey || f.resourceKey || null;
        if (pkgKey && taskType === 'foss-remediation') {
          const purl = canonicalizePurl(f.packageUrl || pkgKey, app.ecosystem, f.installedVersion);
          const compNodeId = `comp:${purl}`;
          const compClass =
            f.bomRole === 'PARENT_POM' || f.bomRole === 'IMPORTED_BOM'
              ? f.parentOwnership === 'CORPORATE'
                ? 'CorpParentBOM'
                : 'OSSParentBOM'
              : f.iqDetail?.directDependency === false
                ? 'TransitiveDependency'
                : 'DirectDependency';
          upsertGraphNode(db, {
            nodeId: compNodeId,
            nodeType: compClass,
            label: f.installedVersion ? `${pkgKey}@${f.installedVersion}` : pkgKey,
            props: { packageKey: pkgKey, version: f.installedVersion || null, purl },
            updatedAt: nowIso
          });
          registerEntityAlias(db, { aliasKey: `purl:${purl}`, canonicalNodeId: compNodeId, sourceSystem: 'sonatype-iq', updatedAt: nowIso });
          appEdges.push({ srcId: appNodeId, dstId: compNodeId, relType: 'DEPENDS_DIRECT', props: { version: f.installedVersion || null } });
          upsertCurrentEdge(db, {
            srcId: findingNodeId,
            dstId: compNodeId,
            relType: 'AFFECTS',
            taskType,
            snapshotDate,
            props: { installedVersion: f.installedVersion || null }
          });
        }

        // Link CWE Weakness if present (enables O(1) taxonomy reasoning!)
        const rawCwe = f.iqDetail?.cwe || (taskType === 'secret-hygiene' ? 'CWE-798' : null);
        if (rawCwe) {
          const normCwe = String(rawCwe).toUpperCase().startsWith('CWE-') ? String(rawCwe).toUpperCase() : `CWE-${rawCwe}`;
          if (coreOntology.cweToWeaknessClass?.[normCwe]) {
            upsertCurrentEdge(db, {
              srcId: findingNodeId,
              dstId: `cwe:${normCwe}`,
              relType: 'INSTANCE_OF',
              taskType,
              snapshotDate,
              props: {}
            });
          }
        }

        // Link BuildLogEvidence when cleared
        if (f.cleared) {
          upsertCurrentEdge(db, {
            srcId: findingNodeId,
            dstId: buildEvNodeId,
            relType: 'VERIFIED_BY',
            taskType,
            snapshotDate,
            props: { buildVerified: Boolean(app.buildVerified) }
          });
        }
      }

      syncEdgesForSource(db, { srcId: appNodeId, taskType, snapshotDate, edges: appEdges });

      // Index unverified build-failure logs into dedicated BUILD_FAILURE_LOG namespace so they NEVER pollute verified BUILD_ERROR_SIG recipes!
      if (app.buildStatus === 'BUILD_FAILED' && (app.buildDetail || app.buildEvidence?.outputExcerpt)) {
        upsertKnowledgeDoc(db, {
          docId: `build-err:${appId}:${snapshotDate}`,
          docType: 'BUILD_FAILURE_LOG',
          ecosystem: app.ecosystem || null,
          jurisdiction: appRegion,
          title: `Build failure in ${app.appName || appId} (${app.ecosystem || 'unknown'})`,
          content: String(app.buildDetail || app.buildEvidence?.outputExcerpt || '').slice(0, 900),
          provenance: { applicationId: appId, snapshotDate, buildStatus: app.buildStatus },
          updatedAt: nowIso
        });
      }
      db.exec('COMMIT;');
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
    },

    /**
     * Finalizes the daily run, computes Day T vs Day T-1 diff, persists `daily_diffs`,
     * writes immutable `snapshots/YYYY-MM-DD/` artifacts (`snapshot.json`, `findings.ndjson`,
     * `daily-diff.json`, `DAILY_DIFF_SUMMARY.md`, `manifest.sha256`), and atomically updates `latest/`.
     */
    finalizeDailySnapshot({
      runId,
      snapshotDate,
      taskType = 'foss-remediation',
      startedAt = new Date().toISOString(),
      schedulerMode = 'EVENT_DRIVEN_DAG',
      catalogTotalApps = null,
      failedAppsCount = null,
      casSkippedApps = 0,
      wallClockDurationMs = null,
      peakConcurrency = 1,
      llmTokensTotal = null,
      estimatedCostUsd = null
    }) {
      const currentApps = getAppSnapshotWithFindings(snapshotDate, taskType);
      const prevRow = db
        .prepare(`SELECT MAX(snapshot_date) AS prev_date FROM app_snapshots WHERE task_type = ? AND snapshot_date < ?`)
        .get(taskType, snapshotDate);
      const prevSnapshotDate = prevRow?.prev_date || null;
      const previousApps = prevSnapshotDate
        ? getAppSnapshotWithFindings(prevSnapshotDate, taskType, { includeBlobs: false })
        : [];

      const diffReport = computeDailyDiff({
        snapshotDate,
        prevSnapshotDate,
        taskType,
        currentApps,
        previousApps
      });

      // Persist run metadata (incl. coverage, speed, automation & token-cost KPIs) & daily_diffs idempotently
      const buildVerifiedApps = currentApps.filter((a) => a.buildVerified).length;
      const distinctReposCount = new Set(currentApps.map((a) => a.gitRepoUrl || a.applicationId)).size;
      const effectiveCatalogTotal = Math.max(currentApps.length, Number(catalogTotalApps || 0));
      const effectiveFailedApps = failedAppsCount != null ? Number(failedAppsCount) : Math.max(0, currentApps.length - buildVerifiedApps);
      const runWallMs =
        wallClockDurationMs != null
          ? Number(wallClockDurationMs)
          : Math.max(0, Date.now() - Date.parse(startedAt)) || currentApps.reduce((acc, a) => acc + (a.durationMs || 0), 0);
      const tokenRollup = db
        .prepare(
          `SELECT COALESCE(SUM(llm_tokens_total), 0) AS toks, COALESCE(SUM(estimated_cost_usd), 0) AS usd,
                  SUM(CASE WHEN llm_tokens_total = 0 THEN 1 ELSE 0 END) AS zero_tok_apps
           FROM app_snapshots WHERE snapshot_date = ? AND task_type = ?`
        )
        .get(snapshotDate, taskType);
      const effTokens = llmTokensTotal != null ? Number(llmTokensTotal) : Number(tokenRollup?.toks || 0);
      const effCost = estimatedCostUsd != null ? Number(estimatedCostUsd) : Number(tokenRollup?.usd || 0) || estimateTokenCostUsd({ totalTokens: effTokens });
      const zeroTokenApps = Number(tokenRollup?.zero_tok_apps || 0);
      const autoRatePct = currentApps.length > 0 ? Number(((zeroTokenApps * 100) / currentApps.length).toFixed(1)) : 100;

      db.exec('BEGIN IMMEDIATE;');
      try {
      db.prepare(
        `INSERT INTO runs (
           run_id, snapshot_date, task_type, started_at, finished_at, status,
           total_apps, build_verified_apps, scheduler_mode,
           catalog_total_apps, distinct_repos_count, failed_apps_count, cas_skipped_apps,
           duration_ms, peak_concurrency, llm_tokens_total, estimated_cost_usd, zero_token_apps_count, automation_rate_pct
         )
         VALUES (?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(run_id) DO UPDATE SET
           finished_at = excluded.finished_at,
           total_apps = excluded.total_apps,
           build_verified_apps = excluded.build_verified_apps,
           catalog_total_apps = excluded.catalog_total_apps,
           distinct_repos_count = excluded.distinct_repos_count,
           failed_apps_count = excluded.failed_apps_count,
           cas_skipped_apps = excluded.cas_skipped_apps,
           duration_ms = excluded.duration_ms,
           peak_concurrency = excluded.peak_concurrency,
           llm_tokens_total = excluded.llm_tokens_total,
           estimated_cost_usd = excluded.estimated_cost_usd,
           zero_token_apps_count = excluded.zero_token_apps_count,
           automation_rate_pct = excluded.automation_rate_pct`
      ).run(
        runId,
        snapshotDate,
        taskType,
        startedAt,
        new Date().toISOString(),
        currentApps.length,
        buildVerifiedApps,
        schedulerMode,
        effectiveCatalogTotal,
        distinctReposCount,
        effectiveFailedApps,
        Number(casSkippedApps || 0),
        runWallMs,
        Math.max(1, Number(peakConcurrency || 1)),
        effTokens,
        effCost,
        zeroTokenApps,
        autoRatePct
      );

      // Persist daily Executive KPI + 3-7 Day Forecast snapshot automatically
      queryExecutiveKpiReport(db, { snapshotDate, taskType, persistSnapshot: true });

      db.prepare(`DELETE FROM daily_diffs WHERE snapshot_date = ? AND task_type = ?`).run(snapshotDate, taskType);
      const insertDiffStmt = db.prepare(
        `INSERT OR REPLACE INTO daily_diffs (
           snapshot_date, prev_snapshot_date, task_type, application_id, finding_id, resource_key,
           diff_type, cause_classification, prev_severity, curr_severity, prev_kev, curr_kev
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const d of diffReport.diffs) {
        insertDiffStmt.run(
          snapshotDate,
          prevSnapshotDate,
          taskType,
          d.applicationId,
          d.findingId,
          d.packageUrl || d.packageKey || '',
          d.diffType,
          d.causeClassification || null,
          d.prevSeverity || null,
          d.currSeverity || null,
          d.prevKev ? 1 : 0,
          d.currKev ? 1 : 0
        );
      }
      db.exec('COMMIT;');
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }

      // Refresh incremental SQLite planner statistics after full daily snapshot commit
      runSqliteMaintenance(db, { readonly: false, fullAnalyze: false });

      // Build immutable daily snapshot document grouped by application_id
      const snapshotDoc = {
        schemaVersion: '2.0.0',
        snapshotDate,
        prevSnapshotDate,
        runId,
        taskType,
        generatedAt: new Date().toISOString(),
        summary: {
          totalApps: currentApps.length,
          buildVerifiedApps,
          totalFindings: currentApps.reduce((acc, a) => acc + a.totalFindings, 0),
          clearedFindings: currentApps.reduce((acc, a) => acc + a.clearedFindings, 0),
          openFindings: currentApps.reduce((acc, a) => acc + (a.totalFindings - a.clearedFindings), 0),
          openByCriticality: {
            CRITICAL: currentApps.reduce((acc, a) => acc + a.openByCriticality.CRITICAL, 0),
            HIGH: currentApps.reduce((acc, a) => acc + a.openByCriticality.HIGH, 0),
            MEDIUM: currentApps.reduce((acc, a) => acc + a.openByCriticality.MEDIUM, 0),
            LOW: currentApps.reduce((acc, a) => acc + a.openByCriticality.LOW, 0)
          },
          dailyDelta: diffReport.summary
        },
        applications: currentApps
      };

      const snapDir = path.join(absDir, 'snapshots', snapshotDate);
      const latestDir = path.join(absDir, 'latest');
      const latestAppsDir = path.join(latestDir, 'apps');
      fs.mkdirSync(snapDir, { recursive: true });
      fs.mkdirSync(latestAppsDir, { recursive: true });

      const snapJsonText = JSON.stringify(snapshotDoc, null, 2) + '\n';
      const diffJsonText = JSON.stringify(diffReport, null, 2) + '\n';
      const diffMdText = renderDailyDiffMarkdown(diffReport);
      const ndjsonLines = [];
      for (const app of currentApps) {
        for (const f of app.findings) {
          ndjsonLines.push(
            JSON.stringify({
              snapshotDate,
              taskType,
              applicationId: app.applicationId,
              appName: app.appName,
              orgUnit: app.orgUnit,
              ecosystem: app.ecosystem,
              commitSha: app.commitSha,
              buildVerified: app.buildVerified,
              appIqReportUrl: app.iqReportUrl || null,
              postIqReportUrl: app.postIqReportUrl || null,
              ...f
            })
          );
        }
      }
      const ndjsonText = ndjsonLines.join('\n') + (ndjsonLines.length > 0 ? '\n' : '');

      const snapshotJsonPath = path.join(snapDir, 'snapshot.json');
      const findingsNdjsonPath = path.join(snapDir, 'findings.ndjson');
      const dailyDiffJsonPath = path.join(snapDir, 'daily-diff.json');
      const dailyDiffMdPath = path.join(snapDir, 'DAILY_DIFF_SUMMARY.md');
      const manifestPath = path.join(snapDir, 'manifest.sha256');

      atomicWriteFileSync(snapshotJsonPath, snapJsonText);
      atomicWriteFileSync(findingsNdjsonPath, ndjsonText);
      atomicWriteFileSync(dailyDiffJsonPath, diffJsonText);
      atomicWriteFileSync(dailyDiffMdPath, diffMdText);

      const checksumManifest = [
        `${sha256Text(snapJsonText)}  snapshot.json`,
        `${sha256Text(ndjsonText)}  findings.ndjson`,
        `${sha256Text(diffJsonText)}  daily-diff.json`,
        `${sha256Text(diffMdText)}  DAILY_DIFF_SUMMARY.md`
      ].join('\n') + '\n';
      atomicWriteFileSync(manifestPath, checksumManifest);

      // Atomic latest/ promotion via zero-copy hardlink (falls back to atomic write across filesystems)
      const latestSnapshotPath = path.join(latestDir, 'snapshot.json');
      const latestDiffPath = path.join(latestDir, 'daily-diff.json');
      const latestDiffMdPath = path.join(latestDir, 'DAILY_DIFF_SUMMARY.md');
      promoteFileToLatest(snapshotJsonPath, latestSnapshotPath, snapJsonText);
      promoteFileToLatest(dailyDiffJsonPath, latestDiffPath, diffJsonText);
      promoteFileToLatest(dailyDiffMdPath, latestDiffMdPath, diffMdText);
      for (const app of currentApps) {
        atomicWriteFileSync(
          path.join(latestAppsDir, `${safeSlug(app.applicationId)}.json`),
          JSON.stringify(app, null, 2) + '\n'
        );
      }

      return {
        snapshotDate,
        prevSnapshotDate,
        snapshotDoc,
        diffReport,
        paths: {
          dbPath: finalDbPath,
          ontologyDir: finalOntologyDir,
          snapDir,
          snapshotJsonPath,
          findingsNdjsonPath,
          dailyDiffJsonPath,
          dailyDiffMdPath,
          manifestPath,
          latestSnapshotPath,
          latestDiffPath,
          latestAppsDir
        }
      };
    },

    /**
     * Read-only query: latest vulnerabilities grouped by application_id.
     */
    queryLatestByApp({ taskType = 'foss-remediation', applicationId = null, orgUnit = null, minSeverity = null, onlyOpen = false } = {}) {
      const latestDate = resolveLatestSnapshotDate(taskType);
      if (!latestDate) return { snapshotDate: null, taskType, applications: [] };

      let apps = getAppSnapshotWithFindings(latestDate, taskType, { applicationId, orgUnit, onlyOpen });
      const minRank = minSeverity ? SEVERITY_RANK[String(minSeverity).toUpperCase()] ?? 0 : 0;
      if (minRank > 0) {
        apps = apps.map((a) => ({
          ...a,
          findings: a.findings.filter((f) => (SEVERITY_RANK[f.severity] ?? 0) >= minRank)
        }));
      }
      return { snapshotDate: latestDate, taskType, totalApps: apps.length, applications: apps };
    },

    /**
     * Read-only query: rich per-application vulnerability breakdown (severity, track, status, reachability,
     * blast risk tier, affected packages, and persisted Sonatype IQ report URLs) for dashboards, CLI, and agents.
     */
    queryAppVulnerabilityBreakdown({
      snapshotDate = null,
      taskType = 'foss-remediation',
      applicationId = null,
      orgUnit = null,
      ecosystem = null,
      minSeverity = null,
      onlyOpen = false,
      includeFindings = true
    } = {}) {
      const targetDate = snapshotDate || resolveLatestSnapshotDate(taskType);
      if (!targetDate) {
        return {
          snapshotDate: null,
          taskType,
          totalApps: 0,
          portfolioTotals: {
            totalFindings: 0,
            clearedFindings: 0,
            openFindings: 0,
            clearanceRatePct: 100,
            kevTotal: 0,
            kevOpen: 0,
            quickWinsTotal: 0,
            scrutinyTotal: 0,
            bySeverity: { total: emptySeverityCounts(), open: emptySeverityCounts(), cleared: emptySeverityCounts() },
            byTrack: Object.fromEntries(CANONICAL_TRACKS.map((t) => [t, { total: 0, open: 0, cleared: 0 }])),
            byStatus: {},
            byReachability: {},
            byBlastRiskTier: emptyBlastCounts()
          },
          applications: []
        };
      }

      // Project slim non-blob columns & push `onlyOpen` down to SQLite `idx_findings_open_hot`!
      let apps = getAppSnapshotWithFindings(targetDate, taskType, {
        applicationId: null,
        orgUnit: orgUnit || null,
        onlyOpen: Boolean(onlyOpen),
        includeBlobs: false
      });
      if (applicationId) {
        const needle = String(applicationId).trim().toLowerCase();
        apps = apps.filter(
          (a) =>
            a.applicationId.toLowerCase() === needle ||
            String(a.appName || '').toLowerCase() === needle
        );
      }
      if (orgUnit) {
        apps = apps.filter((a) => String(a.orgUnit || '').toLowerCase() === String(orgUnit).trim().toLowerCase());
      }
      if (ecosystem) {
        apps = apps.filter((a) => String(a.ecosystem || '').toLowerCase() === String(ecosystem).trim().toLowerCase());
      }
      const minRank = minSeverity ? SEVERITY_RANK[String(minSeverity).toUpperCase()] ?? 0 : 0;
      if (onlyOpen || minRank > 0) {
        apps = apps.map((a) => ({
          ...a,
          findings: a.findings.filter(
            (f) => (!onlyOpen || !f.cleared) && (SEVERITY_RANK[normalizeSeverityKey(f.severity)] ?? 0) >= minRank
          )
        }));
      }

      const breakdowns = apps
        .map((a) => buildSingleAppBreakdown(a, { includeFindings }))
        .sort(
          (a, b) =>
            b.bySeverity.open.CRITICAL - a.bySeverity.open.CRITICAL ||
            b.bySeverity.open.HIGH - a.bySeverity.open.HIGH ||
            b.totals.openFindings - a.totals.openFindings ||
            a.applicationId.localeCompare(b.applicationId)
        );

      const portfolioTotals = {
        totalFindings: 0,
        clearedFindings: 0,
        openFindings: 0,
        clearanceRatePct: 100,
        kevTotal: 0,
        kevOpen: 0,
        quickWinsTotal: 0,
        scrutinyTotal: 0,
        bySeverity: { total: emptySeverityCounts(), open: emptySeverityCounts(), cleared: emptySeverityCounts() },
        byTrack: Object.fromEntries(CANONICAL_TRACKS.map((t) => [t, { total: 0, open: 0, cleared: 0 }])),
        byStatus: {},
        byReachability: {},
        byBlastRiskTier: emptyBlastCounts()
      };

      for (const b of breakdowns) {
        portfolioTotals.totalFindings += b.totals.totalFindings;
        portfolioTotals.clearedFindings += b.totals.clearedFindings;
        portfolioTotals.openFindings += b.totals.openFindings;
        portfolioTotals.kevTotal += b.totals.kevTotal;
        portfolioTotals.kevOpen += b.totals.kevOpen;
        portfolioTotals.quickWinsTotal += b.totals.quickWinsTotal;
        portfolioTotals.scrutinyTotal += b.totals.scrutinyTotal;
        for (const sev of Object.keys(portfolioTotals.bySeverity.total)) {
          portfolioTotals.bySeverity.total[sev] += b.bySeverity.total[sev] || 0;
          portfolioTotals.bySeverity.open[sev] += b.bySeverity.open[sev] || 0;
          portfolioTotals.bySeverity.cleared[sev] += b.bySeverity.cleared[sev] || 0;
        }
        for (const [trk, counts] of Object.entries(b.byTrack)) {
          if (!portfolioTotals.byTrack[trk]) portfolioTotals.byTrack[trk] = { total: 0, open: 0, cleared: 0 };
          portfolioTotals.byTrack[trk].total += counts.total || 0;
          portfolioTotals.byTrack[trk].open += counts.open || 0;
          portfolioTotals.byTrack[trk].cleared += counts.cleared || 0;
        }
        for (const [st, cnt] of Object.entries(b.byStatus)) {
          portfolioTotals.byStatus[st] = (portfolioTotals.byStatus[st] || 0) + cnt;
        }
        for (const [rc, cnt] of Object.entries(b.byReachability)) {
          portfolioTotals.byReachability[rc] = (portfolioTotals.byReachability[rc] || 0) + cnt;
        }
        for (const bk of Object.keys(portfolioTotals.byBlastRiskTier)) {
          portfolioTotals.byBlastRiskTier[bk] += b.byBlastRiskTier[bk] || 0;
        }
      }
      portfolioTotals.clearanceRatePct =
        portfolioTotals.totalFindings > 0
          ? Math.round((portfolioTotals.clearedFindings / portfolioTotals.totalFindings) * 100)
          : 100;

      return {
        snapshotDate: targetDate,
        taskType,
        totalApps: breakdowns.length,
        portfolioTotals,
        applications: breakdowns
      };
    },

    /**
     * Read-only query: daily diff between snapshotDate and its predecessor (or two explicit dates).
     */
    queryDailyDiff({ snapshotDate = null, compareDate = null, taskType = 'foss-remediation', applicationId = null, diffType = null } = {}) {
      const targetDate = snapshotDate || resolveLatestSnapshotDate(taskType);
      if (!targetDate) return { snapshotDate: null, diffs: [] };

      if (compareDate) {
        const curr = getAppSnapshotWithFindings(targetDate, taskType);
        const prev = getAppSnapshotWithFindings(compareDate, taskType);
        const computed = computeDailyDiff({ snapshotDate: targetDate, prevSnapshotDate: compareDate, taskType, currentApps: curr, previousApps: prev });
        if (applicationId) {
          computed.diffs = computed.diffs.filter((d) => d.applicationId.toLowerCase() === String(applicationId).toLowerCase());
        }
        if (diffType) {
          computed.diffs = computed.diffs.filter((d) => d.diffType === diffType);
        }
        return computed;
      }

      let sql = `SELECT * FROM daily_diffs WHERE snapshot_date = ? AND task_type = ?`;
      const params = [targetDate, taskType];
      if (applicationId) {
        sql += ` AND LOWER(application_id) = LOWER(?)`;
        params.push(applicationId);
      }
      if (diffType) {
        sql += ` AND diff_type = ?`;
        params.push(diffType);
      }
      const rows = db.prepare(sql).all(...params);
      return {
        snapshotDate: targetDate,
        prevSnapshotDate: rows[0]?.prev_snapshot_date || null,
        taskType,
        count: rows.length,
        diffs: rows.map((r) => ({
          snapshotDate: r.snapshot_date,
          prevSnapshotDate: r.prev_snapshot_date,
          applicationId: r.application_id,
          findingId: r.finding_id,
          resourceKey: r.resource_key,
          diffType: r.diff_type,
          causeClassification: r.cause_classification,
          prevSeverity: r.prev_severity,
          currSeverity: r.curr_severity,
          prevKev: Boolean(r.prev_kev),
          currKev: Boolean(r.curr_kev)
        }))
      };
    },

    /**
     * Read-only query: multi-day burn-down trend for an org or specific application_id.
     */
    queryTrend({ taskType = 'foss-remediation', applicationId = null, orgUnit = null, days = 30 } = {}) {
      let sql = `
        SELECT
          s.snapshot_date,
          COUNT(*) AS total_apps,
          SUM(s.build_verified) AS build_verified_apps,
          SUM(s.total_findings) AS total_findings,
          SUM(s.cleared_findings) AS cleared_findings,
          SUM(s.total_findings - s.cleared_findings) AS open_findings,
          SUM(s.open_critical) AS open_critical,
          SUM(s.open_high) AS open_high,
          SUM(s.open_medium) AS open_medium,
          SUM(s.open_low) AS open_low
        FROM app_snapshots s
        LEFT JOIN applications a ON a.application_id = s.application_id
        WHERE s.task_type = ?
      `;
      const params = [taskType];
      if (applicationId) {
        sql += ` AND LOWER(s.application_id) = LOWER(?)`;
        params.push(applicationId);
      }
      if (orgUnit) {
        sql += ` AND LOWER(a.org_unit) = LOWER(?)`;
        params.push(orgUnit);
      }
      sql += ` GROUP BY s.snapshot_date ORDER BY s.snapshot_date DESC LIMIT ?`;
      params.push(Math.max(1, Number(days) || 30));

      const rows = db.prepare(sql).all(...params).reverse();
      return {
        taskType,
        applicationId: applicationId || null,
        orgUnit: orgUnit || null,
        points: rows.map((r) => ({
          snapshotDate: r.snapshot_date,
          totalApps: r.total_apps,
          buildVerifiedApps: r.build_verified_apps,
          totalFindings: r.total_findings,
          clearedFindings: r.cleared_findings,
          openFindings: r.open_findings,
          openByCriticality: {
            CRITICAL: r.open_critical,
            HIGH: r.open_high,
            MEDIUM: r.open_medium,
            LOW: r.open_low
          }
        }))
      };
    },

    /**
     * Read-only query: instant cross-org blast search for a CVE or finding ID ("Which apps have CVE-X today?").
     */
    searchFindingAcrossOrg({ findingId, snapshotDate = null, taskType = 'foss-remediation', onlyOpen = true } = {}) {
      const targetDate = snapshotDate || resolveLatestSnapshotDate(taskType);
      if (!targetDate || !findingId) return { snapshotDate: targetDate, findingId, matches: [] };
      const rows = stmtCache
        .prepare(
          `SELECT f.*, a.app_name, a.git_repo_url, a.org_unit, a.owner_team, s.build_status, s.build_verified,
                  s.iq_report_url AS app_iq_report_url, s.post_iq_report_url
           FROM findings f
           LEFT JOIN applications a ON a.application_id = f.application_id
           LEFT JOIN app_snapshots s ON s.snapshot_date = f.snapshot_date AND s.task_type = f.task_type AND s.application_id = f.application_id
           WHERE f.snapshot_date = ? AND f.task_type = ? AND UPPER(f.finding_id) = UPPER(?)
           ${onlyOpen ? 'AND f.cleared = 0' : ''}
           ORDER BY f.application_id`
        )
        .all(targetDate, taskType, String(findingId).trim());
      return {
        snapshotDate: targetDate,
        taskType,
        findingId: String(findingId).toUpperCase(),
        affectedAppCount: new Set(rows.map((r) => r.application_id)).size,
        matches: rows.map((r) => ({
          applicationId: r.application_id,
          appName: r.app_name || r.application_id,
          gitRepoUrl: r.git_repo_url,
          orgUnit: r.org_unit,
          ownerTeam: r.owner_team,
          packageKey: r.package_key,
          installedVersion: r.installed_version,
          targetVersion: r.target_version,
          severity: r.severity,
          kev: Boolean(r.kev),
          track: r.track,
          cleared: Boolean(r.cleared),
          firstSeenDate: r.first_seen_date,
          ageDays: r.age_days,
          buildVerified: Boolean(r.build_verified),
          iqReportUrl: r.iq_report_url || r.app_iq_report_url || null,
          postIqReportUrl: r.post_iq_report_url || null,
          evidencePath: r.evidence_path
        }))
      };
    },

    // =========================================================================
    // v4 Operational Cyber Ontology, Delta-Edge Graph & Built-in FTS5 Query API
    // =========================================================================

    /**
     * Persists a per-Git-repo evidence package bundle record into SQLite WAL so external apps,
     * CI portals, and AI agents can retrieve every repo's structured evidence bundle directly.
     */
    upsertRepoEvidenceBundle({
      snapshotDate,
      taskType = 'foss-remediation',
      bundle
    }) {
      if (!bundle?.repoSlug) return;
      const nowIso = new Date().toISOString();
      db.prepare(
        `INSERT INTO repo_evidence_bundles (
           snapshot_date, task_type, repo_slug, git_repo_url, bundle_dir,
           manifest_sha256_path, structured_report_path, human_report_path,
           app_ids_json, summary_json, file_count, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(snapshot_date, task_type, repo_slug) DO UPDATE SET
           git_repo_url = excluded.git_repo_url,
           bundle_dir = excluded.bundle_dir,
           manifest_sha256_path = excluded.manifest_sha256_path,
           structured_report_path = excluded.structured_report_path,
           human_report_path = excluded.human_report_path,
           app_ids_json = excluded.app_ids_json,
           summary_json = excluded.summary_json,
           file_count = excluded.file_count,
           updated_at = excluded.updated_at`
      ).run(
        snapshotDate,
        taskType,
        bundle.repoSlug,
        bundle.gitRepoUrl || '',
        bundle.bundleDir,
        bundle.manifestSha256Path || null,
        bundle.structuredReportPath || null,
        bundle.humanReviewReportPath || bundle.repoReviewReportPath || null,
        JSON.stringify(bundle.applicationIds || []),
        JSON.stringify(bundle.summary || {}),
        bundle.fileCount || 0,
        nowIso
      );
    },

    /**
     * Read-only query: lists persisted per-Git-repo evidence package bundles (filterable by repoSlug or gitRepoUrl).
     */
    queryRepoBundles({ snapshotDate = null, taskType = 'foss-remediation', repoSlug = null, gitRepoUrl = null } = {}) {
      const targetDate =
        snapshotDate ||
        db.prepare(`SELECT MAX(snapshot_date) AS d FROM repo_evidence_bundles WHERE task_type = ?`).get(taskType)?.d ||
        null;
      if (!targetDate) return { snapshotDate: null, taskType, repositories: [] };
      let sql = `SELECT * FROM repo_evidence_bundles WHERE snapshot_date = ? AND task_type = ?`;
      const params = [targetDate, taskType];
      if (repoSlug) {
        sql += ` AND LOWER(repo_slug) = LOWER(?)`;
        params.push(String(repoSlug));
      }
      if (gitRepoUrl) {
        sql += ` AND LOWER(git_repo_url) LIKE LOWER(?)`;
        params.push(`%${String(gitRepoUrl).replace(/\.git$/i, '')}%`);
      }
      sql += ` ORDER BY repo_slug`;
      const rows = db.prepare(sql).all(...params);
      return {
        snapshotDate: targetDate,
        taskType,
        totalRepos: rows.length,
        repositories: rows.map((r) => ({
          repoSlug: r.repo_slug,
          gitRepoUrl: r.git_repo_url,
          bundleDir: r.bundle_dir,
          manifestSha256Path: r.manifest_sha256_path,
          structuredReportPath: r.structured_report_path,
          humanReviewReportPath: r.human_report_path,
          applicationIds: safeJsonParse(r.app_ids_json, []),
          summary: safeJsonParse(r.summary_json, {}),
          fileCount: r.file_count,
          updatedAt: r.updated_at
        }))
      };
    },

    queryOntologySchema() {
      return queryOntologySchema(db, finalOntologyDir);
    },

    validateOntology({ snapshotDate = null, jurisdiction = 'HK-HKMA' } = {}) {
      return validateOntologyConstraints(db, { snapshotDate, jurisdiction, ontologyDir: finalOntologyDir });
    },

    queryBomLeverage({ limit = 20, maxDepth = undefined, maxVisitedNodes = undefined } = {}) {
      return queryBomLeverage(db, { limit, maxDepth, maxVisitedNodes });
    },

    queryBlastGraph({ findingId = null, packageKey = null, maxDepth = undefined, maxVisitedNodes = undefined } = {}) {
      return queryBlastGraph(db, { findingId, packageKey, maxDepth, maxVisitedNodes });
    },

    queryToxicCombos({ snapshotDate = null } = {}) {
      return queryToxicCombos(db, { snapshotDate });
    },

    queryRegulatoryPosture({ jurisdiction = 'HK-HKMA', snapshotDate = null } = {}) {
      return queryRegulatoryPosture(db, { jurisdiction, snapshotDate, ontologyDir: finalOntologyDir });
    },

    searchKnowledge({ query, docType = null, ecosystem = null, jurisdiction = null, limit = 10 } = {}) {
      return searchKnowledgeIndex(db, { query, docType, ecosystem, jurisdiction, limit });
    },

    queryCanaryPlan({ snapshotDate = null, onlyTrack = null } = {}) {
      return selectCanaryCohortPlan({ db, ontologyDir: finalOntologyDir }, { snapshotDate, onlyTrack });
    },

    queryEndpointExposure({ findingId = null, packageKey = null } = {}) {
      return queryEndpointExposure({ db, ontologyDir: finalOntologyDir }, { findingId, packageKey });
    },

    simulateUpgrade({
      packageKey,
      targetVersion = null,
      snapshotDate = null,
      jurisdiction = 'HK-HKMA',
      maxDepth = undefined,
      maxVisitedNodes = undefined
    } = {}) {
      return simulateUpgradeImpact(
        { db, ontologyDir: finalOntologyDir },
        { packageKey, targetVersion, snapshotDate, jurisdiction, maxDepth, maxVisitedNodes }
      );
    },

    certifyOntology(draftOrDoc, opts = {}) {
      return persistCertifiedOntology(db, finalOntologyDir, draftOrDoc, opts);
    },

    indexKnowledgeDoc(doc) {
      return upsertKnowledgeDoc(db, doc);
    },

    /**
     * Records thin, non-sensitive federated SDLC pointers (`JiraIssue`, `PullRequest`, `ExceptionWaiver`)
     * into the Knowledge Graph without bulk-crawling raw Jira/Confluence prose.
     */
    recordSdlcLink({
      applicationId,
      findingId,
      jiraKey = null,
      jiraStatus = null,
      slaDueDate = null,
      prUrl = null,
      prState = null,
      prAuthor = null,
      prApprover = null,
      waiverId = null,
      waiverExpiryDate = null,
      snapshotDate = new Date().toISOString().slice(0, 10)
    } = {}) {
      const ts = new Date().toISOString();
      const findingNodeId = `finding:${applicationId}:${String(findingId || '').toUpperCase()}`;
      const recorded = [];

      if (jiraKey) {
        const jNode = `jira:${String(jiraKey).toUpperCase()}`;
        upsertGraphNode(db, {
          nodeId: jNode,
          nodeType: 'JiraIssue',
          label: String(jiraKey).toUpperCase(),
          props: { jiraKey: String(jiraKey).toUpperCase(), status: jiraStatus || 'OPEN', slaDueDate: slaDueDate || null, syncedAt: ts },
          updatedAt: ts
        });
        upsertCurrentEdge(db, { srcId: findingNodeId, dstId: jNode, relType: 'TRACKED_BY', taskType: 'sdlc', snapshotDate, props: {} });
        recorded.push(jNode);
      }

      if (prUrl) {
        const prNode = `pr:${String(prUrl).trim().toLowerCase()}`;
        upsertGraphNode(db, {
          nodeId: prNode,
          nodeType: 'PullRequest',
          label: prUrl,
          props: { url: prUrl, state: String(prState || 'OPEN').toUpperCase(), author: prAuthor || null, approver: prApprover || null, syncedAt: ts },
          updatedAt: ts
        });
        upsertCurrentEdge(db, { srcId: findingNodeId, dstId: prNode, relType: 'ADDRESSED_BY', taskType: 'sdlc', snapshotDate, props: {} });
        recorded.push(prNode);
      }

      if (waiverId) {
        const wNode = `waiver:${String(waiverId).toUpperCase()}`;
        upsertGraphNode(db, {
          nodeId: wNode,
          nodeType: 'ExceptionWaiver',
          label: String(waiverId).toUpperCase(),
          props: { waiverId: String(waiverId).toUpperCase(), expiryDate: waiverExpiryDate || null, syncedAt: ts },
          updatedAt: ts
        });
        upsertCurrentEdge(db, { srcId: findingNodeId, dstId: wNode, relType: 'WAIVED_BY', taskType: 'sdlc', snapshotDate, props: {} });
        recorded.push(wNode);
      }

      return { findingNodeId, recorded };
    },

    listDeadLetters(opts = {}) {
      return durable.listDeadLetters(opts);
    },

    inspectDeadLetter(dlqId) {
      return durable.inspectDeadLetter(dlqId);
    },

    getDeadLetterStats(opts = {}) {
      return durable.getDeadLetterStats(opts);
    },

    getDlqClusterTriagePackets({ status = 'PENDING_TRIAGE', taskType = null, maxClusters = 10, limit = 200 } = {}) {
      const items = durable.listDeadLetters({ status, taskType, limit });
      return buildDlqClusterTriagePackets(items, { maxClusters });
    },

    resolveDeadLetter(dlqId, opts = {}) {
      return durable.resolveDeadLetter(dlqId, opts);
    },

    dismissDeadLetter(dlqId, opts = {}) {
      return durable.dismissDeadLetter(dlqId, opts);
    },

    listWorkflows(opts = {}) {
      return durable.listWorkflows(opts);
    },

    getWorkflowStatus(workflowId = null) {
      return durable.getWorkflowStatus(workflowId);
    },

    // v5.0 Structured Analysis Persistence, Ontology v2.0 Sync & Pre-Aggregated Agent Semantic Views
    recordAnalysisRun(opts = {}) {
      return analysis.recordAnalysisRun(opts);
    },

    recordAnalysisCallSites(opts = {}) {
      return analysis.recordAnalysisCallSites(opts);
    },

    recordReachabilityDossier(opts = {}) {
      return analysis.recordReachabilityDossier(opts);
    },

    recordImpactBlueprint(opts = {}) {
      return analysis.recordImpactBlueprint(opts);
    },

    recordTestContract(opts = {}) {
      return analysis.recordTestContract(opts);
    },

    recordRemediationPass(opts = {}) {
      return analysis.recordRemediationPass(opts);
    },

    upsertAnalysisMetadata(opts = {}) {
      return analysis.upsertAnalysisMetadata(opts);
    },

    refreshAgentContextSnapshot(opts = {}) {
      return analysis.refreshAgentContextSnapshot(opts);
    },

    getAgentSemanticContext(opts = {}) {
      return analysis.getAgentSemanticContext(opts);
    },

    getOrgLibraryMethodExposure(opts = {}) {
      return analysis.getOrgLibraryMethodExposure(opts);
    },

    searchAnalysisFts(opts = {}) {
      return analysis.searchAnalysisFts(opts);
    },

    getRemediationPassHistory(opts = {}) {
      return analysis.getRemediationPassHistory(opts);
    },

    queryExecutiveKpis(opts = {}) {
      return queryExecutiveKpiReport(db, opts);
    },

    // Wave 3 + Schema v11: Context-Scoped, TTL-Bounded, ASI06-Sanitized Negative Repair Memory
    recordNegativeRepairAttempt({
      snapshotDate = new Date().toISOString().slice(0, 10),
      applicationId = null,
      orgUnit = null,
      ecosystem = 'unknown',
      errorSignatureId,
      contextFingerprint = null,
      packageKey = null,
      attemptedVersion = null,
      attemptedAction = 'UNKNOWN',
      rejectionReason = '',
      outcomeType = 'BUILD_FAILED',
      ttlDays = null
    } = {}) {
      if (!errorSignatureId) return { recorded: false };
      const admission = validateMemoryAdmission({
        kind: 'NEGATIVE_MEMORY',
        entry: { rejectionReason, packageKey, applicationId, orgUnit },
        scope: MEMORY_SCOPES.ORG_UNIT,
        orgUnit,
        applicationId,
        packageKey
      });
      if (!admission.admitted) {
        return { recorded: false, blocked: true, violations: admission.violations };
      }

      const now = new Date();
      const nowIsoStr = now.toISOString();
      const pkg = packageKey ? String(packageKey).trim() : null;
      const ver = attemptedVersion ? String(attemptedVersion).trim() : null;
      const act = String(attemptedAction || 'UNKNOWN').trim();
      const reason = String(admission.sanitizedEntry.rejectionReason || '').slice(0, 500);
      const isTransientInfra = /\b(?:503|502|504|429|timeout|timed?\s*out|econnreset|etimedout|enotfound|socket\s+hang\s+up|temporarily\s+unavailable)\b/i.test(
        `${outcomeType} ${reason}`
      );
      const effectiveTtlDays = ttlDays != null ? Math.max(1, Number(ttlDays)) : isTransientInfra ? 1 : 30;
      const expiresAt = new Date(now.getTime() + effectiveTtlDays * 86_400_000).toISOString();

      const existing = db
        .prepare(
          `SELECT id FROM negative_repair_memory
           WHERE error_signature_id = ?
             AND ecosystem = ?
             AND COALESCE(package_key, '') = COALESCE(?, '')
             AND COALESCE(attempted_version, '') = COALESCE(?, '')
             AND attempted_action = ?
             AND COALESCE(context_fingerprint, '') = COALESCE(?, '')
           LIMIT 1`
        )
        .get(
          String(errorSignatureId),
          String(ecosystem || 'unknown'),
          pkg,
          ver,
          act,
          contextFingerprint ? String(contextFingerprint) : null
        );
      if (existing) {
        db.prepare(
          `UPDATE negative_repair_memory
           SET rejection_reason = ?, outcome_type = ?, ttl_days = ?, expires_at = ?,
               is_transient_infra = ?, org_unit = COALESCE(?, org_unit), created_at = ?
           WHERE id = ?`
        ).run(reason, String(outcomeType || 'BUILD_FAILED'), effectiveTtlDays, expiresAt, isTransientInfra ? 1 : 0, orgUnit ? String(orgUnit) : null, nowIsoStr, existing.id);
        return { recorded: true, updated: true, id: existing.id, expiresAt, isTransientInfra };
      }
      const res = db
        .prepare(
          `INSERT INTO negative_repair_memory (
             snapshot_date, application_id, ecosystem, error_signature_id,
             package_key, attempted_version, attempted_action, rejection_reason,
             outcome_type, context_fingerprint, org_unit, ttl_days, expires_at,
             is_transient_infra, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          String(snapshotDate),
          applicationId ? String(applicationId) : null,
          String(ecosystem || 'unknown'),
          String(errorSignatureId),
          pkg,
          ver,
          act,
          reason,
          String(outcomeType || 'BUILD_FAILED'),
          contextFingerprint ? String(contextFingerprint) : null,
          orgUnit ? String(orgUnit) : null,
          effectiveTtlDays,
          expiresAt,
          isTransientInfra ? 1 : 0,
          nowIsoStr
        );
      return { recorded: true, updated: false, id: Number(res.lastInsertRowid), expiresAt, isTransientInfra };
    },

    listNegativeRepairMemory({
      errorSignatureId = null,
      ecosystem = null,
      packageKey = null,
      contextFingerprint = null,
      orgUnit = null,
      includeExpired = false,
      nowIso = new Date().toISOString(),
      limit = 12
    } = {}) {
      const clauses = [];
      const params = [];
      if (!includeExpired) {
        clauses.push('(expires_at IS NULL OR expires_at >= ?)');
        params.push(String(nowIso));
      }
      if (errorSignatureId) {
        clauses.push('error_signature_id = ?');
        params.push(String(errorSignatureId));
      }
      if (ecosystem) {
        clauses.push('ecosystem = ?');
        params.push(String(ecosystem));
      }
      if (packageKey) {
        clauses.push('LOWER(package_key) = LOWER(?)');
        params.push(String(packageKey));
      }
      if (contextFingerprint) {
        clauses.push('(context_fingerprint IS NULL OR context_fingerprint = ?)');
        params.push(String(contextFingerprint));
      }
      if (orgUnit) {
        clauses.push('(org_unit IS NULL OR org_unit = ?)');
        params.push(String(orgUnit));
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT id, snapshot_date, application_id, ecosystem, error_signature_id,
                  package_key, attempted_version, attempted_action, rejection_reason,
                  outcome_type, context_fingerprint, org_unit, ttl_days, expires_at,
                  is_transient_infra, created_at
           FROM negative_repair_memory
           ${where}
           ORDER BY id DESC
           LIMIT ?`
        )
        .all(...params, Math.max(1, Math.min(100, Number(limit) || 12)));
      return rows.map((r) => ({
        id: r.id,
        snapshotDate: r.snapshot_date,
        applicationId: r.application_id,
        ecosystem: r.ecosystem,
        errorSignatureId: r.error_signature_id,
        packageKey: r.package_key,
        attemptedVersion: r.attempted_version,
        attemptedAction: r.attempted_action,
        rejectionReason: r.rejection_reason,
        outcomeType: r.outcome_type,
        contextFingerprint: r.context_fingerprint || null,
        orgUnit: r.org_unit || null,
        ttlDays: r.ttl_days ?? 30,
        expiresAt: r.expires_at || null,
        isTransientInfra: Boolean(r.is_transient_infra),
        createdAt: r.created_at
      }));
    },

    // Wave 3 (B-OPT): Structured Per-Component LLM ROI & KV-Cache Telemetry
    recordLlmInvocation({
      invocationId = null,
      snapshotDate = new Date().toISOString().slice(0, 10),
      taskType = 'foss-remediation',
      applicationId = null,
      cveId = null,
      component = 'ooda_pivot',
      modelTier = MODEL_TIERS.TIER_2_MID,
      modelName = 'tier2-balanced',
      passNumber = 1,
      escalated = false,
      escalationReason = null,
      promptTokens = 0,
      cachedTokens = 0,
      completionTokens = 0,
      estimatedCostUsd = null,
      cacheSavingsUsd = null,
      latencyMs = 0,
      succeeded = true,
      outcomeCode = null
    } = {}) {
      const id = invocationId || `inv-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      const pTok = Math.max(0, Math.round(Number(promptTokens) || 0));
      const cTok = Math.min(pTok, Math.max(0, Math.round(Number(cachedTokens) || 0)));
      const outTok = Math.max(0, Math.round(Number(completionTokens) || 0));
      const totalTok = pTok + outTok;
      const costBreakdown = estimateInvocationCostUsd({
        tier: modelTier,
        promptTokens: pTok,
        cachedTokens: cTok,
        completionTokens: outTok
      });
      const finalCost = estimatedCostUsd != null ? Number(estimatedCostUsd) : costBreakdown.totalCostUsd;
      const finalSavings = cacheSavingsUsd != null ? Number(cacheSavingsUsd) : costBreakdown.cacheSavingsUsd;
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO llm_invocations (
           invocation_id, snapshot_date, task_type, application_id, cve_id,
           component, model_tier, model_name, pass_number, escalated, escalation_reason,
           prompt_tokens, cached_tokens, completion_tokens, total_tokens,
           estimated_cost_usd, cache_savings_usd, latency_ms, succeeded, outcome_code, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        String(snapshotDate),
        String(taskType || 'foss-remediation'),
        applicationId ? String(applicationId) : null,
        cveId ? String(cveId) : null,
        String(component || 'ooda_pivot'),
        String(modelTier || MODEL_TIERS.TIER_2_MID),
        String(modelName || 'tier2-balanced'),
        Math.max(1, Number(passNumber) || 1),
        escalated ? 1 : 0,
        escalationReason ? String(escalationReason) : null,
        pTok,
        cTok,
        outTok,
        totalTok,
        finalCost,
        finalSavings,
        Math.max(0, Math.round(Number(latencyMs) || 0)),
        succeeded ? 1 : 0,
        outcomeCode ? String(outcomeCode) : null,
        now
      );
      return {
        invocationId: id,
        component: String(component),
        modelTier: String(modelTier),
        modelName: String(modelName),
        promptTokens: pTok,
        cachedTokens: cTok,
        completionTokens: outTok,
        totalTokens: totalTok,
        estimatedCostUsd: finalCost,
        cacheSavingsUsd: finalSavings
      };
    },

    queryLlmRoiByComponent({ snapshotDate = null, taskType = 'foss-remediation', component = null } = {}) {
      const clauses = ['task_type = ?'];
      const params = [String(taskType || 'foss-remediation')];
      if (snapshotDate) {
        clauses.push('snapshot_date = ?');
        params.push(String(snapshotDate));
      }
      if (component) {
        clauses.push('component = ?');
        params.push(String(component));
      }
      const rows = db
        .prepare(
          `SELECT * FROM v_llm_roi_by_component
           WHERE ${clauses.join(' AND ')}
           ORDER BY snapshot_date DESC, total_cost_usd DESC, component ASC`
        )
        .all(...params);
      return rows.map((r) => ({
        snapshotDate: r.snapshot_date,
        taskType: r.task_type,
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
      }));
    },

    // Wave 4 (C->I): Verified Declarative Codemods & Learned Cohesive Families (Distillation Flywheel)
    upsertVerifiedCodemod({
      ruleId,
      ecosystem,
      packageKey,
      fromMajor,
      toMajor,
      extensions = [],
      operations = [],
      replayVerified = true,
      sourceRepo = null,
      cveId = null,
      rationale = ''
    } = {}) {
      if (!ruleId || !ecosystem || !packageKey) throw new Error('upsertVerifiedCodemod requires ruleId, ecosystem, packageKey');
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO verified_codemods (
           rule_id, ecosystem, package_key, from_major, to_major,
           extensions_json, operations_json, replay_verified, source_repo,
           cve_id, rationale, hit_count, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
         ON CONFLICT(rule_id) DO UPDATE SET
           extensions_json = excluded.extensions_json,
           operations_json = excluded.operations_json,
           replay_verified = excluded.replay_verified,
           source_repo = COALESCE(excluded.source_repo, verified_codemods.source_repo),
           cve_id = COALESCE(excluded.cve_id, verified_codemods.cve_id),
           rationale = excluded.rationale,
           updated_at = excluded.updated_at`
      ).run(
        String(ruleId),
        String(ecosystem).toLowerCase(),
        String(packageKey).toLowerCase(),
        Number(fromMajor) || 0,
        Number(toMajor) || 0,
        JSON.stringify(extensions),
        JSON.stringify(operations),
        replayVerified ? 1 : 0,
        sourceRepo ? String(sourceRepo) : null,
        cveId ? String(cveId) : null,
        String(rationale || '').slice(0, 500),
        now,
        now
      );
      return { saved: true, ruleId: String(ruleId) };
    },

    findVerifiedCodemod({ ecosystem, packageKey, fromMajor, toMajor, nowIso = new Date().toISOString() } = {}) {
      if (!ecosystem || !packageKey) return null;
      const row = db
        .prepare(
          `SELECT * FROM verified_codemods
           WHERE ecosystem = ? AND package_key = ? AND from_major = ? AND to_major = ?
             AND replay_verified = 1
             AND COALESCE(status, 'ACTIVE') NOT IN ('QUARANTINED', 'RETIRED')
             AND (valid_until IS NULL OR valid_until >= ?)
           ORDER BY (CAST(hit_count + 1 AS REAL) / (hit_count + COALESCE(failure_count, 0) + 2)) DESC, hit_count DESC, updated_at DESC
           LIMIT 1`
        )
        .get(
          String(ecosystem).toLowerCase(),
          String(packageKey).toLowerCase(),
          Number(fromMajor) || 0,
          Number(toMajor) || 0,
          String(nowIso)
        );
      if (!row) return null;
      return {
        ruleId: row.rule_id,
        ecosystem: row.ecosystem,
        packageKey: row.package_key,
        fromMajor: row.from_major,
        toMajor: row.to_major,
        extensions: JSON.parse(row.extensions_json || '[]'),
        operations: JSON.parse(row.operations_json || '[]'),
        replayVerified: Boolean(row.replay_verified),
        sourceRepo: row.source_repo,
        cveId: row.cve_id,
        rationale: row.rationale,
        hitCount: row.hit_count,
        failureCount: row.failure_count || 0,
        consecutiveFailures: row.consecutive_failures || 0,
        status: row.status || 'ACTIVE',
        createdAt: row.created_at,
        updatedAt: row.updated_at
      };
    },

    incrementCodemodHitCount(ruleId) {
      return memory.recordCodemodOutcome(ruleId, { succeeded: true });
    },

    recordCodemodOutcome(ruleId, { succeeded = true } = {}) {
      return memory.recordCodemodOutcome(ruleId, { succeeded });
    },

    listVerifiedCodemods({ ecosystem = null, limit = 50 } = {}) {
      const rows = ecosystem
        ? db
            .prepare(`SELECT * FROM verified_codemods WHERE ecosystem = ? ORDER BY hit_count DESC, updated_at DESC LIMIT ?`)
            .all(String(ecosystem).toLowerCase(), Math.max(1, Math.min(200, Number(limit) || 50)))
        : db
            .prepare(`SELECT * FROM verified_codemods ORDER BY hit_count DESC, updated_at DESC LIMIT ?`)
            .all(Math.max(1, Math.min(200, Number(limit) || 50)));
      return rows.map((r) => ({
        ruleId: r.rule_id,
        ecosystem: r.ecosystem,
        packageKey: r.package_key,
        fromMajor: r.from_major,
        toMajor: r.to_major,
        extensions: JSON.parse(r.extensions_json || '[]'),
        operations: JSON.parse(r.operations_json || '[]'),
        replayVerified: Boolean(r.replay_verified),
        sourceRepo: r.source_repo,
        cveId: r.cve_id,
        hitCount: r.hit_count
      }));
    },

    upsertLearnedCohesiveFamily({ familyId, ecosystem, memberPackages = [], sourceSignatureId = null } = {}) {
      if (!familyId || !ecosystem || !Array.isArray(memberPackages) || memberPackages.length < 2) return { saved: false };
      const cleanPkgs = Array.from(new Set(memberPackages.map((p) => String(p).trim().toLowerCase()).filter(Boolean))).sort();
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO learned_cohesive_families (family_id, ecosystem, member_packages_json, source_signature_id, verified_count, updated_at)
         VALUES (?, ?, ?, ?, 1, ?)
         ON CONFLICT(family_id) DO UPDATE SET
           member_packages_json = excluded.member_packages_json,
           verified_count = learned_cohesive_families.verified_count + 1,
           updated_at = excluded.updated_at`
      ).run(String(familyId), String(ecosystem).toLowerCase(), JSON.stringify(cleanPkgs), sourceSignatureId || null, now);
      return { saved: true, familyId: String(familyId), memberPackages: cleanPkgs };
    },

    listLearnedCohesiveFamilies({ ecosystem = null } = {}) {
      const rows = ecosystem
        ? db.prepare(`SELECT * FROM learned_cohesive_families WHERE ecosystem = ? ORDER BY verified_count DESC`).all(String(ecosystem).toLowerCase())
        : db.prepare(`SELECT * FROM learned_cohesive_families ORDER BY verified_count DESC`).all();
      return rows.map((r) => ({
        familyId: r.family_id,
        ecosystem: r.ecosystem,
        memberPackages: JSON.parse(r.member_packages_json || '[]'),
        sourceSignatureId: r.source_signature_id,
        verifiedCount: r.verified_count,
        updatedAt: r.updated_at
      }));
    },

    // Wave 4 (C->I): Once-per-CVE Vulnerable Symbol Cache (90d TTL)
    upsertCveSymbolIntel({
      cveId,
      ecosystem = 'unknown',
      packageKey = '',
      importPrefixes = [],
      vulnerableClasses = [],
      vulnerableMethods = [],
      safeSiblingApis = [],
      exploitPreconditions = '',
      source = 'LLM_VERIFIED',
      autoVexBlocked = false,
      ttlDays = 90
    } = {}) {
      if (!cveId) return { saved: false };
      const now = new Date();
      const expires = new Date(now.getTime() + Math.max(1, Number(ttlDays) || 90) * 86400 * 1000);
      db.prepare(
        `INSERT INTO cve_symbol_intel (
           cve_id, ecosystem, package_key, import_prefixes_json, vulnerable_classes_json,
           vulnerable_methods_json, safe_sibling_apis_json, exploit_preconditions,
           source, auto_vex_blocked, created_at, expires_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(cve_id, ecosystem, package_key) DO UPDATE SET
           import_prefixes_json = excluded.import_prefixes_json,
           vulnerable_classes_json = excluded.vulnerable_classes_json,
           vulnerable_methods_json = excluded.vulnerable_methods_json,
           safe_sibling_apis_json = excluded.safe_sibling_apis_json,
           exploit_preconditions = excluded.exploit_preconditions,
           source = excluded.source,
           auto_vex_blocked = excluded.auto_vex_blocked,
           expires_at = excluded.expires_at`
      ).run(
        String(cveId).toUpperCase(),
        String(ecosystem || 'unknown').toLowerCase(),
        String(packageKey || '').toLowerCase(),
        JSON.stringify(importPrefixes),
        JSON.stringify(vulnerableClasses),
        JSON.stringify(vulnerableMethods),
        JSON.stringify(safeSiblingApis),
        String(exploitPreconditions || '').slice(0, 1000),
        String(source || 'LLM_VERIFIED'),
        autoVexBlocked ? 1 : 0,
        now.toISOString(),
        expires.toISOString()
      );
      return { saved: true, cveId: String(cveId).toUpperCase() };
    },

    getCveSymbolIntel({ cveId, ecosystem = null, packageKey = null, nowIso = new Date().toISOString() } = {}) {
      if (!cveId) return null;
      const clauses = ['cve_id = ?', 'expires_at >= ?'];
      const params = [String(cveId).toUpperCase(), String(nowIso)];
      if (ecosystem) {
        clauses.push('ecosystem = ?');
        params.push(String(ecosystem).toLowerCase());
      }
      if (packageKey) {
        clauses.push('package_key = ?');
        params.push(String(packageKey).toLowerCase());
      }
      const row = db
        .prepare(`SELECT * FROM cve_symbol_intel WHERE ${clauses.join(' AND ')} ORDER BY created_at DESC LIMIT 1`)
        .get(...params);
      if (!row) return null;
      return {
        cveId: row.cve_id,
        ecosystem: row.ecosystem,
        packageKey: row.package_key,
        importPrefixes: JSON.parse(row.import_prefixes_json || '[]'),
        vulnerableClasses: JSON.parse(row.vulnerable_classes_json || '[]'),
        vulnerableMethods: JSON.parse(row.vulnerable_methods_json || '[]'),
        safeSiblingApis: JSON.parse(row.safe_sibling_apis_json || '[]'),
        exploitPreconditions: row.exploit_preconditions,
        source: row.source,
        autoVexBlocked: Boolean(row.auto_vex_blocked),
        createdAt: row.created_at,
        expiresAt: row.expires_at
      };
    },

    // Wave 4 (C->I): Symbol-Filtered Library Migration & Changelog Intel Cache
    upsertLibraryMigrationIntel({
      packageKey,
      ecosystem = 'unknown',
      fromVersion,
      toVersion,
      methodImpacts = [],
      releaseNotesUrl = null,
      verifiedQuotes = [],
      ttlDays = 180
    } = {}) {
      if (!packageKey || !fromVersion || !toVersion) return { saved: false };
      const now = new Date();
      const expires = new Date(now.getTime() + Math.max(1, Number(ttlDays) || 180) * 86400 * 1000);
      db.prepare(
        `INSERT INTO library_migration_intel (
           package_key, ecosystem, from_version, to_version,
           method_impacts_json, release_notes_url, verified_quotes_json, created_at, expires_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(package_key, ecosystem, from_version, to_version) DO UPDATE SET
           method_impacts_json = excluded.method_impacts_json,
           release_notes_url = COALESCE(excluded.release_notes_url, library_migration_intel.release_notes_url),
           verified_quotes_json = excluded.verified_quotes_json,
           expires_at = excluded.expires_at`
      ).run(
        String(packageKey).toLowerCase(),
        String(ecosystem || 'unknown').toLowerCase(),
        String(fromVersion),
        String(toVersion),
        JSON.stringify(methodImpacts),
        releaseNotesUrl ? String(releaseNotesUrl) : null,
        JSON.stringify(verifiedQuotes),
        now.toISOString(),
        expires.toISOString()
      );
      return { saved: true, packageKey: String(packageKey).toLowerCase() };
    },

    getLibraryMigrationIntel({ packageKey, ecosystem = 'unknown', fromVersion, toVersion, nowIso = new Date().toISOString() } = {}) {
      if (!packageKey || !fromVersion || !toVersion) return null;
      const row = db
        .prepare(
          `SELECT * FROM library_migration_intel
           WHERE package_key = ? AND ecosystem = ? AND from_version = ? AND to_version = ? AND expires_at >= ?
           LIMIT 1`
        )
        .get(
          String(packageKey).toLowerCase(),
          String(ecosystem || 'unknown').toLowerCase(),
          String(fromVersion),
          String(toVersion),
          String(nowIso)
        );
      if (!row) return null;
      return {
        packageKey: row.package_key,
        ecosystem: row.ecosystem,
        fromVersion: row.from_version,
        toVersion: row.to_version,
        methodImpacts: JSON.parse(row.method_impacts_json || '[]'),
        releaseNotesUrl: row.release_notes_url,
        verifiedQuotes: JSON.parse(row.verified_quotes_json || '[]'),
        createdAt: row.created_at,
        expiresAt: row.expires_at
      };
    },

    // Wave 4 (C->I): Live Bidirectional Tier-2 Watchdog Control Inbox
    enqueueWatchdogControlPatch({ runId = 'default', directives = [], sourceAgent = 'tier2-supervisor', rationale = '' } = {}) {
      const now = new Date().toISOString();
      const res = db
        .prepare(
          `INSERT INTO watchdog_control_inbox (run_id, directives_json, source_agent, rationale, status, created_at)
           VALUES (?, ?, ?, ?, 'PENDING', ?)`
        )
        .run(
          String(runId || 'default'),
          JSON.stringify(Array.isArray(directives) ? directives : [directives]),
          String(sourceAgent || 'tier2-supervisor'),
          String(rationale || '').slice(0, 500),
          now
        );
      return { queued: true, id: Number(res.lastInsertRowid), runId: String(runId || 'default') };
    },

    consumePendingWatchdogInbox(runId = 'default', { limit = 10 } = {}) {
      const rows = db
        .prepare(
          `SELECT * FROM watchdog_control_inbox
           WHERE (run_id = ? OR run_id = '*') AND status = 'PENDING'
           ORDER BY id ASC
           LIMIT ?`
        )
        .all(String(runId || 'default'), Math.max(1, Math.min(50, Number(limit) || 10)));
      return rows.map((r) => ({
        id: r.id,
        runId: r.run_id,
        directives: JSON.parse(r.directives_json || '[]'),
        sourceAgent: r.source_agent,
        rationale: r.rationale,
        status: r.status,
        createdAt: r.created_at
      }));
    },

    markWatchdogInboxStatus(id, { status = 'APPLIED', rejectionReason = null } = {}) {
      db.prepare(
        `UPDATE watchdog_control_inbox SET status = ?, rejection_reason = ?, applied_at = ? WHERE id = ?`
      ).run(String(status), rejectionReason ? String(rejectionReason).slice(0, 500) : null, new Date().toISOString(), Number(id));
    },

    listWatchdogInbox({ runId = null, status = null, limit = 30 } = {}) {
      const clauses = [];
      const params = [];
      if (runId) {
        clauses.push('run_id = ?');
        params.push(String(runId));
      }
      if (status) {
        clauses.push('status = ?');
        params.push(String(status));
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      return db
        .prepare(`SELECT * FROM watchdog_control_inbox ${where} ORDER BY id DESC LIMIT ?`)
        .all(...params, Math.max(1, Math.min(100, Number(limit) || 30)))
        .map((r) => ({
          id: r.id,
          runId: r.run_id,
          directives: JSON.parse(r.directives_json || '[]'),
          sourceAgent: r.source_agent,
          rationale: r.rationale,
          status: r.status,
          rejectionReason: r.rejection_reason,
          appliedAt: r.applied_at,
          createdAt: r.created_at
        }));
    },

    // Wave 4 (C->I): Squad PR Review Convention Memory
    recordRepoTeamConvention({ applicationId = null, repoSlug, category = 'GENERAL', ruleText, sourcePr = null } = {}) {
      if (!repoSlug || !ruleText) return { saved: false };
      const existing = db
        .prepare(`SELECT id FROM repo_team_conventions WHERE repo_slug = ? AND LOWER(rule_text) = LOWER(?) LIMIT 1`)
        .get(String(repoSlug), String(ruleText).trim());
      if (existing) return { saved: true, deduplicated: true, id: existing.id };
      const res = db
        .prepare(
          `INSERT INTO repo_team_conventions (application_id, repo_slug, category, rule_text, source_pr, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(
          applicationId ? String(applicationId) : null,
          String(repoSlug),
          String(category || 'GENERAL').toUpperCase(),
          String(ruleText).trim().slice(0, 600),
          sourcePr ? String(sourcePr) : null,
          new Date().toISOString()
        );
      return { saved: true, deduplicated: false, id: Number(res.lastInsertRowid) };
    },

    listRepoTeamConventions({ repoSlug = null, applicationId = null, limit = 25 } = {}) {
      const clauses = [];
      const params = [];
      if (repoSlug) {
        clauses.push('repo_slug = ?');
        params.push(String(repoSlug));
      }
      if (applicationId) {
        clauses.push('application_id = ?');
        params.push(String(applicationId));
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      return db
        .prepare(`SELECT * FROM repo_team_conventions ${where} ORDER BY id DESC LIMIT ?`)
        .all(...params, Math.max(1, Math.min(100, Number(limit) || 25)))
        .map((r) => ({
          id: r.id,
          applicationId: r.application_id,
          repoSlug: r.repo_slug,
          category: r.category,
          ruleText: r.rule_text,
          sourcePr: r.source_pr,
          createdAt: r.created_at
        }));
    },

    // Wave v6.0-A: Flaky-Test Quarantine Registry
    recordFlakyTestObservation({
      applicationId = null,
      repoSlug,
      testName,
      status = 'QUARANTINED',
      attemptsToPass = 1,
      note = ''
    } = {}) {
      if (!repoSlug || !testName) return { saved: false };
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO flaky_tests_registry (
           application_id, repo_slug, test_name, status, flake_count, last_attempts_to_pass, note, updated_at
         ) VALUES (?, ?, ?, ?, 1, ?, ?, ?)
         ON CONFLICT(repo_slug, test_name) DO UPDATE SET
           status = excluded.status,
           flake_count = flaky_tests_registry.flake_count + 1,
           last_attempts_to_pass = excluded.last_attempts_to_pass,
           note = excluded.note,
           updated_at = excluded.updated_at`
      ).run(
        applicationId ? String(applicationId) : null,
        String(repoSlug),
        String(testName),
        String(status || 'QUARANTINED'),
        Math.max(1, Number(attemptsToPass) || 1),
        String(note || '').slice(0, 500),
        now
      );
      return { saved: true, repoSlug: String(repoSlug), testName: String(testName) };
    },

    listFlakyTests({ repoSlug = null, status = null, limit = 50 } = {}) {
      const clauses = [];
      const params = [];
      if (repoSlug) {
        clauses.push('repo_slug = ?');
        params.push(String(repoSlug));
      }
      if (status) {
        clauses.push('status = ?');
        params.push(String(status));
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      return db
        .prepare(`SELECT * FROM flaky_tests_registry ${where} ORDER BY flake_count DESC, updated_at DESC LIMIT ?`)
        .all(...params, Math.max(1, Math.min(200, Number(limit) || 50)))
        .map((r) => ({
          id: r.id,
          applicationId: r.application_id,
          repoSlug: r.repo_slug,
          testName: r.test_name,
          status: r.status,
          flakeCount: r.flake_count,
          lastAttemptsToPass: r.last_attempts_to_pass,
          note: r.note,
          updatedAt: r.updated_at
        }));
    },

    /**
     * Supplements `applications.value_stream` later without re-scanning repos.
     * Accepts an array of `{ applicationId?, gitRepoUrl?, valueStream }` entries.
     */
    updateApplicationValueStreams(entries = []) {
      if (readonly) throw new Error('Cannot update value streams on a read-only ledger');
      ensureColumn(db, 'applications', 'value_stream', 'TEXT');
      let updated = 0;
      const now = new Date().toISOString();
      const byAppStmt = db.prepare(
        `UPDATE applications SET value_stream = ?, updated_at = ? WHERE LOWER(application_id) = LOWER(?)`
      );
      const byRepoStmt = db.prepare(
        `UPDATE applications SET value_stream = ?, updated_at = ? WHERE LOWER(git_repo_url) = LOWER(?)`
      );
      db.exec('BEGIN IMMEDIATE;');
      try {
        for (const item of entries || []) {
          const vs = String(item?.valueStream ?? item?.value_stream ?? '').trim();
          if (!vs) continue;
          const appId = item?.applicationId || item?.application_id || null;
          const repoUrl = item?.gitRepoUrl || item?.git_repo_url || item?.repoUrl || null;
          if (appId) {
            const res = byAppStmt.run(vs, now, String(appId).trim());
            updated += Number(res.changes || 0);
          } else if (repoUrl) {
            const res = byRepoStmt.run(vs, now, String(repoUrl).trim());
            updated += Number(res.changes || 0);
          }
        }
        db.exec('COMMIT;');
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
      return { updated, totalInput: (entries || []).length };
    },

    /**
     * Queries value-stream-level status rollups without guessing missing values.
     * Reports `hasValueStreamData: false` cleanly when no `value_stream` is populated yet.
     */
    queryValueStreamStatus({ snapshotDate = null, taskType = 'foss-remediation' } = {}) {
      const targetDate = snapshotDate || resolveLatestSnapshotDate(taskType);
      if (!targetDate) {
        return { snapshotDate: null, taskType, hasValueStreamData: false, valueStreams: [] };
      }
      const cols = new Set(db.prepare(`PRAGMA table_info(applications)`).all().map((c) => c.name));
      const vsExpr = cols.has('value_stream') ? `NULLIF(TRIM(COALESCE(a.value_stream, '')), '')` : `NULL`;
      const rows = db
        .prepare(
          `SELECT
             ${vsExpr} AS value_stream,
             COUNT(DISTINCT s.application_id) AS apps_count,
             COUNT(DISTINCT COALESCE(NULLIF(a.git_repo_url, ''), s.application_id)) AS repos_count,
             SUM(CASE WHEN s.build_verified = 1 THEN 1 ELSE 0 END) AS build_verified_apps,
             COALESCE(SUM(s.total_findings), 0) AS total_cves,
             COALESCE(SUM(s.cleared_findings), 0) AS cleared_cves,
             COALESCE(SUM(s.total_findings - s.cleared_findings), 0) AS open_cves,
             COALESCE(SUM(s.open_critical), 0) AS open_critical,
             COALESCE(SUM(s.open_high), 0) AS open_high,
             COALESCE(SUM(s.open_medium), 0) AS open_medium,
             COALESCE(SUM(s.open_low), 0) AS open_low,
             COALESCE(SUM(s.llm_tokens_total), 0) AS total_llm_tokens,
             ROUND(COALESCE(SUM(s.estimated_cost_usd), 0), 4) AS total_estimated_cost_usd
           FROM app_snapshots s
           LEFT JOIN applications a ON a.application_id = s.application_id
           WHERE s.snapshot_date = ? AND s.task_type = ?
           GROUP BY ${vsExpr}
           ORDER BY open_critical DESC, open_high DESC, open_cves DESC`
        )
        .all(targetDate, taskType);

      const hasValueStreamData = rows.some((r) => Boolean(r.value_stream));
      return {
        snapshotDate: targetDate,
        taskType,
        hasValueStreamData,
        valueStreams: rows.map((r) => {
          const appsCount = Number(r.apps_count || 0);
          const buildVerifiedApps = Number(r.build_verified_apps || 0);
          const totalCves = Number(r.total_cves || 0);
          const clearedCves = Number(r.cleared_cves || 0);
          return {
            valueStream: r.value_stream || null,
            label: r.value_stream || 'Unassigned (Not Supplemented Yet)',
            appsCount,
            reposCount: Number(r.repos_count || 0),
            buildVerifiedApps,
            buildVerificationPct: appsCount > 0 ? Number(((buildVerifiedApps * 100) / appsCount).toFixed(1)) : 100,
            totalCves,
            clearedCves,
            openCves: Number(r.open_cves || 0),
            clearanceRatePct: totalCves > 0 ? Number(((clearedCves * 100) / totalCves).toFixed(1)) : 100,
            openCritical: Number(r.open_critical || 0),
            openHigh: Number(r.open_high || 0),
            openMedium: Number(r.open_medium || 0),
            openLow: Number(r.open_low || 0),
            totalLlmTokens: Number(r.total_llm_tokens || 0),
            totalEstimatedCostUsd: Number(r.total_estimated_cost_usd || 0)
          };
        })
      };
    },

    /**
     * Persists shared Maven Parent POM cohort leverage & canary metrics into SQLite WAL
     * (Proprietary Core intelligence for leadership leverage reporting & executive dashboard).
     */
    recordParentBomCohorts({ runId, snapshotDate = new Date().toISOString().slice(0, 10), cohorts = [] } = {}) {
      if (!runId || !Array.isArray(cohorts) || cohorts.length === 0) return { recorded: 0 };
      const now = new Date().toISOString();
      const stmt = db.prepare(`
        INSERT INTO parent_bom_cohorts (
          run_id, snapshot_date, parent_key, installed_version, recommended_version,
          availability, scm_repo_url, affected_repos_count, subsumed_cves_count,
          critical_high_cleared, stale_overrides_cleaned, canary_pass_rate_pct,
          leverage_multiplier, proposed_pom_patch_xml, affected_repos_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, parent_key, installed_version) DO UPDATE SET
          recommended_version = excluded.recommended_version,
          availability = excluded.availability,
          scm_repo_url = COALESCE(excluded.scm_repo_url, parent_bom_cohorts.scm_repo_url),
          affected_repos_count = excluded.affected_repos_count,
          subsumed_cves_count = excluded.subsumed_cves_count,
          critical_high_cleared = excluded.critical_high_cleared,
          stale_overrides_cleaned = excluded.stale_overrides_cleaned,
          canary_pass_rate_pct = COALESCE(excluded.canary_pass_rate_pct, parent_bom_cohorts.canary_pass_rate_pct),
          leverage_multiplier = excluded.leverage_multiplier,
          proposed_pom_patch_xml = COALESCE(excluded.proposed_pom_patch_xml, parent_bom_cohorts.proposed_pom_patch_xml),
          affected_repos_json = excluded.affected_repos_json,
          updated_at = excluded.updated_at
      `);
      let recorded = 0;
      db.exec('BEGIN IMMEDIATE;');
      try {
        for (const c of cohorts) {
          if (!c?.parentKey) continue;
          stmt.run(
            String(runId),
            String(snapshotDate),
            String(c.parentKey),
            String(c.installedVersion || 'unknown'),
            c.recommendedVersion ? String(c.recommendedVersion) : null,
            String(c.availability || 'MONITORED'),
            c.scmRepoUrl ? String(c.scmRepoUrl) : null,
            Number(c.affectedReposCount || (c.affectedRepos || []).length || 0),
            Number(c.subsumedCvesCount || 0),
            Number(c.criticalHighCleared || 0),
            Number(c.staleOverridesCleaned || 0),
            c.canaryPassRatePct != null ? Number(c.canaryPassRatePct) : null,
            Number(c.leverageMultiplier || Math.max(1, Number(c.affectedReposCount || 1))),
            c.proposedPomPatchXml ? String(c.proposedPomPatchXml) : null,
            JSON.stringify(c.affectedRepos || []),
            now
          );
          recorded += 1;
        }
        db.exec('COMMIT;');
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
      return { recorded };
    },

    /**
     * Queries high-leverage shared Maven Parent POM cohorts (latest snapshot or specific snapshotDate).
     */
    queryParentBomLeverage({ snapshotDate = null, runId = null } = {}) {
      const hasTable = db
        .prepare(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'parent_bom_cohorts'`)
        .get();
      if (!hasTable) return { snapshotDate: null, cohorts: [] };

      let rows = [];
      let resolvedDate = snapshotDate;
      if (runId) {
        rows = db
          .prepare(
            `SELECT * FROM parent_bom_cohorts WHERE run_id = ? ORDER BY affected_repos_count DESC, subsumed_cves_count DESC`
          )
          .all(String(runId));
        resolvedDate = rows[0]?.snapshot_date || snapshotDate;
      } else {
        resolvedDate =
          snapshotDate ||
          db.prepare(`SELECT MAX(snapshot_date) AS d FROM parent_bom_cohorts`).get()?.d ||
          null;
        if (resolvedDate) {
          rows = db
            .prepare(
              `SELECT * FROM parent_bom_cohorts WHERE snapshot_date = ? ORDER BY affected_repos_count DESC, subsumed_cves_count DESC`
            )
            .all(resolvedDate);
        }
      }
      return {
        snapshotDate: resolvedDate,
        cohorts: rows.map((r) => ({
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
          leverageMultiplier: Number(r.leverage_multiplier || 1),
          proposedPomPatchXml: r.proposed_pom_patch_xml || null,
          affectedRepos: (() => {
            try {
              return JSON.parse(r.affected_repos_json || '[]');
            } catch {
              return [];
            }
          })()
        }))
      };
    },

    // Top-level aliases for Distributed SQLite Pull-Based Work-Stealing Queue (Principle #15)
    seedDynamicWorkQueue(workflowId, items = []) {
      return durable.seedDynamicWorkQueue(workflowId, items);
    },
    claimNextDynamicWorkItem(workflowId, opts = {}) {
      return durable.claimNextDynamicWorkItem(workflowId, opts);
    },
    renewDynamicWorkLease(workflowId, workKey, opts = {}) {
      return durable.renewDynamicWorkLease(workflowId, workKey, opts);
    },
    completeDynamicWorkItem(workflowId, workKey, opts = {}) {
      return durable.completeDynamicWorkItem(workflowId, workKey, opts);
    },
    releaseDynamicWorkItem(workflowId, workKey, opts = {}) {
      return durable.releaseDynamicWorkItem(workflowId, workKey, opts);
    },
    reclaimExpiredDynamicWorkLeases(workflowId, opts = {}) {
      return durable.reclaimExpiredDynamicWorkLeases(workflowId, opts);
    },
    getDynamicWorkQueueStats(workflowId) {
      return durable.getDynamicWorkQueueStats(workflowId);
    }
  };
}

export { renderExecutiveKpiMarkdown };
