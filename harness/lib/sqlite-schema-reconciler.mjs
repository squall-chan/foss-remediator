/**
 * Self-Healing SQLite Schema Auto-Reconciler (Computation First, Bounded LLM Inference on Top)
 *
 * Automatically resolves schema drift, missing columns (`no such column`), missing tables
 * (`no such table`), legacy v1-v10 ledgers, and foreign/partner SQLite schemas (both normalized
 * multi-table and flat single-table exports):
 *
 *   - Tier 0 (0 LLM tokens): Introspect `sqlite_master` + `PRAGMA table_info`, repair canonical
 *     drift on writable ledgers via additive `ALTER TABLE ADD COLUMN`, resolve deterministic
 *     column/table synonyms on read-only or foreign schemas, and synthesize rollups for flat 1-table DBs.
 *   - Tier 1 -> Tier 2 (Bounded LLM Reasoning): Escalate ONLY when unknown custom columns/tables
 *     remain unmapped or runtime `SqliteError` occurs. Sends strictly DDL metadata + `PRAGMA table_info`
 *     + failing error (ZERO row data / ZERO PII), enforces a hard read-only Policy Fence (zero DDL/DML,
 *     verbatim source column checks, whitelisted scalar transforms only, `EXPLAIN QUERY PLAN` dry-run),
 *     and caches verified mappings by `schemaFingerprintSha256` for 0-token reuse forever.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import { applySotaSqlitePragmas } from './sqlite-optimizer.mjs';

const SAFE_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const FORBIDDEN_SQL_RE = /\b(DROP|DELETE|TRUNCATE|UPDATE|INSERT|REPLACE|ALTER|CREATE|ATTACH|DETACH|PRAGMA|VACUUM|TRIGGER)\b|;|--|\/\*/i;

export const ALLOWED_TRANSFORMS = Object.freeze([
  'IDENTITY',
  'UPPER',
  'LOWER',
  'TRIM',
  'CAST_INT',
  'CAST_REAL',
  'CAST_TEXT',
  'BOOL_INT',
  'COALESCE_DEFAULT'
]);

const ALLOWED_TRANSFORM_SET = new Set(ALLOWED_TRANSFORMS);

export const CANONICAL_LEDGER_SCHEMA = Object.freeze({
  applications: {
    required: ['application_id'],
    columns: {
      application_id: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['application_id', 'app_id', 'app_code', 'service_id', 'app_name', 'application', 'service_name', 'repo_name'] },
      app_name: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['app_name', 'application_name', 'name', 'service_name', 'repo_name', 'application_id', 'app_id'] },
      git_repo_url: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['git_repo_url', 'repo_url', 'repository_url', 'github_url', 'git_url', 'scm_url'] },
      ecosystem: { sqlType: 'TEXT', defaultLiteral: "'unknown'", synonyms: ['ecosystem', 'language', 'tech_stack', 'stack', 'runtime', 'platform'] },
      org_unit: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['org_unit', 'org', 'department', 'division', 'business_unit'] },
      // Strict user rule: ONLY map explicit value_stream columns — NEVER guess from org_unit or repo_name!
      value_stream: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['value_stream', 'valuestream', 'value_stream_name'] },
      owner_team: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['owner_team', 'team', 'squad', 'owner', 'maintainer_team'] },
      latest_iq_report_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['latest_iq_report_url', 'iq_report_url', 'report_url', 'scan_url'] },
      tier: { sqlType: 'INTEGER', defaultLiteral: '2', synonyms: ['tier', 'app_tier', 'criticality_tier'] }
    }
  },
  app_snapshots: {
    required: ['application_id', 'snapshot_date'],
    columns: {
      snapshot_date: { sqlType: 'TEXT', defaultLiteral: "'1970-01-01'", synonyms: ['snapshot_date', 'scan_date', 'run_date', 'report_date', 'date', 'captured_date'] },
      task_type: { sqlType: 'TEXT', defaultLiteral: "'foss-remediation'", synonyms: ['task_type', 'task', 'scan_type'] },
      application_id: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['application_id', 'app_id', 'app_name', 'application', 'service_name'] },
      run_id: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['run_id', 'execution_id', 'job_id'] },
      build_status: { sqlType: 'TEXT', defaultLiteral: "'UNKNOWN'", synonyms: ['build_status', 'ci_status', 'compile_status'] },
      build_verified: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['build_verified', 'build_passed', 'ci_passed', 'is_build_verified'] },
      iq_report_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_report_url', 'report_url', 'sonatype_iq_url', 'scan_url'] },
      post_iq_report_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['post_iq_report_url', 'rescan_iq_url'] },
      total_findings: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['total_findings', 'total_cves', 'vuln_count'] },
      cleared_findings: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['cleared_findings', 'cleared_cves', 'fixed_count'] },
      open_critical: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['open_critical', 'critical_open', 'critical_count'] },
      open_high: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['open_high', 'high_open', 'high_count'] },
      open_medium: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['open_medium', 'medium_open', 'medium_count'] },
      open_low: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['open_low', 'low_open', 'low_count'] },
      duration_ms: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['duration_ms', 'elapsed_ms', 'scan_duration_ms'] },
      llm_tokens_total: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['llm_tokens_total', 'tokens_total', 'total_tokens'] },
      estimated_cost_usd: { sqlType: 'REAL', defaultLiteral: '0', synonyms: ['estimated_cost_usd', 'cost_usd', 'llm_cost_usd'] },
      cas_hit: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['cas_hit', 'cache_hit'] },
      automation_tier: { sqlType: 'TEXT', defaultLiteral: "'ZERO_TOKEN_COMPUTATIONAL'", synonyms: ['automation_tier', 'exec_tier'] }
    }
  },
  findings: {
    required: ['finding_id', 'application_id'],
    columns: {
      snapshot_date: { sqlType: 'TEXT', defaultLiteral: "'1970-01-01'", synonyms: ['snapshot_date', 'scan_date', 'run_date', 'report_date', 'date', 'detected_date'] },
      task_type: { sqlType: 'TEXT', defaultLiteral: "'foss-remediation'", synonyms: ['task_type', 'task'] },
      application_id: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['application_id', 'app_id', 'app_name', 'application', 'service_name', 'repo_name'] },
      finding_id: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['finding_id', 'cve_id', 'cve', 'vuln_id', 'vulnerability_id', 'advisory_id'] },
      resource_key: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['resource_key', 'package_key', 'package', 'component', 'artifact', 'purl'] },
      package_key: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['package_key', 'package', 'package_name', 'component', 'library', 'artifact', 'purl'] },
      installed_version: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['installed_version', 'current_version', 'from_version', 'version'] },
      target_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['target_version', 'fixed_version', 'to_version', 'recommended_version'] },
      iq_min_fix_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_min_fix_version', 'min_fix_version', 'iq_minimum_fix_version', 'minimum_fix_version'] },
      iq_min_same_major_fix_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_min_same_major_fix_version', 'min_same_major_fix_version'] },
      iq_advisory_source: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_advisory_source', 'advisory_source'] },
      iq_advisory_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_advisory_url', 'advisory_url'] },
      iq_advisory_summary: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_advisory_summary', 'advisory_summary'] },
      iq_vulnerable_version_range: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_vulnerable_version_range', 'vulnerable_version_range'] },
      internal_latest_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['internal_latest_version', 'latest_internal_version'] },
      internal_latest_minor_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['internal_latest_minor_version', 'latest_internal_minor_version'] },
      internal_latest_major_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['internal_latest_major_version', 'latest_internal_major_version'] },
      internal_meets_advisory_min: { sqlType: 'INTEGER', defaultLiteral: 'NULL', synonyms: ['internal_meets_advisory_min'] },
      external_fix_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['external_fix_version', 'ext_fix_version', 'upstream_fix_version'] },
      external_fix_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['external_fix_url', 'ext_fix_url', 'upstream_fix_url'] },
      external_latest_minor_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['external_latest_minor_version', 'ext_latest_minor_version'] },
      external_latest_major_version: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['external_latest_major_version', 'ext_latest_major_version'] },
      external_minor_package_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['external_minor_package_url', 'ext_minor_url'] },
      external_major_package_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['external_major_package_url', 'ext_major_url'] },
      external_tier_category: { sqlType: 'TEXT', defaultLiteral: "'NONE'", synonyms: ['external_tier_category', 'ext_tier_category'] },
      external_fix_record_only: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['external_fix_record_only', 'record_only_external_fix'] },
      triage_reasoning_json: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['triage_reasoning_json', 'triage_reasoning'] },
      severity: { sqlType: 'TEXT', defaultLiteral: "'UNKNOWN'", synonyms: ['severity', 'sev', 'risk_level', 'criticality'] },
      cvss: { sqlType: 'REAL', defaultLiteral: 'NULL', synonyms: ['cvss', 'cvss_score', 'score'] },
      kev: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['kev', 'is_kev', 'cisa_kev'] },
      epss: { sqlType: 'REAL', defaultLiteral: 'NULL', synonyms: ['epss', 'epss_score'] },
      cwe: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['cwe', 'cwe_id'] },
      ssvc_decision: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['ssvc_decision', 'ssvc'] },
      reachability: { sqlType: 'TEXT', defaultLiteral: "'UNKNOWN'", synonyms: ['reachability', 'reachability_status'] },
      track: { sqlType: 'TEXT', defaultLiteral: "'UNKNOWN'", synonyms: ['track', 'remediation_track', 'fix_track'] },
      status: { sqlType: 'TEXT', defaultLiteral: "'OPEN'", synonyms: ['status', 'remediation_status', 'state'] },
      cleared: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['cleared', 'is_cleared', 'fixed', 'is_fixed', 'remediated', 'resolved'] },
      pr_ready: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['pr_ready', 'is_pr_ready'] },
      age_days: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['age_days', 'open_days', 'age'] },
      iq_report_url: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['iq_report_url', 'report_url', 'sonatype_iq_url'] },
      effort_tier: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['effort_tier', 'complexity_tier'] },
      estimated_dev_hours: { sqlType: 'REAL', defaultLiteral: 'NULL', synonyms: ['estimated_dev_hours', 'dev_hours', 'effort_hours'] },
      quarantined: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['quarantined', 'is_quarantined'] },
      blocker_category: { sqlType: 'TEXT', defaultLiteral: "'NONE'", synonyms: ['blocker_category', 'blocker', 'blocker_reason'] },
      subsumed_by_parent: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['subsumed_by_parent', 'subsumed'] },
      // Optional inline columns for flat single-table partner exports
      value_stream: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['value_stream', 'valuestream', 'value_stream_name'] },
      org_unit: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['org_unit', 'department', 'division'] },
      owner_team: { sqlType: 'TEXT', defaultLiteral: 'NULL', synonyms: ['owner_team', 'team', 'squad'] },
      ecosystem: { sqlType: 'TEXT', defaultLiteral: "'unknown'", synonyms: ['ecosystem', 'language', 'stack'] },
      git_repo_url: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['git_repo_url', 'repo_url', 'github_url'] },
      build_verified: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['build_verified', 'build_passed'] }
    }
  },
  runs: {
    required: ['run_id', 'snapshot_date'],
    columns: {
      run_id: { sqlType: 'TEXT', defaultLiteral: "''", synonyms: ['run_id', 'id', 'execution_id'] },
      snapshot_date: { sqlType: 'TEXT', defaultLiteral: "'1970-01-01'", synonyms: ['snapshot_date', 'run_date', 'date'] },
      task_type: { sqlType: 'TEXT', defaultLiteral: "'foss-remediation'", synonyms: ['task_type', 'task'] },
      status: { sqlType: 'TEXT', defaultLiteral: "'COMPLETED'", synonyms: ['status', 'state'] },
      total_apps: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['total_apps', 'apps_scanned'] },
      catalog_total_apps: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['catalog_total_apps', 'total_apps'] },
      build_verified_apps: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['build_verified_apps'] },
      duration_ms: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['duration_ms'] },
      peak_concurrency: { sqlType: 'INTEGER', defaultLiteral: '1', synonyms: ['peak_concurrency'] },
      llm_tokens_total: { sqlType: 'INTEGER', defaultLiteral: '0', synonyms: ['llm_tokens_total', 'total_tokens'] },
      estimated_cost_usd: { sqlType: 'REAL', defaultLiteral: '0', synonyms: ['estimated_cost_usd', 'cost_usd'] }
    }
  }
});

const IN_MEMORY_PLAN_CACHE = new Map();

function quoteIdent(ident) {
  if (!SAFE_IDENT_RE.test(String(ident || ''))) {
    throw new Error(`Unsafe SQL identifier blocked by policy fence: ${ident}`);
  }
  return `"${ident}"`;
}

function normalizeColName(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_');
}

/**
 * Introspects any SQLite database using `sqlite_master` and `PRAGMA table_info` (0 row data read!).
 */
export function introspectSqliteSchema(db) {
  const masterRows = db
    .prepare(
      `SELECT type, name, sql FROM sqlite_master
       WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'
       ORDER BY type, name`
    )
    .all();

  const tables = {};
  const views = {};
  const ddlSummary = [];

  for (const row of masterRows) {
    if (row.type === 'view') {
      views[row.name] = { name: row.name, sql: row.sql || '' };
      continue;
    }
    if (!SAFE_IDENT_RE.test(row.name)) continue;
    const cols = db.prepare(`PRAGMA table_info(${quoteIdent(row.name)})`).all();
    tables[row.name] = {
      name: row.name,
      sql: row.sql || '',
      columns: cols.map((c) => ({
        name: c.name,
        type: String(c.type || 'TEXT').toUpperCase(),
        notnull: Boolean(c.notnull),
        dfltValue: c.dflt_value ?? null,
        pk: Boolean(c.pk)
      })),
      columnSet: new Set(cols.map((c) => c.name)),
      lowerColMap: new Map(cols.map((c) => [c.name.toLowerCase(), c.name]))
    };
    ddlSummary.push({
      table: row.name,
      columns: cols.map((c) => `${c.name}:${String(c.type || 'TEXT').toUpperCase()}`)
    });
  }

  const tableNames = Object.keys(tables).sort();
  const fingerprintRaw = JSON.stringify(
    tableNames.map((t) => [t, tables[t].columns.map((c) => `${c.name}:${c.type}`)])
  );
  const schemaFingerprintSha256 = crypto.createHash('sha256').update(fingerprintRaw).digest('hex');

  const hasApplications = Boolean(tables.applications);
  const hasFindings = Boolean(tables.findings);
  const hasAppSnapshots = Boolean(tables.app_snapshots);

  let topology = 'EMPTY_OR_UNKNOWN';
  if (hasApplications && (hasFindings || hasAppSnapshots)) {
    topology = 'CANONICAL_LEDGER';
  } else {
    const dataTables = tableNames.filter((t) => !/^(schema_reconciliation_cache|sqlite_|migrations|alembic)/i.test(t));
    if (dataTables.length === 1) {
      topology = 'FOREIGN_FLAT_SINGLE_TABLE';
    } else if (dataTables.length >= 2) {
      topology = 'FOREIGN_NORMALIZED';
    }
  }

  // Detect canonical missing columns when topology is CANONICAL_LEDGER
  const missingCanonicalColumns = [];
  if (topology === 'CANONICAL_LEDGER') {
    for (const [tbl, spec] of Object.entries(CANONICAL_LEDGER_SCHEMA)) {
      if (!tables[tbl]) continue;
      for (const col of Object.keys(spec.columns)) {
        // Inline flat-table helper fields on findings are not required on canonical findings
        if (tbl === 'findings' && ['value_stream', 'org_unit', 'owner_team', 'ecosystem', 'git_repo_url', 'build_verified'].includes(col)) {
          continue;
        }
        if (!tables[tbl].columnSet.has(col)) {
          missingCanonicalColumns.push({ table: tbl, column: col, sqlType: spec.columns[col].sqlType, defaultLiteral: spec.columns[col].defaultLiteral });
        }
      }
    }
  }

  return {
    topology,
    schemaFingerprintSha256,
    tableNames,
    tables,
    views,
    ddlSummary,
    missingCanonicalColumns,
    isFullyCanonical: topology === 'CANONICAL_LEDGER' && missingCanonicalColumns.length === 0
  };
}

/**
 * Tier 0 (0 tokens): Repairs missing optional columns on a WRITABLE canonical `foss-ledger.sqlite`
 * via idempotent additive `ALTER TABLE ADD COLUMN`. NEVER touches foreign/partner DBs!
 */
export function repairCanonicalSchemaDriftSync(db, introspection = null) {
  const info = introspection || introspectSqliteSchema(db);
  if (info.topology !== 'CANONICAL_LEDGER') {
    return { repaired: false, reason: `Skipped DDL migration: topology is ${info.topology} (not canonical ledger)`, addedColumns: [] };
  }
  const addedColumns = [];
  for (const miss of info.missingCanonicalColumns) {
    if (!SAFE_IDENT_RE.test(miss.table) || !SAFE_IDENT_RE.test(miss.column)) continue;
    const defClause = miss.defaultLiteral && miss.defaultLiteral !== 'NULL' ? ` DEFAULT ${miss.defaultLiteral}` : '';
    try {
      db.exec(`ALTER TABLE ${quoteIdent(miss.table)} ADD COLUMN ${quoteIdent(miss.column)} ${miss.sqlType}${defClause}`);
      addedColumns.push(`${miss.table}.${miss.column}`);
    } catch (err) {
      if (!/duplicate column/i.test(String(err?.message || ''))) {
        return { repaired: false, reason: `Read-only or locked DB prevented migration: ${err.message}`, addedColumns };
      }
    }
  }
  return {
    repaired: addedColumns.length > 0,
    addedColumns,
    reason: addedColumns.length > 0 ? `Added ${addedColumns.length} missing canonical column(s) deterministically.` : 'No canonical column drift detected.'
  };
}

function pickBestForeignTable(tables, tableNames, role) {
  const candidates = tableNames.filter((t) => !/^(schema_reconciliation_cache|sqlite_|migrations|alembic)/i.test(t));
  if (candidates.length === 0) return null;
  if (candidates.length === 1) return candidates[0];

  const rolePatterns = {
    findings: /(finding|vuln|cve|issue|alert|security|scan_result)/i,
    applications: /(application|app|repo|project|service|asset|component_owner)/i,
    app_snapshots: /(snapshot|scan_run|app_scan|summary|status)/i,
    runs: /(^runs?$|scan_run|batch|execution|job)/i
  };

  const re = rolePatterns[role];
  const exact = candidates.find((t) => t.toLowerCase() === role);
  if (exact) return exact;
  const matched = candidates.find((t) => re && re.test(t));
  if (matched) return matched;

  // Score by synonym column overlap
  const specCols = CANONICAL_LEDGER_SCHEMA[role]?.columns || {};
  let best = null;
  let bestScore = 0;
  for (const t of candidates) {
    let score = 0;
    for (const colDef of Object.values(specCols)) {
      for (const syn of colDef.synonyms || []) {
        if (tables[t].lowerColMap.has(syn.toLowerCase())) {
          score += 1;
          break;
        }
      }
    }
    if (score > bestScore) {
      bestScore = score;
      best = t;
    }
  }
  return bestScore >= 2 ? best : null;
}

/**
 * Tier 0 (0 tokens): Deterministically maps canonical tables/columns (or foreign synonyms)
 * onto the inspected schema without touching DB rows or issuing DDL.
 */
export function buildDeterministicReconciliationPlan(introspection) {
  const { topology, tables, tableNames } = introspection;
  const tableMappings = {};
  const columnMappings = [];
  const unmappedRequiredFields = [];
  const unmappedOptionalFields = [];

  const targetTables =
    topology === 'FOREIGN_FLAT_SINGLE_TABLE'
      ? ['findings']
      : ['applications', 'app_snapshots', 'findings', 'runs'].filter(
          (ct) => Boolean(tables[ct]) || Boolean(pickBestForeignTable(tables, tableNames, ct))
        );

  for (const canonicalTable of targetTables) {
    const srcTable = tables[canonicalTable] ? canonicalTable : pickBestForeignTable(tables, tableNames, canonicalTable);
    if (!srcTable) continue;
    tableMappings[canonicalTable] = srcTable;
    const srcMeta = tables[srcTable];
    const schemaDef = CANONICAL_LEDGER_SCHEMA[canonicalTable];

    for (const [canonicalCol, colDef] of Object.entries(schemaDef.columns)) {
      if (
        topology === 'CANONICAL_LEDGER' &&
        canonicalTable === 'findings' &&
        ['value_stream', 'org_unit', 'owner_team', 'ecosystem', 'git_repo_url', 'build_verified'].includes(canonicalCol)
      ) {
        continue;
      }

      let matchedSrcCol = null;
      if (srcMeta.columnSet.has(canonicalCol)) {
        matchedSrcCol = canonicalCol;
      } else {
        for (const syn of colDef.synonyms || []) {
          const hit = srcMeta.lowerColMap.get(syn.toLowerCase());
          if (hit) {
            matchedSrcCol = hit;
            break;
          }
          // Also check normalized token match (e.g. `CVE-ID` -> `cve_id`)
          for (const colObj of srcMeta.columns) {
            if (normalizeColName(colObj.name) === normalizeColName(syn)) {
              matchedSrcCol = colObj.name;
              break;
            }
          }
          if (matchedSrcCol) break;
        }
      }

      if (matchedSrcCol) {
        const transform =
          canonicalCol === 'cleared' || canonicalCol === 'kev' || canonicalCol === 'pr_ready' || canonicalCol === 'build_verified'
            ? 'BOOL_INT'
            : canonicalCol === 'severity'
              ? 'UPPER'
              : 'IDENTITY';
        columnMappings.push({
          canonicalTable,
          canonicalColumn: canonicalCol,
          sourceTable: srcTable,
          sourceColumn: matchedSrcCol,
          transform
        });
      } else {
        const isReq = (schemaDef.required || []).includes(canonicalCol);
        if (isReq) {
          unmappedRequiredFields.push({ canonicalTable, canonicalColumn: canonicalCol });
        } else {
          unmappedOptionalFields.push({ canonicalTable, canonicalColumn: canonicalCol, defaultLiteral: colDef.defaultLiteral });
        }
      }
    }
  }

  const effectiveTopology =
    topology === 'CANONICAL_LEDGER'
      ? 'CANONICAL_LEDGER'
      : topology === 'FOREIGN_FLAT_SINGLE_TABLE' || (!tableMappings.applications && !tableMappings.app_snapshots && tableMappings.findings)
        ? 'FLAT_SINGLE_TABLE'
        : 'FOREIGN_NORMALIZED';

  // Detect whether important foreign columns remain unmapped (signal to wake Tier 1->2 LLM reasoning!)
  const hasMappedFindings = Boolean(tableMappings.findings);
  const coreForeignGaps = unmappedRequiredFields.filter(
    (g) => g.canonicalTable === 'findings' || (effectiveTopology !== 'FLAT_SINGLE_TABLE' && g.canonicalTable === 'applications')
  );
  // Also check if a foreign findings table has zero mapping for `severity` or `cleared` while having unrecognized columns
  const mappedFindingCols = new Set(
    columnMappings.filter((m) => m.canonicalTable === 'findings').map((m) => m.canonicalColumn)
  );
  const srcFindingCols = tableMappings.findings ? tables[tableMappings.findings]?.columns || [] : [];
  const usedSrcCols = new Set(columnMappings.filter((m) => m.sourceTable === tableMappings.findings).map((m) => m.sourceColumn));
  const unusedSrcCols = srcFindingCols.map((c) => c.name).filter((n) => !usedSrcCols.has(n));
  const missingImportantSemantics =
    effectiveTopology !== 'CANONICAL_LEDGER' &&
    hasMappedFindings &&
    unusedSrcCols.length > 0 &&
    (!mappedFindingCols.has('finding_id') ||
      !mappedFindingCols.has('application_id') ||
      !mappedFindingCols.has('severity') ||
      !mappedFindingCols.has('cleared'));

  const needsLlmReasoning =
    effectiveTopology !== 'CANONICAL_LEDGER' &&
    (coreForeignGaps.length > 0 || missingImportantSemantics || (!hasMappedFindings && tableNames.length > 0));

  return {
    plan: {
      schemaVersion: '1.0',
      topology: effectiveTopology,
      tableMappings,
      columnMappings
    },
    unmappedRequiredFields: coreForeignGaps,
    unmappedOptionalFields,
    unusedSourceColumns: unusedSrcCols,
    needsLlmReasoning
  };
}

/**
 * Builds a 3-zone KV-cache-friendly, ZERO-PII / ZERO-ROW-DATA Schema Reconciliation Packet
 * for Tier 1 -> Tier 2 bounded LLM reasoning whenever unknown columns or runtime schema errors occur.
 */
export function buildSchemaReconciliationPacket({
  introspection,
  deterministicAttempt = null,
  failingSqlError = null,
  passNumber = 1,
  priorPolicyFenceRejected = false,
  priorViolations = []
} = {}) {
  const staticPrefix = [
    '[SQLITE SCHEMA RECONCILIATION PACKET — STATIC PREFIX]',
    'Role: Read-Only SQLite Schema Mapping Specialist.',
    'Privacy & Security Contract: You receive ONLY DDL / PRAGMA table_info metadata (ZERO row data).',
    'You MUST return strictly JSON describing read-only column projections (NEVER raw SQL, NEVER DDL/DML).',
    `Allowed transforms: ${ALLOWED_TRANSFORMS.join(', ')}.`,
    'Value Stream Rule: ONLY map `value_stream` if an explicit value-stream column exists in the schema; NEVER guess or map unrelated columns to `value_stream`.',
    'Output JSON Contract: { "topology": "CANONICAL_LEDGER|FOREIGN_NORMALIZED|FLAT_SINGLE_TABLE", "tableMappings": { "<canonicalTable>": "<existingSourceTable>" }, "columnMappings": [{ "canonicalTable": "...", "canonicalColumn": "...", "sourceTable": "...", "sourceColumn": "...", "transform": "IDENTITY|UPPER|LOWER|TRIM|CAST_INT|CAST_REAL|CAST_TEXT|BOOL_INT|COALESCE_DEFAULT" }], "rationale": "..." }'
  ].join('\n');

  const sharedCanonicalContract = [
    '--- CANONICAL TARGET SCHEMA CONTRACT ---',
    ...Object.entries(CANONICAL_LEDGER_SCHEMA).map(
      ([tbl, def]) => `  ${tbl}: required=[${def.required.join(', ')}] optional=[${Object.keys(def.columns).filter((c) => !def.required.includes(c)).join(', ')}]`
    )
  ].join('\n');

  const volatileSchemaContext = [
    '--- LIVE SQLITE METADATA (DDL ONLY — ZERO DATA ROWS) ---',
    `Detected Topology: ${introspection?.topology || 'UNKNOWN'} | Fingerprint: ${String(introspection?.schemaFingerprintSha256 || '').slice(0, 16)}`,
    ...(failingSqlError ? [`Failing SQLite Error: ${String(failingSqlError).slice(0, 300)}`] : []),
    ...(priorViolations.length > 0 ? [`Prior Policy Fence Violations (MUST FIX): ${priorViolations.join(' ; ')}`] : []),
    'Source Tables & Columns:',
    ...(introspection?.ddlSummary || []).map((t) => `  - ${t.table}(${t.columns.join(', ')})`),
    ...(deterministicAttempt?.unmappedRequiredFields?.length
      ? [`Unmapped Required Canonical Fields: ${deterministicAttempt.unmappedRequiredFields.map((u) => `${u.canonicalTable}.${u.canonicalColumn}`).join(', ')}`]
      : []),
    ...(deterministicAttempt?.unusedSourceColumns?.length
      ? [`Unused Source Columns Available: ${deterministicAttempt.unusedSourceColumns.join(', ')}`]
      : [])
  ].join('\n');

  const compactPromptDigest = [staticPrefix, sharedCanonicalContract, volatileSchemaContext].join('\n\n');
  const modelRouting = selectModelForTask({
    component: 'schema_reconciliation',
    passNumber,
    priorAttemptsFailed: passNumber > 1 ? passNumber - 1 : 0,
    priorPolicyFenceRejected
  });

  return {
    schemaVersion: '1.0',
    schemaFingerprintSha256: introspection?.schemaFingerprintSha256 || null,
    topology: introspection?.topology || 'UNKNOWN',
    ddlSummary: introspection?.ddlSummary || [],
    failingSqlError: failingSqlError ? String(failingSqlError).slice(0, 300) : null,
    unmappedRequiredFields: deterministicAttempt?.unmappedRequiredFields || [],
    unusedSourceColumns: deterministicAttempt?.unusedSourceColumns || [],
    modelRouting,
    staticPrefixHash: crypto.createHash('sha256').update(staticPrefix).digest('hex').slice(0, 16),
    estimatedTokens: estimateTokensFromText(compactPromptDigest),
    compactPromptDigest
  };
}

/**
 * Deterministic SQL Safety Policy Fence validating any LLM-proposed or externally supplied
 * schema reconciliation plan BEFORE compiling SQL:
 *   1. Blocks any raw SQL / DDL / DML (`additiveColumns`, `sql`, `DROP`, `DELETE`, `ATTACH`, `;`).
 *   2. Verifies every `sourceTable` and `sourceColumn` exists VERBATIM in `PRAGMA table_info`.
 *   3. Verifies every `canonicalTable` and `canonicalColumn` belongs to `CANONICAL_LEDGER_SCHEMA`.
 *   4. Restricts `transform` strictly to `ALLOWED_TRANSFORMS`.
 */
export function validateSchemaReconciliationPlan(plan, introspection) {
  const violations = [];
  if (!plan || typeof plan !== 'object') {
    return { valid: false, violations: ['Plan must be a JSON object.'] };
  }

  // Block any DDL / raw SQL properties outright!
  for (const forbiddenKey of ['sql', 'rawSql', 'ddl', 'migrationSql', 'additiveColumns', 'statements', 'exec']) {
    if (plan[forbiddenKey] !== undefined) {
      violations.push(`Policy Fence: forbidden DDL/raw-SQL field "${forbiddenKey}" rejected — LLM plans must be strictly read-only projections.`);
    }
  }
  const serialized = JSON.stringify(plan);
  if (FORBIDDEN_SQL_RE.test(serialized)) {
    violations.push('Policy Fence: forbidden SQL keyword or multi-statement delimiter detected in plan.');
  }

  const allowedTopologies = new Set(['CANONICAL_LEDGER', 'FOREIGN_NORMALIZED', 'FLAT_SINGLE_TABLE']);
  const topology = String(plan.topology || 'FLAT_SINGLE_TABLE');
  if (!allowedTopologies.has(topology)) {
    violations.push(`Invalid topology "${topology}". Must be one of: ${Array.from(allowedTopologies).join(', ')}.`);
  }

  const tableMappings = plan.tableMappings && typeof plan.tableMappings === 'object' ? plan.tableMappings : {};
  for (const [cTbl, sTbl] of Object.entries(tableMappings)) {
    if (!CANONICAL_LEDGER_SCHEMA[cTbl]) {
      violations.push(`Unknown canonicalTable "${cTbl}" in tableMappings.`);
      continue;
    }
    if (!SAFE_IDENT_RE.test(String(sTbl || '')) || !introspection.tables[sTbl]) {
      violations.push(`Hallucinated or unsafe sourceTable "${sTbl}" not found in sqlite_master.`);
    }
  }

  const colMappings = Array.isArray(plan.columnMappings) ? plan.columnMappings : [];
  for (const m of colMappings) {
    if (!m || typeof m !== 'object') {
      violations.push('Each columnMapping entry must be an object.');
      continue;
    }
    const { canonicalTable, canonicalColumn, sourceTable, sourceColumn, transform = 'IDENTITY' } = m;
    if (!CANONICAL_LEDGER_SCHEMA[canonicalTable]) {
      violations.push(`Unknown canonicalTable "${canonicalTable}".`);
      continue;
    }
    if (!CANONICAL_LEDGER_SCHEMA[canonicalTable].columns[canonicalColumn]) {
      violations.push(`Unknown canonicalColumn "${canonicalTable}.${canonicalColumn}".`);
      continue;
    }
    if (!SAFE_IDENT_RE.test(String(sourceTable || '')) || !introspection.tables[sourceTable]) {
      violations.push(`Hallucinated sourceTable "${sourceTable}" not present in PRAGMA table_info.`);
      continue;
    }
    if (!SAFE_IDENT_RE.test(String(sourceColumn || '')) || !introspection.tables[sourceTable].columnSet.has(sourceColumn)) {
      violations.push(`Hallucinated sourceColumn "${sourceTable}.${sourceColumn}" not present verbatim in PRAGMA table_info.`);
      continue;
    }
    if (!ALLOWED_TRANSFORM_SET.has(String(transform))) {
      violations.push(`Disallowed transform "${transform}" on ${canonicalTable}.${canonicalColumn}.`);
    }
  }

  if (Object.keys(tableMappings).length === 0 && colMappings.length === 0) {
    violations.push('Plan contains zero tableMappings and zero columnMappings.');
  }

  return {
    valid: violations.length === 0,
    violations,
    sanitizedPlan:
      violations.length === 0
        ? {
            schemaVersion: '1.0',
            topology,
            tableMappings: { ...tableMappings },
            columnMappings: colMappings.map((m) => ({
              canonicalTable: m.canonicalTable,
              canonicalColumn: m.canonicalColumn,
              sourceTable: m.sourceTable,
              sourceColumn: m.sourceColumn,
              transform: m.transform || 'IDENTITY'
            }))
          }
        : null
  };
}

function buildSafeTransformExpr(quotedSrcCol, transform, defaultLiteral = 'NULL') {
  switch (transform) {
    case 'UPPER':
      return `UPPER(COALESCE(CAST(${quotedSrcCol} AS TEXT), ${defaultLiteral}))`;
    case 'LOWER':
      return `LOWER(COALESCE(CAST(${quotedSrcCol} AS TEXT), ${defaultLiteral}))`;
    case 'TRIM':
      return `TRIM(COALESCE(CAST(${quotedSrcCol} AS TEXT), ${defaultLiteral}))`;
    case 'CAST_INT':
      return `CAST(COALESCE(${quotedSrcCol}, ${defaultLiteral}) AS INTEGER)`;
    case 'CAST_REAL':
      return `CAST(COALESCE(${quotedSrcCol}, ${defaultLiteral}) AS REAL)`;
    case 'CAST_TEXT':
      return `CAST(COALESCE(${quotedSrcCol}, ${defaultLiteral}) AS TEXT)`;
    case 'BOOL_INT':
      return `CASE WHEN LOWER(TRIM(COALESCE(CAST(${quotedSrcCol} AS TEXT), '0'))) IN ('1', 'true', 'yes', 'y', 'fixed', 'cleared', 'resolved', 'pass', 'passed') THEN 1 ELSE 0 END`;
    case 'COALESCE_DEFAULT':
      return `COALESCE(${quotedSrcCol}, ${defaultLiteral})`;
    case 'IDENTITY':
    default:
      return quotedSrcCol;
  }
}

/**
 * Compiles a strictly parameterized, injection-proof read-only `SELECT` SQL query
 * projecting a source table onto a canonical ledger entity (`applications`, `app_snapshots`, `findings`, `runs`).
 */
export function compileReconciledSelectSql(plan, canonicalTable, { limit = null } = {}) {
  const schemaDef = CANONICAL_LEDGER_SCHEMA[canonicalTable];
  if (!schemaDef) throw new Error(`Unknown canonical table: ${canonicalTable}`);
  const srcTable = plan?.tableMappings?.[canonicalTable];
  if (!srcTable) return null;

  const colMap = new Map();
  for (const m of plan.columnMappings || []) {
    if (m.canonicalTable === canonicalTable && m.sourceTable === srcTable) {
      colMap.set(m.canonicalColumn, m);
    }
  }

  const selectCols = [];
  for (const [canonicalCol, colDef] of Object.entries(schemaDef.columns)) {
    const mapped = colMap.get(canonicalCol);
    if (mapped) {
      const expr = buildSafeTransformExpr(quoteIdent(mapped.sourceColumn), mapped.transform, colDef.defaultLiteral);
      selectCols.push(`${expr} AS ${quoteIdent(canonicalCol)}`);
    } else {
      selectCols.push(`${colDef.defaultLiteral} AS ${quoteIdent(canonicalCol)}`);
    }
  }

  const limitClause = Number.isFinite(Number(limit)) && Number(limit) > 0 ? ` LIMIT ${Math.floor(Number(limit))}` : '';
  return `SELECT ${selectCols.join(', ')} FROM ${quoteIdent(srcTable)}${limitClause}`;
}

function getTmpCacheFilePath(fingerprint) {
  return path.join(os.tmpdir(), 'foss-schema-cache', `${fingerprint}.json`);
}

function loadCachedSchemaPlan(db, dbPath, fingerprint) {
  if (IN_MEMORY_PLAN_CACHE.has(fingerprint)) {
    return { ...IN_MEMORY_PLAN_CACHE.get(fingerprint), cacheLayer: 'MEMORY' };
  }
  // Layer 1: SQLite schema_reconciliation_cache table (if present)
  try {
    const hasTbl = db
      .prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='schema_reconciliation_cache'`)
      .get();
    if (hasTbl) {
      const row = db
        .prepare(`SELECT plan_json, strategy, reconciled_at FROM schema_reconciliation_cache WHERE fingerprint = ? AND verified = 1`)
        .get(fingerprint);
      if (row?.plan_json) {
        const parsed = { plan: JSON.parse(row.plan_json), strategy: row.strategy, reconciledAt: row.reconciled_at };
        IN_MEMORY_PLAN_CACHE.set(fingerprint, parsed);
        return { ...parsed, cacheLayer: 'SQLITE_TABLE' };
      }
    }
  } catch {
    // ignore
  }
  // Layer 2: Sidecar `<dbPath>.schema-map.json`
  if (dbPath && dbPath !== ':memory:') {
    const sidecar = `${dbPath}.schema-map.json`;
    try {
      if (fs.existsSync(sidecar)) {
        const obj = JSON.parse(fs.readFileSync(sidecar, 'utf8'));
        if (obj?.fingerprint === fingerprint && obj?.plan) {
          IN_MEMORY_PLAN_CACHE.set(fingerprint, obj);
          return { ...obj, cacheLayer: 'SIDECAR_FILE' };
        }
      }
    } catch {
      // ignore
    }
  }
  // Layer 3: OS temp dir fallback (works even when DB AND mount dir are strictly read-only!)
  const tmpFile = getTmpCacheFilePath(fingerprint);
  try {
    if (fs.existsSync(tmpFile)) {
      const obj = JSON.parse(fs.readFileSync(tmpFile, 'utf8'));
      if (obj?.fingerprint === fingerprint && obj?.plan) {
        IN_MEMORY_PLAN_CACHE.set(fingerprint, obj);
        return { ...obj, cacheLayer: 'TMP_CACHE' };
      }
    }
  } catch {
    // ignore
  }
  return null;
}

function saveCachedSchemaPlan(db, dbPath, fingerprint, { plan, strategy, isWritableCanonical = false }) {
  const payload = {
    fingerprint,
    plan,
    strategy,
    reconciledAt: new Date().toISOString()
  };
  IN_MEMORY_PLAN_CACHE.set(fingerprint, payload);

  // Layer 1: SQLite table ONLY when writable canonical ledger!
  if (isWritableCanonical) {
    try {
      db.exec(`
        CREATE TABLE IF NOT EXISTS schema_reconciliation_cache (
          fingerprint TEXT PRIMARY KEY,
          plan_json TEXT NOT NULL,
          strategy TEXT NOT NULL,
          reconciled_at TEXT NOT NULL,
          verified INTEGER NOT NULL DEFAULT 1
        )
      `);
      db.prepare(
        `INSERT INTO schema_reconciliation_cache (fingerprint, plan_json, strategy, reconciled_at, verified)
         VALUES (?, ?, ?, ?, 1)
         ON CONFLICT(fingerprint) DO UPDATE SET plan_json = excluded.plan_json, strategy = excluded.strategy, reconciled_at = excluded.reconciled_at, verified = 1`
      ).run(fingerprint, JSON.stringify(plan), strategy, payload.reconciledAt);
      return 'SQLITE_TABLE';
    } catch {
      // fall through
    }
  }

  // Layer 2: Sidecar next to DB file (if parent directory is writable)
  if (dbPath && dbPath !== ':memory:') {
    try {
      const sidecar = `${dbPath}.schema-map.json`;
      fs.writeFileSync(sidecar, JSON.stringify(payload, null, 2) + '\n', 'utf8');
      return 'SIDECAR_FILE';
    } catch {
      // Read-only mounted directory -> fall through cleanly to OS temp cache!
    }
  }

  // Layer 3: OS temp dir fallback (never throws EROFS/EACCES!)
  try {
    const tmpFile = getTmpCacheFilePath(fingerprint);
    fs.mkdirSync(path.dirname(tmpFile), { recursive: true });
    fs.writeFileSync(tmpFile, JSON.stringify(payload, null, 2) + '\n', 'utf8');
    return 'TMP_CACHE';
  } catch {
    return 'MEMORY';
  }
}

function dryRunPlanWithExplain(db, plan) {
  const verifiedTables = [];
  for (const canonicalTable of Object.keys(plan.tableMappings || {})) {
    const sql = compileReconciledSelectSql(plan, canonicalTable, { limit: 1 });
    if (!sql) continue;
    db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all();
    verifiedTables.push(canonicalTable);
  }
  return verifiedTables;
}

/**
 * Full 2-Tier Self-Healing SQLite Schema Reconciler:
 *   Tier 0 (0 tokens): Canonical introspection -> optional writable additive repair -> cache check -> synonym mapping
 *   Tier 1->2 (Bounded LLM): Escalate ONLY on unmapped custom columns or runtime `no such column` errors,
 *     enforcing strict read-only Policy Fence + `EXPLAIN QUERY PLAN` + 3-tier fingerprint caching!
 */
export async function reconcileSqliteSchema(
  db,
  {
    dbPath = null,
    readonly = true,
    explicitPlan = null,
    failingSqlError = null,
    schemaReasonerCallback = null,
    maxLlmRetries = 2,
    useCache = true
  } = {}
) {
  let introspection = introspectSqliteSchema(db);
  const warnings = [];
  let addedColumns = [];

  // 1. Canonical DB & already clean -> 0ms / 0-token fast path!
  if (introspection.isFullyCanonical && !failingSqlError && !explicitPlan) {
    const det = buildDeterministicReconciliationPlan(introspection);
    return {
      reconciled: true,
      strategy: 'CANONICAL',
      topology: 'CANONICAL_LEDGER',
      schemaFingerprintSha256: introspection.schemaFingerprintSha256,
      plan: det.plan,
      llmInvocations: 0,
      tokensUsed: 0,
      addedColumns: [],
      warnings: [],
      packet: null,
      cacheLayer: null
    };
  }

  // 2. Canonical DB with missing columns -> Tier 0 additive migration when opened WRITABLE!
  if (introspection.topology === 'CANONICAL_LEDGER' && !readonly && introspection.missingCanonicalColumns.length > 0) {
    const mig = repairCanonicalSchemaDriftSync(db, introspection);
    addedColumns = mig.addedColumns || [];
    introspection = introspectSqliteSchema(db);
    if (introspection.isFullyCanonical && !failingSqlError) {
      const det = buildDeterministicReconciliationPlan(introspection);
      return {
        reconciled: true,
        strategy: 'TIER0_AUTO_MIGRATED',
        topology: 'CANONICAL_LEDGER',
        schemaFingerprintSha256: introspection.schemaFingerprintSha256,
        plan: det.plan,
        llmInvocations: 0,
        tokensUsed: 0,
        addedColumns,
        warnings: [],
        packet: null,
        cacheLayer: null
      };
    }
  }

  // 3. Explicit external/pre-generated plan (e.g. from `--schema-map` or MCP `apply-schema-reconciliation`)
  if (explicitPlan) {
    const fence = validateSchemaReconciliationPlan(explicitPlan, introspection);
    if (!fence.valid) {
      return {
        reconciled: false,
        strategy: 'EXPLICIT_PLAN_REJECTED',
        topology: introspection.topology,
        schemaFingerprintSha256: introspection.schemaFingerprintSha256,
        plan: null,
        llmInvocations: 0,
        tokensUsed: 0,
        violations: fence.violations,
        warnings: fence.violations,
        packet: null
      };
    }
    dryRunPlanWithExplain(db, fence.sanitizedPlan);
    const cacheLayer = saveCachedSchemaPlan(db, dbPath, introspection.schemaFingerprintSha256, {
      plan: fence.sanitizedPlan,
      strategy: 'EXPLICIT_VERIFIED_PLAN',
      isWritableCanonical: !readonly && introspection.topology === 'CANONICAL_LEDGER'
    });
    return {
      reconciled: true,
      strategy: 'EXPLICIT_VERIFIED_PLAN',
      topology: fence.sanitizedPlan.topology,
      schemaFingerprintSha256: introspection.schemaFingerprintSha256,
      plan: fence.sanitizedPlan,
      llmInvocations: 0,
      tokensUsed: 0,
      addedColumns,
      warnings,
      packet: null,
      cacheLayer
    };
  }

  // 4. Self-hardening fingerprint cache hit (0 LLM tokens!)
  if (useCache) {
    const cached = loadCachedSchemaPlan(db, dbPath, introspection.schemaFingerprintSha256);
    if (cached?.plan) {
      const fence = validateSchemaReconciliationPlan(cached.plan, introspection);
      if (fence.valid) {
        try {
          dryRunPlanWithExplain(db, fence.sanitizedPlan);
          return {
            reconciled: true,
            strategy: `CACHED_${cached.strategy || 'RECONCILED'}`,
            topology: fence.sanitizedPlan.topology,
            schemaFingerprintSha256: introspection.schemaFingerprintSha256,
            plan: fence.sanitizedPlan,
            llmInvocations: 0,
            tokensUsed: 0,
            addedColumns,
            warnings,
            packet: null,
            cacheLayer: cached.cacheLayer
          };
        } catch {
          // Stale cached plan -> fall through and recompute
        }
      }
    }
  }

  // 5. Tier 0 Deterministic Synonym & Alias Mapping (0 LLM tokens!)
  const det = buildDeterministicReconciliationPlan(introspection);
  if (!det.needsLlmReasoning && !failingSqlError) {
    const strategy =
      introspection.topology === 'CANONICAL_LEDGER'
        ? 'TIER0_READONLY_PROJECTION'
        : 'TIER0_ALIAS_MAPPED';
    try {
      dryRunPlanWithExplain(db, det.plan);
      const cacheLayer = saveCachedSchemaPlan(db, dbPath, introspection.schemaFingerprintSha256, {
        plan: det.plan,
        strategy,
        isWritableCanonical: !readonly && introspection.topology === 'CANONICAL_LEDGER'
      });
      if (introspection.missingCanonicalColumns.length > 0) {
        warnings.push(
          `Read-only projection supplied safe defaults for ${introspection.missingCanonicalColumns.length} missing column(s): ${introspection.missingCanonicalColumns.slice(0, 5).map((m) => `${m.table}.${m.column}`).join(', ')}`
        );
      }
      return {
        reconciled: true,
        strategy,
        topology: det.plan.topology,
        schemaFingerprintSha256: introspection.schemaFingerprintSha256,
        plan: det.plan,
        llmInvocations: 0,
        tokensUsed: 0,
        addedColumns,
        warnings,
        packet: null,
        cacheLayer
      };
    } catch (err) {
      failingSqlError = err.message;
    }
  }

  // 6. Tier 1 -> Tier 2 Bounded LLM Schema Reasoning (DDL metadata ONLY — ZERO row data!)
  let llmInvocations = 0;
  let lastViolations = [];
  let lastPacket = null;

  if (typeof schemaReasonerCallback === 'function') {
    for (let attempt = 1; attempt <= Math.max(1, maxLlmRetries); attempt++) {
      lastPacket = buildSchemaReconciliationPacket({
        introspection,
        deterministicAttempt: det,
        failingSqlError,
        passNumber: attempt,
        priorPolicyFenceRejected: lastViolations.length > 0,
        priorViolations: lastViolations
      });
      llmInvocations += 1;
      const proposed = await schemaReasonerCallback(lastPacket);
      const fence = validateSchemaReconciliationPlan(proposed, introspection);
      if (!fence.valid) {
        lastViolations = fence.violations;
        warnings.push(`Attempt #${attempt} blocked by SQL Policy Fence: ${fence.violations.join(' ; ')}`);
        continue;
      }
      try {
        dryRunPlanWithExplain(db, fence.sanitizedPlan);
        const cacheLayer = saveCachedSchemaPlan(db, dbPath, introspection.schemaFingerprintSha256, {
          plan: fence.sanitizedPlan,
          strategy: 'LLM_RECONCILED',
          isWritableCanonical: !readonly && introspection.topology === 'CANONICAL_LEDGER'
        });
        return {
          reconciled: true,
          strategy: 'LLM_RECONCILED',
          topology: fence.sanitizedPlan.topology,
          schemaFingerprintSha256: introspection.schemaFingerprintSha256,
          plan: fence.sanitizedPlan,
          llmInvocations,
          modelRouting: lastPacket.modelRouting,
          tokensUsed: lastPacket.estimatedTokens,
          addedColumns,
          warnings,
          packet: lastPacket,
          cacheLayer
        };
      } catch (err) {
        lastViolations = [`EXPLAIN QUERY PLAN failed: ${err.message}`];
        warnings.push(`Attempt #${attempt} failed dry-run verification: ${err.message}`);
      }
    }
  } else {
    lastPacket = buildSchemaReconciliationPacket({
      introspection,
      deterministicAttempt: det,
      failingSqlError,
      passNumber: 1
    });
  }

  // 7. Safe Typed Fallback Defaults (never crashes the dashboard; exposes ready packet for 2-step MCP!)
  if (lastViolations.length > 0) {
    warnings.push('LLM schema reconciliation failed policy verification; using safe typed fallback projection.');
  } else if (det.needsLlmReasoning) {
    warnings.push('Unmapped foreign schema columns detected; supply schemaReasonerCallback or apply MCP schema-reconcile-packet for exact mapping.');
  }
  return {
    reconciled: Object.keys(det.plan.tableMappings || {}).length > 0,
    strategy: 'FALLBACK_DEFAULTS',
    topology: det.plan.topology,
    schemaFingerprintSha256: introspection.schemaFingerprintSha256,
    plan: det.plan,
    llmInvocations,
    tokensUsed: lastPacket?.estimatedTokens || 0,
    addedColumns,
    warnings,
    packet: lastPacket,
    cacheLayer: null
  };
}

/**
 * Wraps a raw SQL query against `db` so that any runtime `SqliteError: no such column` or
 * `no such table` triggers automatic 2-tier schema reconciliation and retries via the safe
 * projected query cleanly!
 */
export async function executeWithSchemaReconciliation(
  db,
  { rawSql, params = [], canonicalTable = 'findings', dbPath = null, readonly = true, schemaReasonerCallback = null, explicitPlan = null } = {}
) {
  try {
    const rows = db.prepare(rawSql).all(...params);
    return { rows, recovered: false, strategy: 'DIRECT_SQL', schemaHealth: null };
  } catch (err) {
    const msg = String(err?.message || '');
    if (!/no such (?:column|table)/i.test(msg)) {
      throw err;
    }
    const rec = await reconcileSqliteSchema(db, {
      dbPath,
      readonly,
      explicitPlan,
      failingSqlError: msg,
      schemaReasonerCallback
    });
    const projSql = rec.plan ? compileReconciledSelectSql(rec.plan, canonicalTable) : null;
    if (!projSql) {
      throw err;
    }
    const rows = db.prepare(projSql).all();
    return {
      rows,
      recovered: true,
      originalError: msg,
      strategy: rec.strategy,
      schemaHealth: rec
    };
  }
}

/**
 * Reads a complete normalized dataset (`applications`, `appSnapshots`, `findings`, `runs`, `availableDates`)
 * from ANY SQLite database (canonical v1-v11, foreign normalized, or flat single-table partner dump)
 * strictly read-only, synthesizing `applications` and `appSnapshots` via grouped rollups when flat!
 */
export async function readReconciledLedgerSnapshot(
  dbOrPath,
  {
    snapshotDate = null,
    taskType = 'foss-remediation',
    readonly = true,
    explicitPlan = null,
    schemaReasonerCallback = null,
    includeAllHistoricalFindings = false
  } = {}
) {
  let db = dbOrPath;
  let owned = false;
  let dbPath = null;
  if (typeof dbOrPath === 'string') {
    dbPath = path.resolve(dbOrPath);
    db = new DatabaseSync(dbPath, { readOnly: readonly });
    applySotaSqlitePragmas(db, { readonly });
    owned = true;
  }

  try {
    const rec = await reconcileSqliteSchema(db, {
      dbPath,
      readonly,
      explicitPlan,
      schemaReasonerCallback
    });
    const plan = rec.plan;

    const queryTable = (tbl, whereClause = '', params = []) => {
      const sql = plan ? compileReconciledSelectSql(plan, tbl) : null;
      if (!sql) return [];
      try {
        const finalSql = whereClause ? `${sql} WHERE ${whereClause}` : sql;
        return params.length > 0 ? db.prepare(finalSql).all(...params) : db.prepare(finalSql).all();
      } catch {
        return [];
      }
    };

    let applications = queryTable('applications');
    let appSnapshots = queryTable('app_snapshots');
    const runs = queryTable('runs');

    // Filter appSnapshots by taskType ONLY when canonical/present values actually vary
    const hasAppSnapTaskFilter = appSnapshots.some((s) => s.task_type === taskType);
    if (hasAppSnapTaskFilter) {
      appSnapshots = appSnapshots.filter((s) => !s.task_type || s.task_type === taskType);
    }

    // SOTA Predicate Pushdown: on canonical multi-day ledgers, resolve active snapshotDate from
    // `appSnapshots` first and push `WHERE "snapshot_date" = ?` directly to SQLite's covering B-tree
    // index so multi-month ledgers do NOT load 365 days of historical `findings` rows into RAM!
    const snapDateSet = new Set(
      appSnapshots.map((s) => String(s.snapshot_date || '').slice(0, 10)).filter(Boolean)
    );
    const snapAvailableDates = Array.from(snapDateSet).sort();
    const canPushdownFindings =
      !includeAllHistoricalFindings &&
      rec.topology === 'CANONICAL_LEDGER' &&
      snapAvailableDates.length > 0 &&
      plan?.tableMappings?.findings === 'findings';

    let findings = [];
    let resolvedDateFromPushdown = null;
    if (canPushdownFindings) {
      resolvedDateFromPushdown =
        snapshotDate && snapAvailableDates.includes(snapshotDate)
          ? snapshotDate
          : snapAvailableDates[snapAvailableDates.length - 1];
      const pushWhere = hasAppSnapTaskFilter ? `"snapshot_date" = ? AND "task_type" = ?` : `"snapshot_date" = ?`;
      const pushParams = hasAppSnapTaskFilter ? [resolvedDateFromPushdown, taskType] : [resolvedDateFromPushdown];
      findings = queryTable('findings', pushWhere, pushParams);
    } else {
      findings = queryTable('findings');
      const hasTaskFilter = hasAppSnapTaskFilter || findings.some((f) => f.task_type === taskType);
      if (hasTaskFilter) {
        findings = findings.filter((f) => !f.task_type || f.task_type === taskType);
      }
    }

    // Flat single-table synthesis: derive `applications` and `appSnapshots` deterministically via grouping!
    if (rec.topology === 'FLAT_SINGLE_TABLE' || (applications.length === 0 && appSnapshots.length === 0 && findings.length > 0)) {
      const appMap = new Map();
      const snapMap = new Map();
      for (const f of findings) {
        const appId = String(f.application_id || 'unknown-app').trim() || 'unknown-app';
        const snapDt = String(f.snapshot_date || new Date().toISOString().slice(0, 10)).slice(0, 10);
        if (!appMap.has(appId)) {
          appMap.set(appId, {
            application_id: appId,
            app_name: appId,
            git_repo_url: f.git_repo_url || '',
            ecosystem: f.ecosystem || 'unknown',
            org_unit: f.org_unit || null,
            value_stream: f.value_stream || null,
            owner_team: f.owner_team || null,
            latest_iq_report_url: f.iq_report_url || null,
            tier: 2
          });
        }
        const sk = `${snapDt}::${appId}`;
        if (!snapMap.has(sk)) {
          snapMap.set(sk, {
            snapshot_date: snapDt,
            task_type: f.task_type || taskType,
            application_id: appId,
            run_id: `flat-${snapDt}`,
            build_status: f.build_verified ? 'BUILD_PASSED' : 'UNKNOWN',
            build_verified: Number(f.build_verified || 0),
            iq_report_url: f.iq_report_url || null,
            post_iq_report_url: null,
            total_findings: 0,
            cleared_findings: 0,
            open_critical: 0,
            open_high: 0,
            open_medium: 0,
            open_low: 0,
            duration_ms: 0,
            llm_tokens_total: 0,
            estimated_cost_usd: 0,
            cas_hit: 0,
            automation_tier: 'ZERO_TOKEN_COMPUTATIONAL'
          });
        }
        const snap = snapMap.get(sk);
        snap.total_findings += 1;
        if (Number(f.cleared)) {
          snap.cleared_findings += 1;
        } else {
          const sev = String(f.severity || 'UNKNOWN').toUpperCase();
          if (sev === 'CRITICAL') snap.open_critical += 1;
          else if (sev === 'HIGH') snap.open_high += 1;
          else if (sev === 'MEDIUM') snap.open_medium += 1;
          else if (sev === 'LOW') snap.open_low += 1;
        }
      }
      applications = Array.from(appMap.values());
      appSnapshots = Array.from(snapMap.values());
    }

    const dateSet = new Set([
      ...appSnapshots.map((s) => String(s.snapshot_date || '').slice(0, 10)).filter(Boolean),
      ...findings.map((f) => String(f.snapshot_date || '').slice(0, 10)).filter(Boolean)
    ]);
    const availableDates = Array.from(dateSet).sort();
    const resolvedDate =
      resolvedDateFromPushdown ||
      (snapshotDate && availableDates.includes(snapshotDate)
        ? snapshotDate
        : availableDates[availableDates.length - 1] || new Date().toISOString().slice(0, 10));

    return {
      snapshotDate: resolvedDate,
      availableDates,
      applications,
      allAppSnapshots: appSnapshots,
      appSnapshots: appSnapshots.filter((s) => String(s.snapshot_date || '').slice(0, 10) === resolvedDate),
      allFindings: findings,
      findings: findings.filter((f) => String(f.snapshot_date || '').slice(0, 10) === resolvedDate),
      runs,
      schemaHealth: {
        reconciled: rec.reconciled,
        strategy: rec.strategy,
        topology: rec.topology,
        schemaFingerprintSha256: rec.schemaFingerprintSha256,
        llmInvocations: rec.llmInvocations,
        tokensUsed: rec.tokensUsed || 0,
        addedColumns: rec.addedColumns || [],
        cacheLayer: rec.cacheLayer || null,
        warnings: rec.warnings || [],
        packet: rec.packet || null
      }
    };
  } finally {
    if (owned && db) {
      try {
        db.close();
      } catch {
        // ignore
      }
    }
  }
}
