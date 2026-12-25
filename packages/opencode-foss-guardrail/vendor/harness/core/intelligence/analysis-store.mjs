import crypto from 'node:crypto';
import { createPreparedStatementCache } from '../../lib/sqlite-optimizer.mjs';
import { upsertCurrentEdge, upsertGraphNode } from './cyber-ontology.mjs';

const _analysisStmtCaches = new WeakMap();
function getAnalysisStmtCache(db) {
  let cache = _analysisStmtCaches.get(db);
  if (!cache) {
    cache = createPreparedStatementCache(db, { maxEntries: 96 });
    _analysisStmtCaches.set(db, cache);
  }
  return cache;
}

function nowIso() {
  return new Date().toISOString();
}

function sha256Short(text) {
  return crypto.createHash('sha256').update(String(text || '')).digest('hex').slice(0, 16);
}

function runInSavepoint(db, spName, fn) {
  db.exec(`SAVEPOINT ${spName};`);
  try {
    const out = fn();
    db.exec(`RELEASE SAVEPOINT ${spName};`);
    return out;
  } catch (err) {
    try {
      db.exec(`ROLLBACK TO SAVEPOINT ${spName}; RELEASE SAVEPOINT ${spName};`);
    } catch {
      // ignore
    }
    throw err;
  }
}

/**
 * Initializes the v5.0 structured SQLite analysis schema, covering & partial indexes,
 * unified FTS5 index, materialized context snapshot cache, PRAGMA tuning, and
 * 5 pre-aggregated `v_agent_*` / `v_org_library_method_exposure` semantic context views.
 */
export function initStructuredAnalysisSchema(db, { disableMmap = false } = {}) {
  const mmapSize = disableMmap || process.platform === 'win32' ? 0 : 268435456;
  db.exec(`
    PRAGMA temp_store = MEMORY;
    PRAGMA cache_size = -65536;
    PRAGMA mmap_size = ${mmapSize};

    -- 1. Provenance & Reproducibility Metadata Envelope
    CREATE TABLE IF NOT EXISTS analysis_runs (
      analysis_id       TEXT PRIMARY KEY,
      run_id            TEXT NOT NULL,
      snapshot_date     TEXT NOT NULL,
      application_id    TEXT NOT NULL,
      commit_sha        TEXT,
      ecosystem         TEXT NOT NULL DEFAULT 'unknown',
      analyzer_version  TEXT NOT NULL DEFAULT '5.0.0',
      code_graph_sha256 TEXT,
      status            TEXT NOT NULL DEFAULT 'RUNNING',
      started_at        TEXT NOT NULL,
      completed_at      TEXT,
      metadata_json     TEXT NOT NULL DEFAULT '{}'
    );

    -- 2. Structured Library -> Class -> Method -> Parameter Call-Site Inventory
    CREATE TABLE IF NOT EXISTS analysis_call_sites (
      site_id                TEXT PRIMARY KEY,
      analysis_id            TEXT NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
      application_id         TEXT NOT NULL,
      cve_id                 TEXT NOT NULL,
      package_key            TEXT NOT NULL,
      file_path              TEXT NOT NULL,
      enclosing_symbol_fqcn  TEXT NOT NULL,
      enclosing_signature    TEXT,
      library_class          TEXT,
      library_method         TEXT NOT NULL,
      arg_arity              INTEGER NOT NULL DEFAULT 0,
      args_json              TEXT NOT NULL DEFAULT '[]',
      option_keys_json       TEXT NOT NULL DEFAULT '[]',
      option_keys_hash       TEXT NOT NULL DEFAULT 'default',
      return_binding         TEXT,
      caught_exceptions_json TEXT NOT NULL DEFAULT '[]',
      branch_guards_json     TEXT NOT NULL DEFAULT '[]',
      dto_schemas_json       TEXT NOT NULL DEFAULT '[]',
      di_collaborators_json  TEXT NOT NULL DEFAULT '[]',
      entry_endpoints_json   TEXT NOT NULL DEFAULT '[]',
      call_chain_depth       INTEGER NOT NULL DEFAULT 0,
      risk_flags_json        TEXT NOT NULL DEFAULT '[]',
      line_start             INTEGER NOT NULL DEFAULT 1,
      line_end               INTEGER NOT NULL DEFAULT 1,
      snippet_sha256         TEXT
    );

    -- 3. 5-Layer + Layer 3.5 Semantic Reachability Proof Dossiers
    CREATE TABLE IF NOT EXISTS analysis_reachability_dossiers (
      dossier_id                   TEXT PRIMARY KEY,
      analysis_id                  TEXT NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
      application_id               TEXT NOT NULL,
      cve_id                       TEXT NOT NULL,
      package_key                  TEXT NOT NULL,
      verdict_status               TEXT NOT NULL,
      verdict_level                TEXT NOT NULL DEFAULT 'UNKNOWN',
      confidence_score             REAL NOT NULL DEFAULT 0,
      vex_eligible                 INTEGER NOT NULL DEFAULT 0,
      dead_removal_eligible        INTEGER NOT NULL DEFAULT 0,
      graph_resolved               INTEGER NOT NULL DEFAULT 0,
      runtime_confirmed            INTEGER NOT NULL DEFAULT 0,
      layer1_assets_json           TEXT NOT NULL DEFAULT '[]',
      layer2_call_paths_json       TEXT NOT NULL DEFAULT '[]',
      layer3_dynamic_guards_json   TEXT NOT NULL DEFAULT '[]',
      layer4_native_tools_json     TEXT NOT NULL DEFAULT '[]',
      layer5_runtime_trace_json    TEXT NOT NULL DEFAULT '{}',
      layer35_semantic_verdict     TEXT,
      layer35_attack_path_json     TEXT,
      layer35_verbatim_quotes_json TEXT,
      fail_closed_reasons_json     TEXT NOT NULL DEFAULT '[]',
      auto_close_permitted         INTEGER NOT NULL DEFAULT 0
    );

    -- 4. Architectural Blast Radius, FMEA, Track D Breaking API & Track E Nexus-Golden Blueprints
    CREATE TABLE IF NOT EXISTS analysis_impact_blueprints (
      blueprint_id              TEXT PRIMARY KEY,
      analysis_id               TEXT NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
      application_id            TEXT NOT NULL,
      cve_id                    TEXT NOT NULL,
      track                     TEXT NOT NULL,
      structural_blast_score    INTEGER NOT NULL DEFAULT 0,
      blast_risk_tier           TEXT NOT NULL DEFAULT 'LOW',
      direct_callers_count      INTEGER NOT NULL DEFAULT 0,
      transitive_callers_count  INTEGER NOT NULL DEFAULT 0,
      reaching_endpoints_count  INTEGER NOT NULL DEFAULT 0,
      co_consumers_count        INTEGER NOT NULL DEFAULT 0,
      call_paths_json           TEXT NOT NULL DEFAULT '[]',
      fmea_json                 TEXT NOT NULL DEFAULT '[]',
      breaking_api_deltas_json  TEXT NOT NULL DEFAULT '[]',
      protocol_features_json    TEXT NOT NULL DEFAULT '[]',
      golden_replacement_pkg    TEXT,
      golden_replacement_ver    TEXT,
      nexus_verified            INTEGER NOT NULL DEFAULT 0,
      rejected_stale_hints_json TEXT NOT NULL DEFAULT '[]',
      confluence_sop_refs_json  TEXT NOT NULL DEFAULT '[]',
      effort_sizing             TEXT,
      blueprint_status          TEXT NOT NULL DEFAULT 'DRAFT'
    );

    -- 5. Principles-Driven Method/Parameter Test Contracts, GR-010v2 & Mutation Telemetry
    CREATE TABLE IF NOT EXISTS analysis_test_contracts (
      contract_id             TEXT PRIMARY KEY,
      analysis_id             TEXT NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
      application_id          TEXT NOT NULL,
      cve_id                  TEXT NOT NULL,
      site_id                 TEXT REFERENCES analysis_call_sites(site_id) ON DELETE SET NULL,
      principles_applied_json TEXT NOT NULL DEFAULT '[]',
      dimension               TEXT NOT NULL,
      priority                TEXT NOT NULL DEFAULT 'P0',
      target_method_fqcn      TEXT,
      target_library_method   TEXT,
      param_partitions_json   TEXT NOT NULL DEFAULT '[]',
      mock_collaborators_json TEXT NOT NULL DEFAULT '[]',
      forbidden_mocks_json    TEXT NOT NULL DEFAULT '[]',
      verification_oracle     TEXT NOT NULL,
      synthesized_test_file   TEXT,
      baseline_exec_passed    INTEGER NOT NULL DEFAULT 0,
      gr010_v2_passed         INTEGER NOT NULL DEFAULT 0,
      gr010_violations_json   TEXT NOT NULL DEFAULT '[]',
      mutant_check_status     TEXT NOT NULL DEFAULT 'SKIPPED',
      mutants_injected        INTEGER NOT NULL DEFAULT 0,
      mutants_killed          INTEGER NOT NULL DEFAULT 0,
      sealed_sha256           TEXT,
      confidence_score        REAL
    );

    -- 6. Dynamic Runtime Feedback-Aware OODA Remediation Pass Ledger
    CREATE TABLE IF NOT EXISTS analysis_remediation_passes (
      pass_id                TEXT PRIMARY KEY,
      analysis_id            TEXT NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
      application_id         TEXT NOT NULL,
      pass_number            INTEGER NOT NULL,
      parent_pass_id         TEXT REFERENCES analysis_remediation_passes(pass_id),
      active_cves_json       TEXT NOT NULL DEFAULT '[]',
      strategy_state         TEXT NOT NULL,
      action_taken           TEXT NOT NULL,
      actor_role             TEXT NOT NULL DEFAULT 'DETERMINISTIC_CORE',
      build_exit_code        INTEGER,
      build_status           TEXT NOT NULL,
      error_archetype        TEXT,
      error_signature_id     TEXT,
      failing_symbols_json   TEXT NOT NULL DEFAULT '[]',
      failing_tests_json     TEXT NOT NULL DEFAULT '[]',
      golden_diff_verdict    TEXT,
      pivot_directive        TEXT,
      pivot_rationale        TEXT,
      policy_fence_passed    INTEGER NOT NULL DEFAULT 1,
      policy_violations_json TEXT NOT NULL DEFAULT '[]',
      reverted               INTEGER NOT NULL DEFAULT 0,
      delta_summary          TEXT,
      duration_ms            INTEGER NOT NULL DEFAULT 0,
      llm_tokens_used        INTEGER NOT NULL DEFAULT 0,
      created_at             TEXT NOT NULL
    );

    -- 7. Extensible Typed Metadata & Provenance Key-Value Registry
    CREATE TABLE IF NOT EXISTS analysis_metadata_kv (
      entity_type     TEXT NOT NULL,
      entity_id       TEXT NOT NULL,
      meta_key        TEXT NOT NULL,
      meta_value_text TEXT,
      meta_value_num  REAL,
      meta_value_json TEXT,
      source          TEXT NOT NULL,
      verified_at     TEXT NOT NULL,
      PRIMARY KEY (entity_type, entity_id, meta_key)
    );

    -- 8. Pre-Computed Transactional Cache for <1ms Repeated Agent Context Reads
    CREATE TABLE IF NOT EXISTS mv_agent_context_snapshots (
      application_id TEXT NOT NULL,
      cve_id         TEXT NOT NULL,
      agent_role     TEXT NOT NULL,
      analysis_id    TEXT,
      context_sha256 TEXT NOT NULL,
      payload_json   TEXT NOT NULL,
      updated_at     TEXT NOT NULL,
      PRIMARY KEY (application_id, cve_id, agent_role)
    );

    -- 9. Unified Full-Text Semantic Search over Analysis Details & Recovery Lessons
    CREATE VIRTUAL TABLE IF NOT EXISTS analysis_fts USING fts5(
      entity_type, application_id, cve_id, package_key, library_method, error_signature_id, semantic_text
    );

    -- 9b. O(log N) B-Tree Rowid Index for FTS5 Deduplication (eliminates O(N^2) FTS5 full-table DELETE scans!)
    CREATE TABLE IF NOT EXISTS analysis_fts_keys (
      entity_type    TEXT NOT NULL,
      application_id TEXT NOT NULL,
      cve_id         TEXT NOT NULL,
      package_key    TEXT NOT NULL,
      library_method TEXT NOT NULL,
      fts_rowid      INTEGER NOT NULL,
      PRIMARY KEY (entity_type, application_id, cve_id, package_key, library_method)
    ) WITHOUT ROWID;

    -- Covering Composite Indexes & Leading analysis_id FK Indexes (for fast v_agent_* view joins!)
    CREATE INDEX IF NOT EXISTS idx_ar_app_date ON analysis_runs(application_id, snapshot_date DESC, status);
    CREATE INDEX IF NOT EXISTS idx_acs_analysis ON analysis_call_sites(analysis_id, cve_id);
    CREATE INDEX IF NOT EXISTS idx_acs_analysis_agg_cover
      ON analysis_call_sites(analysis_id, cve_id, package_key, library_class, library_method);
    CREATE INDEX IF NOT EXISTS idx_ard_analysis ON analysis_reachability_dossiers(analysis_id, cve_id);
    CREATE INDEX IF NOT EXISTS idx_aib_analysis ON analysis_impact_blueprints(analysis_id, cve_id);
    CREATE INDEX IF NOT EXISTS idx_atc_analysis ON analysis_test_contracts(analysis_id, cve_id, site_id);
    CREATE INDEX IF NOT EXISTS idx_arp_analysis ON analysis_remediation_passes(analysis_id, pass_number DESC);
    CREATE INDEX IF NOT EXISTS idx_acs_app_cve_pkg ON analysis_call_sites(application_id, cve_id, package_key, library_method);
    CREATE INDEX IF NOT EXISTS idx_acs_pkg_method_fp ON analysis_call_sites(package_key, library_class, library_method, option_keys_hash);
    CREATE INDEX IF NOT EXISTS idx_ard_app_cve_verdict ON analysis_reachability_dossiers(application_id, cve_id, verdict_status, layer35_semantic_verdict);
    CREATE INDEX IF NOT EXISTS idx_aib_app_cve_track ON analysis_impact_blueprints(application_id, cve_id, track, blast_risk_tier);
    CREATE INDEX IF NOT EXISTS idx_atc_app_cve_quality ON analysis_test_contracts(application_id, cve_id, gr010_v2_passed, mutant_check_status);
    CREATE INDEX IF NOT EXISTS idx_arp_app_pass ON analysis_remediation_passes(application_id, analysis_id, pass_number DESC);
    CREATE INDEX IF NOT EXISTS idx_arp_err_recovery ON analysis_remediation_passes(error_signature_id, build_status, reverted);
    CREATE INDEX IF NOT EXISTS idx_amkv_key_val ON analysis_metadata_kv(entity_type, meta_key, meta_value_text);

    -- Targeted Partial Indexes for Hot Open/Failing Agent Paths
    CREATE INDEX IF NOT EXISTS idx_atc_failing_quality
      ON analysis_test_contracts(application_id, cve_id)
      WHERE gr010_v2_passed = 0 OR mutant_check_status = 'FAILED';

    CREATE INDEX IF NOT EXISTS idx_arp_open_failures
      ON analysis_remediation_passes(application_id, error_signature_id, created_at DESC)
      WHERE build_status NOT LIKE 'BUILD_PASSED%';

    CREATE INDEX IF NOT EXISTS idx_aib_golden_replacements
      ON analysis_impact_blueprints(golden_replacement_pkg, golden_replacement_ver)
      WHERE nexus_verified = 1;

    -- 5 Pre-Aggregated SQLite Semantic Context Views for 1-Query Agent Retrieval
    DROP VIEW IF EXISTS v_agent_architect_context;
    DROP VIEW IF EXISTS v_agent_test_architect_context;
    DROP VIEW IF EXISTS v_agent_remediator_pass_context;
    DROP VIEW IF EXISTS v_agent_reviewer_audit_context;
    DROP VIEW IF EXISTS v_org_library_method_exposure;

    CREATE VIEW v_agent_architect_context AS
    SELECT
      r.analysis_id,
      r.snapshot_date,
      r.application_id,
      r.ecosystem,
      r.commit_sha,
      COALESCE(ib.cve_id, rd.cve_id, cs_agg.cve_id) AS cve_id,
      COALESCE(rd.package_key, cs_agg.package_key) AS package_key,
      ib.track,
      ib.structural_blast_score,
      ib.blast_risk_tier,
      ib.breaking_api_deltas_json,
      ib.protocol_features_json,
      ib.golden_replacement_pkg,
      ib.golden_replacement_ver,
      ib.nexus_verified,
      ib.confluence_sop_refs_json,
      rd.verdict_status AS reachability_verdict,
      rd.confidence_score AS reachability_confidence,
      rd.layer35_semantic_verdict,
      rd.layer35_attack_path_json,
      rd.fail_closed_reasons_json,
      COALESCE(cs_agg.call_site_count, 0) AS call_site_count,
      cs_agg.distinct_library_methods,
      cs_agg.entry_endpoints_sample,
      cs_agg.risk_flags_sample,
      lp.pass_number AS latest_pass_number,
      lp.strategy_state AS latest_strategy_state,
      lp.build_status AS latest_build_status,
      lp.error_archetype AS latest_error_archetype,
      lp.error_signature_id AS latest_error_signature_id,
      lp.pivot_directive AS latest_pivot_directive
    FROM analysis_runs r
    LEFT JOIN analysis_impact_blueprints ib ON ib.analysis_id = r.analysis_id
    LEFT JOIN analysis_reachability_dossiers rd
      ON rd.analysis_id = r.analysis_id
     AND (ib.cve_id IS NULL OR rd.cve_id = ib.cve_id)
    LEFT JOIN (
      SELECT
        analysis_id,
        cve_id,
        MAX(package_key) AS package_key,
        COUNT(*) AS call_site_count,
        GROUP_CONCAT(DISTINCT COALESCE(library_class, '') || '.' || library_method) AS distinct_library_methods,
        MAX(entry_endpoints_json) AS entry_endpoints_sample,
        MAX(risk_flags_json) AS risk_flags_sample
      FROM analysis_call_sites
      GROUP BY analysis_id, cve_id
    ) cs_agg
      ON cs_agg.analysis_id = r.analysis_id
     AND cs_agg.cve_id = COALESCE(ib.cve_id, rd.cve_id)
    LEFT JOIN analysis_remediation_passes lp
      ON lp.analysis_id = r.analysis_id
     AND lp.pass_number = (
       SELECT MAX(p2.pass_number) FROM analysis_remediation_passes p2 WHERE p2.analysis_id = r.analysis_id
     );

    CREATE VIEW v_agent_test_architect_context AS
    SELECT
      cs.site_id,
      cs.analysis_id,
      r.snapshot_date,
      cs.application_id,
      r.ecosystem,
      cs.cve_id,
      cs.package_key,
      cs.file_path,
      cs.enclosing_symbol_fqcn,
      cs.enclosing_signature,
      cs.library_class,
      cs.library_method,
      cs.arg_arity,
      cs.args_json,
      cs.option_keys_json,
      cs.option_keys_hash,
      cs.return_binding,
      cs.caught_exceptions_json,
      cs.branch_guards_json,
      cs.dto_schemas_json,
      cs.di_collaborators_json,
      cs.entry_endpoints_json,
      cs.risk_flags_json,
      cs.line_start,
      cs.line_end,
      rd.layer35_semantic_verdict,
      rd.layer35_attack_path_json,
      ib.track,
      ib.breaking_api_deltas_json,
      ib.protocol_features_json,
      ib.golden_replacement_pkg,
      ib.nexus_verified,
      tc.contract_id,
      tc.principles_applied_json,
      tc.synthesized_test_file,
      tc.gr010_v2_passed,
      tc.gr010_violations_json,
      tc.mutant_check_status,
      tc.mutants_injected,
      tc.mutants_killed,
      tc.confidence_score AS test_confidence_score
    FROM analysis_call_sites cs
    JOIN analysis_runs r ON r.analysis_id = cs.analysis_id
    LEFT JOIN analysis_reachability_dossiers rd
      ON rd.analysis_id = cs.analysis_id AND rd.cve_id = cs.cve_id
    LEFT JOIN analysis_impact_blueprints ib
      ON ib.analysis_id = cs.analysis_id AND ib.cve_id = cs.cve_id
    LEFT JOIN analysis_test_contracts tc
      ON tc.analysis_id = cs.analysis_id AND tc.cve_id = cs.cve_id AND (tc.site_id = cs.site_id OR tc.site_id IS NULL);

    CREATE VIEW v_agent_remediator_pass_context AS
    SELECT
      p.pass_id,
      p.analysis_id,
      r.snapshot_date,
      p.application_id,
      r.ecosystem,
      p.pass_number,
      p.active_cves_json,
      p.strategy_state,
      p.action_taken,
      p.actor_role,
      p.build_exit_code,
      p.build_status,
      p.error_archetype,
      p.error_signature_id,
      p.failing_symbols_json,
      p.failing_tests_json,
      p.golden_diff_verdict,
      p.pivot_directive,
      p.pivot_rationale,
      p.policy_fence_passed,
      p.reverted,
      p.delta_summary,
      p.created_at
    FROM analysis_remediation_passes p
    JOIN analysis_runs r ON r.analysis_id = p.analysis_id;

    CREATE VIEW v_agent_reviewer_audit_context AS
    SELECT
      r.analysis_id,
      r.snapshot_date,
      r.application_id,
      r.ecosystem,
      r.commit_sha,
      r.status AS analysis_status,
      COALESCE(p_agg.total_passes, 0) AS total_passes,
      COALESCE(p_agg.pivot_count, 0) AS pivot_count,
      COALESCE(p_agg.revert_count, 0) AS revert_count,
      COALESCE(p_agg.total_llm_tokens, 0) AS total_llm_tokens,
      p_agg.final_build_status,
      COALESCE(tc_agg.total_contracts, 0) AS total_test_contracts,
      COALESCE(tc_agg.gr010_passed_contracts, 0) AS gr010_passed_contracts,
      COALESCE(tc_agg.mutants_injected_total, 0) AS mutants_injected_total,
      COALESCE(tc_agg.mutants_killed_total, 0) AS mutants_killed_total,
      COALESCE(ib_agg.max_blast_score, 0) AS max_blast_score,
      COALESCE(ib_agg.track_d_e_count, 0) AS track_d_e_count
    FROM analysis_runs r
    LEFT JOIN (
      SELECT
        analysis_id,
        COUNT(*) AS total_passes,
        SUM(CASE WHEN pivot_directive IS NOT NULL THEN 1 ELSE 0 END) AS pivot_count,
        SUM(CASE WHEN reverted = 1 THEN 1 ELSE 0 END) AS revert_count,
        SUM(llm_tokens_used) AS total_llm_tokens,
        MAX(CASE WHEN pass_number = max_p THEN build_status END) AS final_build_status
      FROM (
        SELECT p.*, MAX(pass_number) OVER (PARTITION BY analysis_id) AS max_p
        FROM analysis_remediation_passes p
      )
      GROUP BY analysis_id
    ) p_agg ON p_agg.analysis_id = r.analysis_id
    LEFT JOIN (
      SELECT
        analysis_id,
        COUNT(*) AS total_contracts,
        SUM(CASE WHEN gr010_v2_passed = 1 THEN 1 ELSE 0 END) AS gr010_passed_contracts,
        SUM(mutants_injected) AS mutants_injected_total,
        SUM(mutants_killed) AS mutants_killed_total
      FROM analysis_test_contracts
      GROUP BY analysis_id
    ) tc_agg ON tc_agg.analysis_id = r.analysis_id
    LEFT JOIN (
      SELECT
        analysis_id,
        MAX(structural_blast_score) AS max_blast_score,
        SUM(CASE WHEN track IN ('MAJOR_UPGRADE_DEEP_DIVE', 'NO_FIX_REMEDIATION_PLAN') THEN 1 ELSE 0 END) AS track_d_e_count
      FROM analysis_impact_blueprints
      GROUP BY analysis_id
    ) ib_agg ON ib_agg.analysis_id = r.analysis_id;

    CREATE VIEW v_org_library_method_exposure AS
    SELECT
      cs.package_key,
      COALESCE(cs.library_class, 'unknown') AS library_class,
      cs.library_method,
      cs.option_keys_hash,
      COUNT(DISTINCT cs.application_id) AS impacted_apps_count,
      COUNT(cs.site_id) AS total_call_sites,
      SUM(CASE WHEN f.kev = 1 AND f.cleared = 0 THEN 1 ELSE 0 END) AS open_kev_sites,
      SUM(CASE WHEN f.cleared = 1 AND s.build_verified = 1 THEN 1 ELSE 0 END) AS solved_verified_sites,
      COALESCE(MAX(ib.structural_blast_score), 0) AS max_blast_score
    FROM analysis_call_sites cs
    JOIN analysis_runs r ON r.analysis_id = cs.analysis_id
    LEFT JOIN findings f
      ON f.snapshot_date = r.snapshot_date
     AND f.application_id = cs.application_id
     AND f.finding_id = cs.cve_id
    LEFT JOIN app_snapshots s
      ON s.snapshot_date = r.snapshot_date
     AND s.application_id = cs.application_id
    LEFT JOIN analysis_impact_blueprints ib
      ON ib.analysis_id = cs.analysis_id
     AND ib.cve_id = cs.cve_id
    GROUP BY cs.package_key, COALESCE(cs.library_class, 'unknown'), cs.library_method, cs.option_keys_hash;
  `);

  // One-time backfill of analysis_fts_keys for existing legacy databases so O(log N) deletes deduplicate legacy rows
  try {
    const hasKeyRow = db.prepare('SELECT 1 FROM analysis_fts_keys LIMIT 1').get();
    if (!hasKeyRow) {
      const hasFtsRow = db.prepare('SELECT 1 FROM analysis_fts LIMIT 1').get();
      if (hasFtsRow) {
        db.exec(`
          INSERT OR REPLACE INTO analysis_fts_keys (entity_type, application_id, cve_id, package_key, library_method, fts_rowid)
          SELECT COALESCE(entity_type, ''), COALESCE(application_id, ''), COALESCE(cve_id, ''), COALESCE(package_key, ''), COALESCE(library_method, ''), rowid
          FROM analysis_fts;
        `);
      }
    }
  } catch {
    // non-fatal
  }
}

function indexAnalysisFts(db, { entityType, applicationId, cveId = '', packageKey = '', libraryMethod = '', errorSignatureId = '', semanticText = '' }) {
  if (!semanticText) return;
  const eType = String(entityType || 'analysis');
  const appId = String(applicationId || '');
  const cve = String(cveId || '');
  const pkg = String(packageKey || '');
  const libMeth = String(libraryMethod || '');
  const sc = getAnalysisStmtCache(db);
  // O(log N) rowid lookup via WITHOUT ROWID PK + O(log N) FTS5 delete by rowid (zero FTS5 full-table scan!)
  const prev = sc
    .prepare(
      `SELECT fts_rowid FROM analysis_fts_keys WHERE entity_type = ? AND application_id = ? AND cve_id = ? AND package_key = ? AND library_method = ?`
    )
    .get(eType, appId, cve, pkg, libMeth);
  if (prev && prev.fts_rowid != null) {
    sc.prepare(`DELETE FROM analysis_fts WHERE rowid = ?`).run(prev.fts_rowid);
  }
  const ins = sc
    .prepare(
      `INSERT INTO analysis_fts (entity_type, application_id, cve_id, package_key, library_method, error_signature_id, semantic_text)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      eType,
      appId,
      cve,
      pkg,
      libMeth,
      String(errorSignatureId || ''),
      String(semanticText).slice(0, 4000)
    );
  const newRowid = Number(ins?.lastInsertRowid ?? 0);
  if (newRowid > 0) {
    sc.prepare(
      `INSERT OR REPLACE INTO analysis_fts_keys (entity_type, application_id, cve_id, package_key, library_method, fts_rowid)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(eType, appId, cve, pkg, libMeth, newRowid);
  }
}

/**
 * Factory creating structured analysis write/read methods bound to an open `foss-ledger.sqlite` DB.
 */
export function createStructuredAnalysisStore(db) {
  return {
    recordAnalysisRun({
      analysisId = null,
      runId = `run-${Date.now()}`,
      snapshotDate = nowIso().slice(0, 10),
      applicationId,
      commitSha = null,
      ecosystem = 'unknown',
      analyzerVersion = '5.0.0',
      codeGraphSha256 = null,
      status = 'RUNNING',
      startedAt = nowIso(),
      completedAt = null,
      metadata = {}
    } = {}) {
      const id = analysisId || `an:${applicationId}:${snapshotDate}:${sha256Short(`${runId}:${commitSha || ''}`)}`;
      db.prepare(
        `INSERT INTO analysis_runs
         (analysis_id, run_id, snapshot_date, application_id, commit_sha, ecosystem, analyzer_version, code_graph_sha256, status, started_at, completed_at, metadata_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(analysis_id) DO UPDATE SET
           commit_sha = COALESCE(excluded.commit_sha, analysis_runs.commit_sha),
           ecosystem = COALESCE(excluded.ecosystem, analysis_runs.ecosystem),
           code_graph_sha256 = COALESCE(excluded.code_graph_sha256, analysis_runs.code_graph_sha256),
           status = excluded.status,
           completed_at = COALESCE(excluded.completed_at, analysis_runs.completed_at),
           metadata_json = excluded.metadata_json`
      ).run(
        id,
        runId,
        snapshotDate,
        applicationId,
        commitSha,
        ecosystem,
        analyzerVersion,
        codeGraphSha256,
        status,
        startedAt,
        completedAt,
        JSON.stringify(metadata || {})
      );
      return { analysisId: id, snapshotDate, applicationId, status };
    },

    recordAnalysisCallSites({ analysisId, applicationId, cveId, packageKey, snapshotDate = nowIso().slice(0, 10), callSiteGraph = [] } = {}) {
      const stmt = db.prepare(
        `INSERT INTO analysis_call_sites
         (site_id, analysis_id, application_id, cve_id, package_key, file_path, enclosing_symbol_fqcn, enclosing_signature,
          library_class, library_method, arg_arity, args_json, option_keys_json, option_keys_hash, return_binding,
          caught_exceptions_json, branch_guards_json, dto_schemas_json, di_collaborators_json, entry_endpoints_json,
          call_chain_depth, risk_flags_json, line_start, line_end, snippet_sha256)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(site_id) DO UPDATE SET
           args_json = excluded.args_json,
           option_keys_json = excluded.option_keys_json,
           option_keys_hash = excluded.option_keys_hash,
           return_binding = excluded.return_binding,
           caught_exceptions_json = excluded.caught_exceptions_json,
           branch_guards_json = excluded.branch_guards_json,
           dto_schemas_json = excluded.dto_schemas_json,
           di_collaborators_json = excluded.di_collaborators_json,
           entry_endpoints_json = excluded.entry_endpoints_json,
           risk_flags_json = excluded.risk_flags_json,
           snippet_sha256 = excluded.snippet_sha256`
      );
      const ts = nowIso();
      const siteIds = [];
      const appNodeId = `app:${applicationId}`;

      runInSavepoint(db, 'sp_record_call_sites', () => {
      for (const site of callSiteGraph || []) {
        const inv = site.invocation || site;
        const enc = site.enclosingMethod || {};
        const filePath = site.file || site.filePath || 'unknown';
        const lineStart = Number(site.line || site.lineStart || 1);
        const lineEnd = Number(site.endLine || site.lineEnd || lineStart);
        const libMethod = inv.libraryMethod || 'unknown';
        const libClass = inv.libraryClass || packageKey || 'unknown';
        const siteId = site.siteId || `site:${sha256Short(`${analysisId}:${cveId}:${filePath}:${lineStart}:${libClass}:${libMethod}`)}`;
        const encFqcn = enc.fqcn || filePath;

        stmt.run(
          siteId,
          analysisId,
          applicationId,
          cveId,
          packageKey,
          filePath,
          encFqcn,
          enc.signature || null,
          libClass,
          libMethod,
          Number(inv.argArity ?? (inv.args?.length || 0)),
          JSON.stringify(inv.args || []),
          JSON.stringify(inv.optionKeys || []),
          inv.optionKeysHash || 'default',
          inv.returnBinding || null,
          JSON.stringify(inv.caughtExceptions || []),
          JSON.stringify(inv.branchGuards || []),
          JSON.stringify(site.dtoSchemas || []),
          JSON.stringify(site.diCollaboratorsToMock || []),
          JSON.stringify(site.entryChains || site.entryEndpoints || []),
          Number(site.callChainDepth || 0),
          JSON.stringify(inv.riskFlags || []),
          lineStart,
          lineEnd,
          sha256Short(inv.exactCallText || '')
        );
        siteIds.push(siteId);

        // Sync Ontology v2.0 nodes & typed edges (`EXPOSES_SYMBOL`, `INVOKES_API`, `CALLS_COMPONENT`)
        const symNodeId = `sym:${applicationId}:${sha256Short(encFqcn)}`;
        upsertGraphNode(db, {
          nodeId: symNodeId,
          nodeType: enc.endpoint ? 'ApiEndpoint' : 'ServiceMethod',
          label: enc.signature || encFqcn,
          props: { filePath, fqcn: encFqcn, endpoint: enc.endpoint || null },
          updatedAt: ts
        });
        upsertGraphNode(db, {
          nodeId: siteId,
          nodeType: 'LibraryCallSite',
          label: `${libClass}.${libMethod}(${inv.argArity ?? 0})`,
          props: { packageKey, libraryClass: libClass, libraryMethod: libMethod, optionKeysHash: inv.optionKeysHash || 'default', riskFlags: inv.riskFlags || [] },
          updatedAt: ts
        });
        upsertCurrentEdge(db, { srcId: appNodeId, dstId: symNodeId, relType: 'EXPOSES_SYMBOL', taskType: 'code-graph', snapshotDate, props: {} });
        upsertCurrentEdge(db, { srcId: symNodeId, dstId: siteId, relType: 'INVOKES_API', taskType: 'code-graph', snapshotDate, props: { line: lineStart } });
        upsertCurrentEdge(db, { srcId: siteId, dstId: `pkg:${String(packageKey || '').toLowerCase()}`, relType: 'CALLS_COMPONENT', taskType: 'code-graph', snapshotDate, props: {} });

        indexAnalysisFts(db, {
          entityType: 'call_site',
          applicationId,
          cveId,
          packageKey,
          libraryMethod: `${libClass}.${libMethod}`,
          semanticText: `${filePath} ${encFqcn} ${enc.signature || ''} ${libClass}.${libMethod} ${inv.exactCallText || ''} ${(inv.riskFlags || []).join(' ')}`
        });
      }
      });
      return { recordedCount: siteIds.length, siteIds };
    },

    recordReachabilityDossier({ analysisId, applicationId, cveId, packageKey, dossier = {} } = {}) {
      const dossierId = dossier.dossierId || `rd:${sha256Short(`${analysisId}:${cveId}:${packageKey}`)}`;
      db.prepare(
        `INSERT OR REPLACE INTO analysis_reachability_dossiers
         (dossier_id, analysis_id, application_id, cve_id, package_key, verdict_status, verdict_level, confidence_score,
          vex_eligible, dead_removal_eligible, graph_resolved, runtime_confirmed,
          layer1_assets_json, layer2_call_paths_json, layer3_dynamic_guards_json, layer4_native_tools_json, layer5_runtime_trace_json,
          layer35_semantic_verdict, layer35_attack_path_json, layer35_verbatim_quotes_json, fail_closed_reasons_json, auto_close_permitted)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        dossierId,
        analysisId,
        applicationId,
        cveId,
        packageKey,
        dossier.status || dossier.verdictStatus || 'POTENTIALLY_REACHABLE',
        dossier.verdictLevel || 'UNKNOWN',
        Number(dossier.confidence ?? dossier.confidenceScore ?? 0),
        dossier.vexEligible ? 1 : 0,
        dossier.deadRemovalEligible ? 1 : 0,
        dossier.graphResolved ? 1 : 0,
        dossier.runtimeConfirmed ? 1 : 0,
        JSON.stringify(dossier.layer1Assets || []),
        JSON.stringify(dossier.layer2CallPaths || []),
        JSON.stringify(dossier.layer3DynamicGuards || []),
        JSON.stringify(dossier.layer4NativeTools || []),
        JSON.stringify(dossier.layer5RuntimeTrace || {}),
        dossier.layer35SemanticVerdict || null,
        dossier.layer35AttackPath ? JSON.stringify(dossier.layer35AttackPath) : null,
        dossier.layer35VerbatimQuotes ? JSON.stringify(dossier.layer35VerbatimQuotes) : null,
        JSON.stringify(dossier.failClosedReasons || []),
        0 // Hard banking invariant: Layer 3.5 NEVER auto-closes without AppSec sign-off
      );
      indexAnalysisFts(db, {
        entityType: 'reachability',
        applicationId,
        cveId,
        packageKey,
        semanticText: `${dossier.status || ''} ${dossier.layer35SemanticVerdict || ''} ${(dossier.failClosedReasons || []).join(' ')} ${JSON.stringify(dossier.layer35AttackPath || '')}`
      });
      return { dossierId };
    },

    recordImpactBlueprint({ analysisId, applicationId, cveId, blueprint = {} } = {}) {
      const blueprintId = blueprint.blueprintId || `ib:${sha256Short(`${analysisId}:${cveId}`)}`;
      db.prepare(
        `INSERT OR REPLACE INTO analysis_impact_blueprints
         (blueprint_id, analysis_id, application_id, cve_id, track, structural_blast_score, blast_risk_tier,
          direct_callers_count, transitive_callers_count, reaching_endpoints_count, co_consumers_count,
          call_paths_json, fmea_json, breaking_api_deltas_json, protocol_features_json,
          golden_replacement_pkg, golden_replacement_ver, nexus_verified, rejected_stale_hints_json,
          confluence_sop_refs_json, effort_sizing, blueprint_status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        blueprintId,
        analysisId,
        applicationId,
        cveId,
        blueprint.track || 'UNKNOWN',
        Number(blueprint.structuralBlastScore || 0),
        blueprint.blastRiskTier || 'LOW',
        Number(blueprint.directCallersCount || 0),
        Number(blueprint.transitiveCallersCount || 0),
        Number(blueprint.reachingEndpointsCount || 0),
        Number(blueprint.coConsumersCount || 0),
        JSON.stringify(blueprint.callPaths || []),
        JSON.stringify(blueprint.fmea || []),
        JSON.stringify(blueprint.breakingApiDeltas || []),
        JSON.stringify(blueprint.protocolFeatures || []),
        blueprint.goldenReplacementPkg || null,
        blueprint.goldenReplacementVer || null,
        blueprint.nexusVerified ? 1 : 0,
        JSON.stringify(blueprint.rejectedStaleHints || []),
        JSON.stringify(blueprint.confluenceSopRefs || []),
        blueprint.effortSizing || null,
        blueprint.blueprintStatus || 'READY'
      );
      indexAnalysisFts(db, {
        entityType: 'impact_blueprint',
        applicationId,
        cveId,
        packageKey: blueprint.goldenReplacementPkg || '',
        semanticText: `${blueprint.track || ''} ${blueprint.blastRiskTier || ''} ${(blueprint.breakingApiDeltas || []).join(' ')} ${(blueprint.protocolFeatures || []).join(' ')} ${blueprint.goldenReplacementPkg || ''}`
      });
      return { blueprintId };
    },

    recordTestContract({ analysisId, applicationId, cveId, siteId = null, snapshotDate = nowIso().slice(0, 10), contract = {} } = {}) {
      const contractId =
        contract.contractId ||
        `tc:${sha256Short(`${analysisId}:${cveId}:${siteId || ''}:${contract.dimension || 'ALL'}:${contract.synthesizedTestFile || ''}`)}`;
      const principles = Array.isArray(contract.principlesApplied) ? contract.principlesApplied : [];
      db.prepare(
        `INSERT OR REPLACE INTO analysis_test_contracts
         (contract_id, analysis_id, application_id, cve_id, site_id, principles_applied_json, dimension, priority,
          target_method_fqcn, target_library_method, param_partitions_json, mock_collaborators_json, forbidden_mocks_json,
          verification_oracle, synthesized_test_file, baseline_exec_passed, gr010_v2_passed, gr010_violations_json,
          mutant_check_status, mutants_injected, mutants_killed, sealed_sha256, confidence_score)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        contractId,
        analysisId,
        applicationId,
        cveId,
        siteId,
        JSON.stringify(principles),
        contract.dimension || 'METHOD_PARAM_BEHAVIOR',
        contract.priority || 'P0',
        contract.targetMethodFqcn || null,
        contract.targetLibraryMethod || null,
        JSON.stringify(contract.paramPartitions || []),
        JSON.stringify(contract.mockCollaborators || []),
        JSON.stringify(contract.forbiddenMocks || []),
        contract.verificationOracle || 'Exact method/parameter behavioral parity & security verification.',
        contract.synthesizedTestFile || null,
        contract.baselineExecPassed ? 1 : 0,
        contract.gr010v2Passed ? 1 : 0,
        JSON.stringify(contract.gr010Violations || []),
        contract.mutantCheckStatus || 'SKIPPED',
        Number(contract.mutantsInjected || 0),
        Number(contract.mutantsKilled || 0),
        contract.sealedSha256 || null,
        contract.confidenceScore != null ? Number(contract.confidenceScore) : null
      );

      // Ontology v2.0 nodes & edges (`EXERCISES_SITE`, `SATISFIES_PRINCIPLE`, `KILLS_MUTANT_AT`)
      const ts = nowIso();
      upsertGraphNode(db, {
        nodeId: contractId,
        nodeType: 'TestContractEvidence',
        label: contract.synthesizedTestFile || `${cveId} ${contract.dimension || 'contract'}`,
        props: {
          cveId,
          gr010v2Passed: Boolean(contract.gr010v2Passed),
          mutantsKilled: Number(contract.mutantsKilled || 0),
          principles
        },
        updatedAt: ts
      });
      if (siteId) {
        upsertCurrentEdge(db, { srcId: contractId, dstId: siteId, relType: 'EXERCISES_SITE', taskType: 'test-synthesis', snapshotDate, props: {} });
        if (Number(contract.mutantsKilled || 0) > 0) {
          upsertCurrentEdge(db, {
            srcId: contractId,
            dstId: siteId,
            relType: 'KILLS_MUTANT_AT',
            taskType: 'test-synthesis',
            snapshotDate,
            props: { mutantsKilled: Number(contract.mutantsKilled), mutantsInjected: Number(contract.mutantsInjected || 0) }
          });
        }
      }
      for (const pCode of principles) {
        const pNodeId = `principle:${pCode}`;
        upsertGraphNode(db, { nodeId: pNodeId, nodeType: 'TestingPrinciple', label: pCode, props: { code: pCode }, updatedAt: ts });
        upsertCurrentEdge(db, { srcId: contractId, dstId: pNodeId, relType: 'SATISFIES_PRINCIPLE', taskType: 'test-synthesis', snapshotDate, props: {} });
      }
      return { contractId };
    },

    recordRemediationPass({
      analysisId,
      applicationId,
      passNumber,
      parentPassId = null,
      snapshotDate = nowIso().slice(0, 10),
      activeCves = [],
      strategyState = 'QUICK_WIN_BATCH',
      actionTaken = 'APPLY_PATCH_AND_BUILD',
      actorRole = 'DETERMINISTIC_CORE',
      buildExitCode = null,
      buildStatus = 'BUILD_FAILED',
      errorArchetype = null,
      errorSignatureId = null,
      failingSymbols = [],
      failingTests = [],
      goldenDiffVerdict = null,
      pivotDirective = null,
      pivotRationale = null,
      policyFencePassed = true,
      policyViolations = [],
      reverted = false,
      deltaSummary = null,
      durationMs = 0,
      llmTokensUsed = 0
    } = {}) {
      const ts = nowIso();
      const passId = `pass:${sha256Short(`${analysisId}:${passNumber}:${actionTaken}:${ts}`)}`;
      db.prepare(
        `INSERT OR REPLACE INTO analysis_remediation_passes
         (pass_id, analysis_id, application_id, pass_number, parent_pass_id, active_cves_json, strategy_state,
          action_taken, actor_role, build_exit_code, build_status, error_archetype, error_signature_id,
          failing_symbols_json, failing_tests_json, golden_diff_verdict, pivot_directive, pivot_rationale,
          policy_fence_passed, policy_violations_json, reverted, delta_summary, duration_ms, llm_tokens_used, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        passId,
        analysisId,
        applicationId,
        Number(passNumber || 1),
        parentPassId,
        JSON.stringify(activeCves || []),
        strategyState,
        actionTaken,
        actorRole,
        buildExitCode != null ? Number(buildExitCode) : null,
        buildStatus,
        errorArchetype,
        errorSignatureId,
        JSON.stringify(failingSymbols || []),
        JSON.stringify(failingTests || []),
        goldenDiffVerdict,
        pivotDirective,
        pivotRationale,
        policyFencePassed ? 1 : 0,
        JSON.stringify(policyViolations || []),
        reverted ? 1 : 0,
        deltaSummary,
        Number(durationMs || 0),
        Number(llmTokensUsed || 0),
        ts
      );

      // Ontology v2.0 nodes & edges (`OBSERVED_IN_PASS`, `TRIGGERED_PIVOT`)
      upsertGraphNode(db, {
        nodeId: passId,
        nodeType: 'RemediationPass',
        label: `Pass #${passNumber} (${buildStatus})`,
        props: { strategyState, actionTaken, actorRole, errorArchetype, errorSignatureId, reverted },
        updatedAt: ts
      });
      for (const cveId of activeCves || []) {
        upsertCurrentEdge(db, {
          srcId: `finding:${applicationId}:${String(cveId).toUpperCase()}`,
          dstId: passId,
          relType: 'OBSERVED_IN_PASS',
          taskType: 'ooda',
          snapshotDate,
          props: { passNumber }
        });
      }
      if (pivotDirective) {
        const pivotNodeId = `pivot:${sha256Short(`${passId}:${pivotDirective}`)}`;
        upsertGraphNode(db, {
          nodeId: pivotNodeId,
          nodeType: 'StrategyPivot',
          label: pivotDirective,
          props: { directive: pivotDirective, rationale: pivotRationale, policyFencePassed },
          updatedAt: ts
        });
        upsertCurrentEdge(db, { srcId: passId, dstId: pivotNodeId, relType: 'TRIGGERED_PIVOT', taskType: 'ooda', snapshotDate, props: {} });
      }

      indexAnalysisFts(db, {
        entityType: 'remediation_pass',
        applicationId,
        cveId: (activeCves || []).join(','),
        errorSignatureId: errorSignatureId || '',
        semanticText: `${strategyState} ${actionTaken} ${buildStatus} ${errorArchetype || ''} ${pivotDirective || ''} ${pivotRationale || ''} ${deltaSummary || ''}`
      });

      return { passId, passNumber: Number(passNumber || 1) };
    },

    upsertAnalysisMetadata({ entityType, entityId, metaKey, text = null, num = null, json = null, source = 'CORE' } = {}) {
      db.prepare(
        `INSERT OR REPLACE INTO analysis_metadata_kv
         (entity_type, entity_id, meta_key, meta_value_text, meta_value_num, meta_value_json, source, verified_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(entityType, entityId, metaKey, text, num, json != null ? JSON.stringify(json) : null, source, nowIso());
      return { saved: true, entityType, entityId, metaKey };
    },

    refreshAgentContextSnapshot({ applicationId, cveId = '*', agentRole, analysisId = null, payload = {} } = {}) {
      const jsonStr = JSON.stringify(payload);
      const hash = sha256Short(jsonStr);
      db.prepare(
        `INSERT OR REPLACE INTO mv_agent_context_snapshots
         (application_id, cve_id, agent_role, analysis_id, context_sha256, payload_json, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).run(applicationId, cveId, agentRole, analysisId, hash, jsonStr, nowIso());
      return { applicationId, cveId, agentRole, contextSha256: hash };
    },

    getAgentSemanticContext({ role = 'architect', applicationId = null, cveId = null, limit = 25 } = {}) {
      const lim = Math.max(1, Math.min(100, Number(limit) || 25));
      const r = String(role || 'architect').toLowerCase();

      // Check materialized snapshot first when exact (applicationId, cveId) requested
      if (applicationId && cveId) {
        const cached = db
          .prepare('SELECT payload_json, context_sha256, updated_at FROM mv_agent_context_snapshots WHERE application_id = ? AND cve_id = ? AND agent_role = ?')
          .get(applicationId, cveId, r);
        if (cached) {
          return {
            source: 'MATERIALIZED_SNAPSHOT',
            role: r,
            contextSha256: cached.context_sha256,
            updatedAt: cached.updated_at,
            payload: JSON.parse(cached.payload_json)
          };
        }
      }

      const viewMap = {
        architect: 'v_agent_architect_context',
        'remediation-architect': 'v_agent_architect_context',
        'test-architect': 'v_agent_test_architect_context',
        remediator: 'v_agent_remediator_pass_context',
        reviewer: 'v_agent_reviewer_audit_context',
        'review-summarizer': 'v_agent_reviewer_audit_context'
      };
      const viewName = viewMap[r] || 'v_agent_architect_context';
      const where = [];
      const params = [];
      if (applicationId) {
        where.push('application_id = ?');
        params.push(applicationId);
      }
      if (cveId && (viewName === 'v_agent_architect_context' || viewName === 'v_agent_test_architect_context')) {
        where.push('cve_id = ?');
        params.push(cveId);
      }
      const sql = `SELECT * FROM ${viewName}${where.length ? ` WHERE ${where.join(' AND ')}` : ''} LIMIT ?`;
      params.push(lim);
      const rows = db.prepare(sql).all(...params);
      return { source: viewName, role: r, count: rows.length, rows };
    },

    getOrgLibraryMethodExposure({ packageKey = null, libraryMethod = null, limit = 50 } = {}) {
      const where = [];
      const params = [];
      if (packageKey) {
        where.push('LOWER(package_key) LIKE ?');
        params.push(`%${String(packageKey).toLowerCase()}%`);
      }
      if (libraryMethod) {
        where.push('LOWER(library_method) LIKE ?');
        params.push(`%${String(libraryMethod).toLowerCase()}%`);
      }
      params.push(Math.max(1, Math.min(200, Number(limit) || 50)));
      const rows = db
        .prepare(
          `SELECT * FROM v_org_library_method_exposure${where.length ? ` WHERE ${where.join(' AND ')}` : ''}
           ORDER BY open_kev_sites DESC, impacted_apps_count DESC, max_blast_score DESC
           LIMIT ?`
        )
        .all(...params);
      return { count: rows.length, rows };
    },

    searchAnalysisFts({ query, entityType = null, limit = 15 } = {}) {
      const clean = String(query || '')
        .replace(/[^A-Za-z0-9_.:-\s]/g, ' ')
        .trim();
      if (!clean) return { query: '', matches: [] };
      const tokens = clean.split(/\s+/).filter((t) => t.length >= 2).slice(0, 6);
      if (tokens.length === 0) return { query: clean, matches: [] };
      const ftsExpr = tokens.map((t) => `"${t.replace(/"/g, '')}"`).join(' OR ');
      const where = ['analysis_fts MATCH ?'];
      const params = [ftsExpr];
      if (entityType) {
        where.push('entity_type = ?');
        params.push(entityType);
      }
      params.push(Math.max(1, Math.min(50, Number(limit) || 15)));
      const matches = db
        .prepare(
          `SELECT entity_type, application_id, cve_id, package_key, library_method, error_signature_id,
                  substr(semantic_text, 1, 260) AS excerpt
           FROM analysis_fts
           WHERE ${where.join(' AND ')}
           LIMIT ?`
        )
        .all(...params);
      return { query: clean, count: matches.length, matches };
    },

    getRemediationPassHistory({ applicationId = null, analysisId = null, limit = 30 } = {}) {
      const where = [];
      const params = [];
      if (applicationId) {
        where.push('application_id = ?');
        params.push(applicationId);
      }
      if (analysisId) {
        where.push('analysis_id = ?');
        params.push(analysisId);
      }
      params.push(Math.max(1, Math.min(100, Number(limit) || 30)));
      const rows = db
        .prepare(
          `SELECT * FROM analysis_remediation_passes${where.length ? ` WHERE ${where.join(' AND ')}` : ''}
           ORDER BY created_at DESC, pass_number DESC
           LIMIT ?`
        )
        .all(...params);
      return { count: rows.length, rows };
    }
  };
}
