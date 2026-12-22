import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';

import {
  buildDashboardGenerationPacket,
  DASHBOARD_PRESETS,
  extractRichSqliteDashboardContext,
  generateDashboardFromSqlite,
  renderCustomDashboardHtml,
  validateAndHydrateCustomDashboardHtml,
  validateCustomDashboardSpec
} from '../lib/dashboard-generator.mjs';

import {
  buildSchemaReconciliationPacket,
  executeWithSchemaReconciliation,
  introspectSqliteSchema,
  reconcileSqliteSchema,
  validateSchemaReconciliationPlan
} from '../lib/sqlite-schema-reconciler.mjs';
import {
  buildExecutiveDashboardData,
  computeRagStatus,
  exportExecutiveDashboardHtml,
  parseValueStreamMapFile,
  renderExecutiveDashboardHtml,
  startExecutiveDashboardServer
} from '../lib/executive-dashboard.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { aggregatePortfolioResults, writeExecutivePortfolioSummary } from '../lib/portfolio-orchestrator.mjs';
import { TRACKS } from '../lib/state-machine.mjs';
import { executeFossTool, filterToolsForRole, FOSS_TOOL_SCHEMAS, isProprietaryCoreAction } from '../lib/tool-dispatcher.mjs';
import { parseOrgRepoCatalog } from '../lib/csv-intake.mjs';

function rmTmp(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 60 });
  } catch {
    // best-effort Windows WAL cleanup
  }
}

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function seedCanonicalLedger(dbPath, { withValueStreams = false } = {}) {
  const ledger = openCyberLedger(path.dirname(dbPath), { readonly: false, dbPath });
  try {
    // Day 1 snapshot
    ledger.upsertAppResult({
      runId: 'run-day-1',
      snapshotDate: '2026-12-20',
      taskType: 'foss-remediation',
      app: {
        applicationId: 'payments-api',
        appName: 'HK Payments API',
        gitRepoUrl: 'https://git.internal/bank/payments-api.git',
        ecosystem: 'java-maven',
        orgUnit: 'HK-Banking',
        ...(withValueStreams ? { valueStream: 'HK Payments' } : {}),
        ownerTeam: 'payments-squad',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        iqReportUrl: 'https://iq.internal/ui/links/application/payments-api/report/r1',
        cves: [
          { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', targetVersion: '1.10.0', severity: 'CRITICAL', kev: true, track: TRACKS.MINOR_OR_PATCH_UPGRADE, status: 'OPEN', cleared: false, prReady: true },
          { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', severity: 'CRITICAL', kev: true, track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, status: 'IMPACT_ASSESSED', cleared: false, prReady: false }
        ]
      }
    });
    // Day 2 snapshot (progress made!)
    ledger.upsertAppResult({
      runId: 'run-day-2',
      snapshotDate: '2026-12-22',
      taskType: 'foss-remediation',
      app: {
        applicationId: 'payments-api',
        appName: 'HK Payments API',
        gitRepoUrl: 'https://git.internal/bank/payments-api.git',
        ecosystem: 'java-maven',
        orgUnit: 'HK-Banking',
        ...(withValueStreams ? { valueStream: 'HK Payments' } : {}),
        ownerTeam: 'payments-squad',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        iqReportUrl: 'https://iq.internal/ui/links/application/payments-api/report/r2',
        cves: [
          { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', targetVersion: '1.10.0', severity: 'CRITICAL', kev: true, track: TRACKS.MINOR_OR_PATCH_UPGRADE, status: 'EVIDENCE_READY', cleared: true, prReady: true },
          { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', severity: 'CRITICAL', kev: true, track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, status: 'IMPACT_ASSESSED', cleared: false, prReady: false }
        ]
      }
    });
    ledger.upsertAppResult({
      runId: 'run-day-2',
      snapshotDate: '2026-12-22',
      taskType: 'foss-remediation',
      app: {
        applicationId: 'wealth-portal',
        appName: 'Wealth Portal',
        gitRepoUrl: 'https://git.internal/bank/wealth-portal.git',
        ecosystem: 'node-npm',
        orgUnit: 'Wealth',
        ...(withValueStreams ? { valueStream: 'Wealth Tech' } : {}),
        ownerTeam: 'wealth-web',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        cves: [
          { cveId: 'CVE-2023-26136', packageKey: 'tough-cookie', installedVersion: '4.1.2', targetVersion: '4.1.3', severity: 'HIGH', track: TRACKS.MINOR_OR_PATCH_UPGRADE, status: 'EVIDENCE_READY', cleared: true, prReady: true }
        ]
      }
    });
  } finally {
    ledger.close();
  }
}

test('v8-1: Tier-0 SQLite Schema Auto-Reconciler handles legacy v1 read-only ledgers (0 tokens) and repairs writable canonical drift', async () => {
  const tmp = mkTmp('foss-v8-legacy-');
  const dbPath = path.join(tmp, 'legacy-v1.sqlite');
  try {
    // Build a stripped legacy v1 DB missing value_stream, ssvc_decision, effort_tier, iq_report_url, llm_tokens_total
    const db = new DatabaseSync(dbPath);
    db.exec(`
      PRAGMA user_version = 8;
      CREATE TABLE applications (
        application_id TEXT PRIMARY KEY,
        app_name TEXT NOT NULL,
        git_repo_url TEXT NOT NULL,
        ecosystem TEXT DEFAULT 'unknown',
        org_unit TEXT,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE app_snapshots (
        snapshot_date TEXT NOT NULL,
        task_type TEXT NOT NULL DEFAULT 'foss-remediation',
        application_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        build_status TEXT,
        build_verified INTEGER NOT NULL DEFAULT 0,
        total_findings INTEGER NOT NULL DEFAULT 0,
        cleared_findings INTEGER NOT NULL DEFAULT 0,
        open_critical INTEGER NOT NULL DEFAULT 0,
        open_high INTEGER NOT NULL DEFAULT 0,
        open_medium INTEGER NOT NULL DEFAULT 0,
        open_low INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, task_type, application_id)
      );
      CREATE TABLE findings (
        snapshot_date TEXT NOT NULL,
        task_type TEXT NOT NULL DEFAULT 'foss-remediation',
        application_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        resource_key TEXT NOT NULL,
        package_key TEXT,
        installed_version TEXT,
        target_version TEXT,
        severity TEXT NOT NULL,
        kev INTEGER NOT NULL DEFAULT 0,
        track TEXT,
        status TEXT,
        cleared INTEGER NOT NULL DEFAULT 0,
        pr_ready INTEGER NOT NULL DEFAULT 0,
        first_seen_date TEXT NOT NULL,
        age_days INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, task_type, application_id, finding_id, resource_key)
      );
      INSERT INTO applications VALUES ('legacy-app', 'Legacy Remittance', 'https://git.internal/legacy.git', 'java-maven', 'Core', '2026-12-22');
      INSERT INTO app_snapshots VALUES ('2026-12-22', 'foss-remediation', 'legacy-app', 'r1', 'BUILD_PASSED', 1, 2, 1, 1, 0, 0, 0);
      INSERT INTO findings VALUES ('2026-12-22', 'foss-remediation', 'legacy-app', 'CVE-2022-42889', 'commons-text', 'org.apache.commons:commons-text', '1.9', '1.10.0', 'CRITICAL', 1, 'MINOR_OR_PATCH_UPGRADE', 'EVIDENCE_READY', 1, 1, '2026-12-20', 2);
      INSERT INTO findings VALUES ('2026-12-22', 'foss-remediation', 'legacy-app', 'CVE-2022-1471', 'snakeyaml', 'org.yaml:snakeyaml', '1.33', '2.2', 'CRITICAL', 1, 'MAJOR_UPGRADE_DEEP_DIVE', 'OPEN', 0, 0, '2026-12-20', 2);
    `);
    db.close();

    // 1. Read-only dashboard build succeeds at 0 LLM tokens via safe aliased projection without mutating DB!
    const dash = await buildExecutiveDashboardData(dbPath);
    assert.equal(dash.schemaHealth.reconciled, true);
    assert.equal(dash.schemaHealth.llmInvocations, 0);
    assert.equal(dash.overallKpis.appsScanned, 1);
    assert.equal(dash.overallKpis.totalCves, 2);
    assert.equal(dash.overallKpis.clearedCves, 1);
    assert.equal(dash.overallKpis.openCritical, 1);
    assert.equal(dash.meta.hasValueStreamData, false, 'Must NEVER guess value_stream from org_unit');

    // 2. Writable openCyberLedger heals missing canonical columns even though user_version was already 8!
    const ledger = openCyberLedger(tmp, { readonly: false, dbPath });
    try {
      const cols = new Set(ledger.db.prepare(`PRAGMA table_info(applications)`).all().map((c) => c.name));
      assert.ok(cols.has('value_stream'), 'Writable openCyberLedger must self-heal missing value_stream column');
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v8-2: Foreign flat single-table SQLite triggers Tier 1->2 LLM reconciliation (DDL-only, Policy Fence blocks DROP/hallucinations, caches by fingerprint, recovers runtime no-such-column)', async () => {
  const tmp = mkTmp('foss-v8-foreign-');
  const dbPath = path.join(tmp, 'partner-export.sqlite');
  try {
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE partner_vulns (
        svc_code TEXT,
        cve_ref TEXT,
        pkg_coord TEXT,
        risk_band TEXT,
        remediated_flag TEXT,
        report_dt TEXT,
        secret_customer_note TEXT
      );
      INSERT INTO partner_vulns VALUES ('trade-engine', 'CVE-2024-1111', 'org.yaml:snakeyaml', 'critical', 'no', '2026-12-21', 'CONFIDENTIAL_PII_DO_NOT_SEND');
      INSERT INTO partner_vulns VALUES ('trade-engine', 'CVE-2024-2222', 'org.apache.commons:commons-text', 'high', 'yes', '2026-12-22', 'CONFIDENTIAL_PII_DO_NOT_SEND');
      INSERT INTO partner_vulns VALUES ('fx-gateway', 'CVE-2024-3333', 'axios', 'medium', 'fixed', '2026-12-22', 'CONFIDENTIAL_PII_DO_NOT_SEND');
    `);
    db.close();

    // Direct unit check on Policy Fence blocking DROP, additiveColumns, and hallucinated column
    const roCheck = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const intro = introspectSqliteSchema(roCheck);
      assert.equal(intro.topology, 'FOREIGN_FLAT_SINGLE_TABLE');

      const pkt = buildSchemaReconciliationPacket({ introspection: intro, passNumber: 1 });
      assert.equal(pkt.modelRouting.tier, 'TIER_1_FAST');
      assert.ok(!pkt.compactPromptDigest.includes('CONFIDENTIAL_PII_DO_NOT_SEND'), 'Packet MUST NEVER include row data / PII');

      const badDdl = validateSchemaReconciliationPlan(
        { topology: 'FLAT_SINGLE_TABLE', additiveColumns: [{ table: 'partner_vulns', column: 'x' }], sql: 'DROP TABLE partner_vulns;' },
        intro
      );
      assert.equal(badDdl.valid, false);
      assert.ok(badDdl.violations.some((v) => /forbidden/i.test(v)));

      const badHalluc = validateSchemaReconciliationPlan(
        {
          topology: 'FLAT_SINGLE_TABLE',
          tableMappings: { findings: 'partner_vulns' },
          columnMappings: [{ canonicalTable: 'findings', canonicalColumn: 'finding_id', sourceTable: 'partner_vulns', sourceColumn: 'nonexistent_col', transform: 'IDENTITY' }]
        },
        intro
      );
      assert.equal(badHalluc.valid, false);
      assert.ok(badHalluc.violations.some((v) => /Hallucinated/i.test(v)));
    } finally {
      roCheck.close();
    }

    // End-to-end Tier 1 (rejected by fence) -> Tier 2 (escalated & verified!) reconciliation
    let callCount = 0;
    const seenTiers = [];
    const reasoner = async (packet) => {
      callCount += 1;
      seenTiers.push(packet.modelRouting.tier);
      assert.ok(!packet.compactPromptDigest.includes('CONFIDENTIAL_PII_DO_NOT_SEND'));
      if (callCount === 1) {
        // Attempt unsafe hallucinated column on Pass 1 -> Policy Fence must block & escalate to Tier 2!
        return {
          topology: 'FLAT_SINGLE_TABLE',
          tableMappings: { findings: 'partner_vulns' },
          columnMappings: [{ canonicalTable: 'findings', canonicalColumn: 'finding_id', sourceTable: 'partner_vulns', sourceColumn: 'hallucinated_cve', transform: 'IDENTITY' }]
        };
      }
      return {
        topology: 'FLAT_SINGLE_TABLE',
        tableMappings: { findings: 'partner_vulns' },
        columnMappings: [
          { canonicalTable: 'findings', canonicalColumn: 'application_id', sourceTable: 'partner_vulns', sourceColumn: 'svc_code', transform: 'IDENTITY' },
          { canonicalTable: 'findings', canonicalColumn: 'finding_id', sourceTable: 'partner_vulns', sourceColumn: 'cve_ref', transform: 'IDENTITY' },
          { canonicalTable: 'findings', canonicalColumn: 'package_key', sourceTable: 'partner_vulns', sourceColumn: 'pkg_coord', transform: 'IDENTITY' },
          { canonicalTable: 'findings', canonicalColumn: 'severity', sourceTable: 'partner_vulns', sourceColumn: 'risk_band', transform: 'UPPER' },
          { canonicalTable: 'findings', canonicalColumn: 'cleared', sourceTable: 'partner_vulns', sourceColumn: 'remediated_flag', transform: 'BOOL_INT' },
          { canonicalTable: 'findings', canonicalColumn: 'snapshot_date', sourceTable: 'partner_vulns', sourceColumn: 'report_dt', transform: 'IDENTITY' }
        ]
      };
    };

    const dash1 = await buildExecutiveDashboardData(dbPath, { schemaReasonerCallback: reasoner });
    assert.equal(callCount, 2);
    assert.deepEqual(seenTiers, ['TIER_1_FAST', 'TIER_2_MID'], 'Policy Fence rejection must escalate Tier 1 -> Tier 2');
    assert.equal(dash1.schemaHealth.strategy, 'LLM_RECONCILED');
    assert.equal(dash1.schemaHealth.topology, 'FLAT_SINGLE_TABLE');
    assert.equal(dash1.overallKpis.appsScanned, 2);
    assert.equal(dash1.overallKpis.clearedCves, 2);
    assert.equal(dash1.meta.availableDates.length, 2);

    // Repeat load hits fingerprint cache at 0 LLM tokens!
    let repeatCalls = 0;
    const dash2 = await buildExecutiveDashboardData(dbPath, {
      schemaReasonerCallback: async () => {
        repeatCalls += 1;
        return {};
      }
    });
    assert.equal(repeatCalls, 0, 'Cached verified fingerprint must execute at 0 LLM tokens');
    assert.match(dash2.schemaHealth.strategy, /^CACHED_/);

    // Live runtime `no such column` auto-recovery via executeWithSchemaReconciliation
    const roDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const recovered = await executeWithSchemaReconciliation(roDb, {
        rawSql: 'SELECT finding_id, severity FROM findings',
        canonicalTable: 'findings',
        dbPath,
        readonly: true
      });
      assert.equal(recovered.recovered, true);
      assert.equal(recovered.rows.length, 3);
      assert.equal(recovered.rows[0].finding_id, 'CVE-2024-1111');
    } finally {
      roDb.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v8-3: Zero guessing on Value Streams until explicitly supplemented (CSV overlay & writable map-value-streams)', async () => {
  const tmp = mkTmp('foss-v8-vs-');
  const dbPath = path.join(tmp, 'foss-ledger.sqlite');
  try {
    // 1. Catalog intake keeps valueStream = null when omitted (never copies org_unit!)
    const cat = parseOrgRepoCatalog('git_repo_url,application_id,org_unit\nhttps://git.internal/a.git,app-a,HK-Retail\n');
    assert.equal(cat.apps[0].orgUnit, 'HK-Retail');
    assert.equal(cat.apps[0].valueStream, null, 'Must never guess valueStream from orgUnit');

    // 2. Ledger seeded WITHOUT value_stream & WITHOUT ragPolicy -> zero guessing on BOTH!
    seedCanonicalLedger(dbPath, { withValueStreams: false });
    const dashNoVs = await buildExecutiveDashboardData(dbPath);
    assert.equal(dashNoVs.meta.hasValueStreamData, false);
    assert.equal(dashNoVs.meta.hasRagPolicy, false, 'Must NEVER guess RAG when no senior-aligned policy is supplied');
    assert.equal(dashNoVs.valueStreams.length, 0, 'Must NOT invent value streams when not supplemented');
    assert.equal(dashNoVs.overallKpis.appsScanned, 2);
    assert.equal(dashNoVs.ecosystems.length, 2);
    assert.equal(dashNoVs.ragStatus.configured, false);
    assert.equal(dashNoVs.ragStatus.code, 'UNSET');

    const htmlNoVs = renderExecutiveDashboardHtml(dashNoVs, { mode: 'static' });
    assert.ok(htmlNoVs.includes('Value stream metadata has not been supplemented yet'));
    assert.ok(htmlNoVs.includes('RAG Pending Senior Alignment'));

    // 3. Read-time supplementation via --value-stream-map CSV (still zero guessed RAG until ragPolicy supplied!)
    const mapPath = path.join(tmp, 'value-streams.csv');
    fs.writeFileSync(mapPath, 'application_id,value_stream\npayments-api,HK Payments\nwealth-portal,Wealth Tech\n', 'utf8');
    const parsedMap = parseValueStreamMapFile(mapPath);
    assert.equal(parsedMap.length, 2);

    const dashWithOverlay = await buildExecutiveDashboardData(dbPath, { valueStreamMapPath: mapPath });
    assert.equal(dashWithOverlay.meta.hasValueStreamData, true);
    assert.equal(dashWithOverlay.meta.hasRagPolicy, false);
    assert.equal(dashWithOverlay.valueStreams.length, 2);
    const hkPayNoRag = dashWithOverlay.valueStreams.find((v) => v.valueStream === 'HK Payments');
    assert.equal(hkPayNoRag.rag.code, 'UNSET');

    // 3b. Once seniors align on RAG thresholds (--rag-policy JSON), RAG activates deterministically!
    const ragPolicyPath = path.join(tmp, 'rag-policy.json');
    fs.writeFileSync(
      ragPolicyPath,
      JSON.stringify({ redOpenKevMin: 1, redOpenCriticalMin: 1, amberOpenHighMin: 1, amberBuildVerifiedBelowPct: 95 }),
      'utf8'
    );
    const dashWithRag = await buildExecutiveDashboardData(dbPath, { valueStreamMapPath: mapPath, ragPolicyPath });
    assert.equal(dashWithRag.meta.hasRagPolicy, true);
    const hkPay = dashWithRag.valueStreams.find((v) => v.valueStream === 'HK Payments');
    const wealth = dashWithRag.valueStreams.find((v) => v.valueStream === 'Wealth Tech');
    assert.equal(hkPay.rag.code, 'RED');
    assert.equal(wealth.rag.code, 'GREEN');

    // 4. Persist value streams later via CLI `dashboard map-value-streams`
    const cliMap = spawnSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'dashboard', 'map-value-streams', '--db-path', dbPath, '--map', mapPath],
      { encoding: 'utf8' }
    );
    assert.equal(cliMap.status, 0, cliMap.stderr);
    assert.equal(JSON.parse(cliMap.stdout).updated, 2);

    const dashPersisted = await buildExecutiveDashboardData(dbPath);
    assert.equal(dashPersisted.meta.hasValueStreamData, true);
    assert.equal(dashPersisted.valueStreams.length, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v8-4: Offline Static HTML Export escapes XSS/</script>, zero CDN tags, and writeExecutivePortfolioSummary auto-emits EXECUTIVE_DASHBOARD.html', () => {
  const tmp = mkTmp('foss-v8-static-');
  try {
    const appResults = [
      {
        repoUrl: 'https://git.internal/bank/payments.git',
        appName: 'Payments </script><img src=x onerror=alert(1)>',
        ecosystem: 'java-maven',
        status: 'COMPLETED',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        cves: [
          { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', targetVersion: '1.10.0', severity: 'CRITICAL', track: TRACKS.MINOR_OR_PATCH_UPGRADE, cleared: true, prReady: true }
        ]
      }
    ];
    const metrics = aggregatePortfolioResults(appResults, { runId: 'run-dash-1', concurrency: 4, durationMs: 500 });
    const out = writeExecutivePortfolioSummary(tmp, metrics);
    assert.ok(fs.existsSync(out.executiveDashboardPath), 'EXECUTIVE_DASHBOARD.html must be auto-emitted');
    assert.ok(fs.existsSync(out.archivedExecutiveDashboardPath), 'Archived EXECUTIVE_DASHBOARD.html must exist');

    const html = fs.readFileSync(out.executiveDashboardPath, 'utf8');
    assert.ok(html.includes('data-mode="static"'));
    assert.ok(!html.includes('</script><img'), 'Embedded JSON MUST escape </script> cleanly');
    assert.ok(html.includes('\\u003c/script\\u003e'), 'Escaped script closing tag must be present in JSON payload');
    assert.ok(!/<(?:script|link)[^>]+src=["']https?:\/\//i.test(html), 'Zero external CDN scripts/stylesheets allowed');
    assert.ok(!/<link[^>]+href=["']https?:\/\//i.test(html), 'Zero external CDN CSS/fonts allowed');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v8-5: Live Read-Only SQLite HTTP Server endpoints, security headers, CLI dashboard export/schema-check, and MCP IP boundary', async () => {
  const tmp = mkTmp('foss-v8-live-');
  const dbPath = path.join(tmp, 'foss-ledger.sqlite');
  try {
    seedCanonicalLedger(dbPath, { withValueStreams: true });

    // 1. Live HTTP Server (port 0 = ephemeral)
    const srv = await startExecutiveDashboardServer({ dbPath, port: 0, host: '127.0.0.1' });
    try {
      const rHtml = await fetch(`${srv.url}/`);
      assert.equal(rHtml.status, 200);
      assert.equal(rHtml.headers.get('x-content-type-options'), 'nosniff');
      assert.ok(rHtml.headers.get('content-security-policy'));
      const htmlText = await rHtml.text();
      assert.ok(htmlText.includes('data-mode="live"'));

      const rDash = await fetch(`${srv.url}/api/dashboard`);
      assert.equal(rDash.status, 200);
      const dashJson = await rDash.json();
      assert.equal(dashJson.overallKpis.appsScanned, 2);
      assert.equal(dashJson.meta.hasValueStreamData, true);

      const rVs = await fetch(`${srv.url}/api/value-streams`);
      const vsJson = await rVs.json();
      assert.equal(vsJson.valueStreams.length, 2);

      const rDates = await fetch(`${srv.url}/api/dates`);
      const datesJson = await rDates.json();
      assert.deepEqual(datesJson.availableDates, ['2026-12-20', '2026-12-22']);

      const rApp = await fetch(`${srv.url}/api/apps/payments-api`);
      assert.equal(rApp.status, 200);
      const appJson = await rApp.json();
      assert.equal(appJson.findings.length, 2);

      const r404 = await fetch(`${srv.url}/api/apps/does-not-exist`);
      assert.equal(r404.status, 404);

      const rHealth = await fetch(`${srv.url}/api/schema-health`);
      const healthJson = await rHealth.json();
      assert.equal(healthJson.reconciled, true);

      const rPost = await fetch(`${srv.url}/api/dashboard`, { method: 'POST' });
      assert.equal(rPost.status, 405, 'Server must strictly enforce read-only GET/HEAD');
    } finally {
      await srv.close();
    }

    // 2. CLI dashboard export & schema-check
    const exportPath = path.join(tmp, 'out-dashboard.html');
    const expCli = spawnSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'dashboard', 'export', '--db-path', dbPath, '--out', exportPath],
      { encoding: 'utf8' }
    );
    assert.equal(expCli.status, 0, expCli.stderr);
    assert.ok(fs.existsSync(exportPath));

    const chkCli = spawnSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'dashboard', 'schema-check', '--db-path', dbPath],
      { encoding: 'utf8' }
    );
    assert.equal(chkCli.status, 0, chkCli.stderr);
    assert.equal(JSON.parse(chkCli.stdout).reconciled, true);

    // 3. MCP foss_query actions + IP boundary (keeps FOSS_TOOL_SCHEMAS.length === 10!)
    assert.equal(FOSS_TOOL_SCHEMAS.length, 10);
    const mcpVs = await executeFossTool('foss_query', { action: 'value-streams', dbPath }, tmp);
    assert.equal(mcpVs.hasValueStreamData, true);
    assert.equal(mcpVs.valueStreams.length, 2);

    const mcpPkt = await executeFossTool('foss_query', { action: 'schema-reconcile-packet', dbPath }, tmp);
    assert.equal(mcpPkt.reconciled, true);

    // Verify thin-skill exposure strips schema-reconcile-packet from schema & marks proprietary core-only
    assert.equal(isProprietaryCoreAction('foss_query', 'schema-reconcile-packet'), true);
    assert.equal(isProprietaryCoreAction('foss_query', 'apply-schema-reconciliation'), true);
    const thinQuery = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'all', { exposure: 'thin-skill' }).find((t) => t.name === 'foss_query');
    assert.ok(!thinQuery.inputSchema.properties.action.enum.includes('schema-reconcile-packet'));
    assert.ok(!thinQuery.inputSchema.properties.action.enum.includes('apply-schema-reconciliation'));

    // Verify RAG threshold helper: UNSET by default (never guesses!), evaluates ONLY when policy supplied
    assert.equal(computeRagStatus({ openKev: 5, openCritical: 10 }).code, 'UNSET');
    assert.equal(computeRagStatus({ openKev: 5, openCritical: 10 }).configured, false);
    const agreedPolicy = { redOpenKevMin: 1, redOpenCriticalMin: 1, amberOpenHighMin: 1, amberBuildVerifiedBelowPct: 95, amberClearanceBelowPct: 60 };
    assert.equal(computeRagStatus({ openKev: 0, openCritical: 0, openHigh: 0, buildVerificationPct: 100, clearanceRatePct: 100 }, agreedPolicy).code, 'GREEN');
    assert.equal(computeRagStatus({ openKev: 0, openCritical: 0, openHigh: 2, buildVerificationPct: 100, clearanceRatePct: 80 }, agreedPolicy).code, 'AMBER');
    assert.equal(computeRagStatus({ openKev: 1, openCritical: 0, openHigh: 0, buildVerificationPct: 100, clearanceRatePct: 90 }, agreedPolicy).code, 'RED');
  } finally {
    rmTmp(tmp);
  }
});

test('v8-6: Rich SQLite context harvesting (daily_diffs, llm_invocations, DLQ, codemods, SSVC, aging), 4 presets, custom DashboardSpec & live ?preset= server', async () => {
  const tmp = mkTmp('foss-v8-gen-');
  const dbPath = path.join(tmp, 'foss-ledger.sqlite');
  try {
    seedCanonicalLedger(dbPath, { withValueStreams: false });
    // Seed rich auxiliary SQLite tables (llm_invocations, daily_diffs, dead_letter_queue, verified_codemods, flaky_tests_registry)
    const ledger = openCyberLedger(tmp, { readonly: false, dbPath });
    try {
      ledger.recordLlmInvocation({
        snapshotDate: '2026-12-22',
        applicationId: 'payments-api',
        cveId: 'CVE-2022-1471',
        component: 'test_synthesis',
        modelTier: 'TIER_2_MID',
        modelName: 'tier2-balanced',
        promptTokens: 2000,
        cachedTokens: 1500,
        completionTokens: 600,
        latencyMs: 1400,
        succeeded: true
      });
      ledger.recordFlakyTestObservation({ repoSlug: 'payments-api', testName: 'TimeoutFlakyTest', attemptsToPass: 2 });
      ledger.db.prepare(
        `INSERT INTO daily_diffs (snapshot_date, prev_snapshot_date, task_type, application_id, finding_id, resource_key, diff_type, curr_severity, curr_kev)
         VALUES ('2026-12-22', '2026-12-20', 'foss-remediation', 'payments-api', 'CVE-2022-42889', 'commons-text', 'RESOLVED', 'CRITICAL', 1)`
      ).run();
      ledger.db.prepare(
        `INSERT INTO verified_codemods (rule_id, ecosystem, package_key, from_major, to_major, extensions_json, operations_json, hit_count, created_at, updated_at)
         VALUES ('snakeyaml-2x', 'java-maven', 'org.yaml:snakeyaml', 1, 2, '[".java"]', '[]', 7, '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z')`
      ).run();
    } finally {
      ledger.close();
    }

    // 1. Harvest full rich SQLite context cleanly
    const rich = await extractRichSqliteDashboardContext(dbPath);
    assert.equal(rich.richSqliteExtras.llmRoi.available, true);
    assert.equal(rich.richSqliteExtras.llmRoi.totalCalls, 1);
    assert.ok(rich.richSqliteExtras.llmRoi.cacheSavingsUsd > 0);
    assert.equal(rich.richSqliteExtras.dailyDiff.available, true);
    assert.equal(rich.richSqliteExtras.dailyDiff.summary.RESOLVED, 1);
    assert.equal(rich.richSqliteExtras.operations.flakyTestsQuarantined, 1);
    assert.equal(rich.richSqliteExtras.operations.distilledCodemods.totalReuses, 7);
    assert.ok(rich.packageLeverage.length >= 2);
    assert.ok(rich.ssvcMatrix.ACT >= 1);

    // 2. Render & syntax-check ALL 4 presets (zero external CDN, valid inline JS!)
    for (const presetId of Object.keys(DASHBOARD_PRESETS)) {
      const html = renderCustomDashboardHtml(rich, presetId);
      assert.ok(html.includes(`data-preset="${presetId}"`), `${presetId} missing preset marker`);
      assert.ok(!/<(?:script|link)[^>]+(?:src|href)=["']https?:\/\//i.test(html), `${presetId} must have 0 CDN links`);
      const m = html.match(/<script>([\s\S]*?)<\/script>/);
      assert.ok(m, `${presetId} must include inline script`);
      assert.doesNotThrow(() => new vm.Script(m[1]), `${presetId} inline JS must be syntactically valid`);
    }

    // 3. Declarative custom DashboardSpec JSON validation & HTML export via CLI `dashboard generate`
    const specPath = path.join(tmp, 'board-spec.json');
    const customOut = path.join(tmp, 'HKMA_AUDIT_BOARD.html');
    const customSpec = {
      title: 'HKMA Audit Committee Risk Briefing',
      subtitle: 'Live SQLite KEV aging, SSVC & LLM ROI summary',
      theme: 'cobalt-brief',
      executiveCommentary: ['Tier-1 Quick Wins cover 66% of findings at 0 LLM tokens.', 'Focus engineering review on SnakeYAML 2.x major upgrade.'],
      sections: [
        { id: 'kpi-strip', span: 2 },
        { id: 'ssvc-matrix', span: 1 },
        { id: 'llm-roi-breakdown', span: 1 },
        { id: 'ops-dlq-health', span: 2 }
      ]
    };
    assert.equal(validateCustomDashboardSpec(customSpec).valid, true);
    fs.writeFileSync(specPath, JSON.stringify(customSpec), 'utf8');

    const cliGen = spawnSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'dashboard', 'generate', '--db-path', dbPath, '--spec', specPath, '--out', customOut],
      { encoding: 'utf8' }
    );
    assert.equal(cliGen.status, 0, cliGen.stderr);
    const genRes = JSON.parse(cliGen.stdout);
    assert.equal(genRes.modeUsed, 'CUSTOM_DECLARATIVE_SPEC');
    const genHtml = fs.readFileSync(customOut, 'utf8');
    assert.ok(genHtml.includes('HKMA Audit Committee Risk Briefing'));
    assert.ok(genHtml.includes('Tier-1 Quick Wins cover 66%'));

    // 4. CLI `dashboard presets` & `dashboard context`
    const cliPresets = spawnSync(process.execPath, [path.resolve('harness/cli.mjs'), 'dashboard', 'presets'], { encoding: 'utf8' });
    assert.equal(cliPresets.status, 0, cliPresets.stderr);
    assert.equal(JSON.parse(cliPresets.stdout).widgets.length, 14);

    // 5. Live server `?preset=ciso-risk` & `/api/rich-context`
    const srv = await startExecutiveDashboardServer({ dbPath, port: 0, host: '127.0.0.1' });
    try {
      const rPreset = await fetch(`${srv.url}/?preset=ciso-risk`);
      assert.equal(rPreset.status, 200);
      const presetHtml = await rPreset.text();
      assert.ok(presetHtml.includes('CISO &amp; AppSec Vulnerability Risk Briefing'));

      const rRich = await fetch(`${srv.url}/api/rich-context`);
      assert.equal(rRich.status, 200);
      const richJson = await rRich.json();
      assert.equal(richJson.richSqliteExtras.llmRoi.totalCalls, 1);
      assert.equal(richJson.richSqliteExtras.operations.distilledCodemods.totalReuses, 7);
    } finally {
      await srv.close();
    }
  } finally {
    rmTmp(tmp);
  }
});

test('v8-7: Bounded LLM bespoke dashboard HTML Policy Fence (blocks CDN/eval/bad JS), live SQLite hydration & MCP dashboard-context/dashboard-generate', async () => {
  const tmp = mkTmp('foss-v8-llm-dash-');
  const dbPath = path.join(tmp, 'foss-ledger.sqlite');
  try {
    seedCanonicalLedger(dbPath, { withValueStreams: false });
    const rich = await extractRichSqliteDashboardContext(dbPath);

    // 1. Authoring packet routes to TIER_1_FAST with live SQLite ground-truth KPIs
    const pkt = buildDashboardGenerationPacket({
      richContext: rich,
      userPrompt: 'Build a concise dark-mode one-pager for senior leadership',
      outputMode: 'custom-html'
    });
    assert.equal(pkt.modelRouting.tier, 'TIER_1_FAST');
    assert.ok(pkt.compactPromptDigest.includes('window.__FOSS_SQLITE_CONTEXT__'));
    assert.ok(pkt.compactPromptDigest.includes('appsScanned=2'));

    // 2. Policy Fence blocks external CDN, eval(), external fetch, and broken JS syntax
    const badCdn = validateAndHydrateCustomDashboardHtml(
      '<!DOCTYPE html><html><head><script src="https://cdn.example.com/chart.js"></script></head><body></body></html>',
      rich
    );
    assert.equal(badCdn.valid, false);
    assert.ok(badCdn.violations.some((v) => /Air-Gap/i.test(v)));

    const badEval = validateAndHydrateCustomDashboardHtml(
      '<!DOCTYPE html><html><head></head><body><script>eval("1+1")</script></body></html>',
      rich
    );
    assert.equal(badEval.valid, false);
    assert.ok(badEval.violations.some((v) => /eval/i.test(v)));

    const badSyntax = validateAndHydrateCustomDashboardHtml(
      '<!DOCTYPE html><html><head></head><body><script>function broken( {</script></body></html>',
      rich
    );
    assert.equal(badSyntax.valid, false);
    assert.ok(badSyntax.violations.some((v) => /syntax error/i.test(v)));

    // 3. Clean bespoke LLM HTML passes Policy Fence & gets hydrated with live SQLite JSON context!
    const bespokeHtml = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Bespoke Board View</title></head>
<body>
  <h1 id="hdr"></h1>
  <script>
    const ctx = window.__FOSS_SQLITE_CONTEXT__ || {};
    document.getElementById('hdr').textContent = 'Apps: ' + (ctx.overallKpis ? ctx.overallKpis.appsScanned : 0);
  </script>
</body>
</html>`;
    const outPath = path.join(tmp, 'BESPOKE_BOARD.html');
    const gen = await generateDashboardFromSqlite({
      dbPath,
      outPath,
      userPrompt: 'One-pager board view',
      dashboardAuthorCallback: async () => bespokeHtml
    });
    assert.equal(gen.modeUsed, 'LLM_CUSTOM_HTML_VERIFIED');
    assert.equal(gen.llmInvocations, 1);
    const saved = fs.readFileSync(outPath, 'utf8');
    assert.ok(saved.includes('window.__FOSS_SQLITE_CONTEXT__ = JSON.parse'));
    assert.ok(saved.includes('"appsScanned":2'));

    // 4. MCP foss_query two-step workflow (`dashboard-context` -> `dashboard-generate`)
    const mcpCtx = await executeFossTool(
      'foss_query',
      { action: 'dashboard-context', dbPath, userPrompt: 'Create CISO risk deck', outputMode: 'spec' },
      tmp
    );
    assert.equal(mcpCtx.modelRouting.tier, 'TIER_1_FAST');
    assert.equal(mcpCtx.availableWidgets.length, 14);

    const mcpOut = path.join(tmp, 'MCP_GENERATED_DASHBOARD.html');
    const mcpGen = await executeFossTool(
      'foss_query',
      {
        action: 'dashboard-generate',
        dbPath,
        outPath: mcpOut,
        preset: 'ai-roi-ops',
        title: 'MCP Generated FinOps Console'
      },
      tmp
    );
    assert.ok(fs.existsSync(mcpGen.outPath));
    assert.ok(fs.readFileSync(mcpGen.outPath, 'utf8').includes('MCP Generated FinOps Console'));
  } finally {
    rmTmp(tmp);
  }
});
