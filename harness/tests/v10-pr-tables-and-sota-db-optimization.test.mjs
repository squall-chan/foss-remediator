import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { buildCodeGraphSqlite, getCodeGraphDbPath } from '../lib/code-graph-sqlite.mjs';
import { writeEvidenceBundle } from '../lib/evidence-bundler.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { auditSqliteQueryPlans } from '../lib/sqlite-optimizer.mjs';
import { readReconciledLedgerSnapshot } from '../lib/sqlite-schema-reconciler.mjs';
import { TRACKS } from '../lib/state-machine.mjs';
import { buildTieredPrPackagesForRepo } from '../lib/tiered-pr-packager.mjs';
import { executeFossTool, isProprietaryCoreAction } from '../lib/tool-dispatcher.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('db-sota-1: SQLite Schema v13 enforces SOTA pragmas, WITHOUT ROWID task_latest_snapshots pointer, and ACID triggers', () => {
  const tmpDir = makeTmpDir('foss-db-sota-1-');
  const ledger = openCyberLedger(tmpDir, { readonly: false });
  try {
    const initialHealth = ledger.inspectDatabaseHealth();
    assert.ok(initialHealth.userVersion >= 13, `Expected user_version >= 13, got ${initialHealth.userVersion}`);
    assert.equal(initialHealth.journalMode, 'WAL');
    assert.equal(initialHealth.pageSize, 8192);
    assert.equal(initialHealth.foreignKeys, true);
    assert.equal(initialHealth.tempStore, 2, 'temp_store should be MEMORY (2)');
    assert.equal(initialHealth.autoVacuum, 2, 'auto_vacuum should be INCREMENTAL (2) on fresh DB');
    assert.ok(initialHealth.cacheSizeKiB >= 64000, `Expected >= 64 MiB cache, got ${initialHealth.cacheSizeKiB} KiB`);

    const tblSql = ledger.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'task_latest_snapshots'`)
      .get()?.sql;
    assert.match(String(tblSql || ''), /WITHOUT ROWID/i, 'task_latest_snapshots must be a clustered WITHOUT ROWID table');

    for (const dt of ['2026-12-22', '2026-12-23', '2026-12-24']) {
      ledger.upsertAppResult({
        runId: `run-${dt}`,
        snapshotDate: dt,
        taskType: 'foss-remediation',
        app: {
          applicationId: 'payments-api',
          appName: 'payments-api',
          gitRepoUrl: 'https://github.internal/org/payments-api',
          ecosystem: 'java-maven',
          buildStatus: 'BUILD_PASSED',
          buildVerified: true,
          findings: [
            {
              cveId: 'CVE-2026-1001',
              packageKey: 'org.yaml:snakeyaml',
              installedVersion: '1.33',
              targetVersion: '2.2',
              severity: 'CRITICAL',
              kev: true,
              track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
              status: 'OPEN',
              cleared: false
            }
          ]
        }
      });
    }

    const ptr1 = ledger.db
      .prepare(`SELECT latest_snapshot_date FROM task_latest_snapshots WHERE task_type = 'foss-remediation'`)
      .get();
    assert.equal(ptr1.latest_snapshot_date, '2026-12-24');

    // Direct SQL INSERT should automatically advance task_latest_snapshots via AFTER INSERT trigger
    ledger.db
      .prepare(
        `INSERT INTO app_snapshots (snapshot_date, task_type, application_id, run_id, build_status, build_verified)
         VALUES ('2026-12-25', 'foss-remediation', 'payments-api', 'run-direct', 'BUILD_PASSED', 1)`
      )
      .run();
    const ptr2 = ledger.db
      .prepare(`SELECT latest_snapshot_date FROM task_latest_snapshots WHERE task_type = 'foss-remediation'`)
      .get();
    assert.equal(ptr2.latest_snapshot_date, '2026-12-25');

    // Direct SQL DELETE of newest snapshot should cleanly roll back pointer via AFTER DELETE trigger
    ledger.db.prepare(`DELETE FROM app_snapshots WHERE snapshot_date = '2026-12-25'`).run();
    const ptr3 = ledger.db
      .prepare(`SELECT latest_snapshot_date FROM task_latest_snapshots WHERE task_type = 'foss-remediation'`)
      .get();
    assert.equal(ptr3.latest_snapshot_date, '2026-12-24');
  } finally {
    ledger.close();
  }
});

test('db-sota-2: EXPLAIN QUERY PLAN verifies zero unintended scans, covering/expression/partial indexes, statement cache, predicate pushdown & code-graph indexes', async () => {
  const tmpDir = makeTmpDir('foss-db-sota-2-');
  const ledger = openCyberLedger(tmpDir, { readonly: false });
  try {
    const dates = ['2026-12-20', '2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24'];
    for (const dt of dates) {
      for (let i = 1; i <= 10; i++) {
        ledger.upsertAppResult({
          runId: `run-${dt}`,
          snapshotDate: dt,
          taskType: 'foss-remediation',
          app: {
            applicationId: `App-${i}`,
            appName: `App-${i}`,
            gitRepoUrl: `https://github.internal/org/app-${i}`,
            ecosystem: i % 2 === 0 ? 'node-npm' : 'java-maven',
            orgUnit: i <= 5 ? 'Payments' : 'Wealth',
            buildStatus: 'BUILD_PASSED',
            buildVerified: true,
            findings: [
              {
                cveId: `CVE-2026-000${i}`,
                packageKey: `com.vendor:lib-${i}`,
                installedVersion: '1.0.0',
                targetVersion: i % 3 === 0 ? null : '1.0.5',
                iqMinFixVersion: '1.0.5',
                internalLatestVersion: i % 3 === 0 ? '1.0.2' : '1.0.5',
                internalMeetsAdvisoryMin: i % 3 !== 0,
                externalFixVersion: i % 3 === 0 ? '1.0.5' : null,
                externalFixUrl: i % 3 === 0 ? `https://central.sonatype.com/artifact/com.vendor/lib-${i}/1.0.5` : null,
                externalFixRecordOnly: i % 3 === 0,
                severity: i <= 3 ? 'CRITICAL' : 'HIGH',
                kev: i <= 2,
                track: i % 3 === 0 ? TRACKS.NO_FIX_REMEDIATION_PLAN : TRACKS.MINOR_OR_PATCH_UPGRADE,
                status: i % 2 === 0 ? 'VERIFIED' : 'OPEN',
                cleared: i % 2 === 0
              }
            ]
          }
        });
      }
    }

    // Exercise prepared statement cache via repeated hot queries
    for (let k = 0; k < 3; k++) {
      const bd = ledger.queryAppVulnerabilityBreakdown({ taskType: 'foss-remediation' });
      assert.equal(bd.snapshotDate, '2026-12-24');
      assert.equal(bd.totalApps, 10);
      const hits = ledger.searchFindingAcrossOrg({ findingId: 'cve-2026-0001', onlyOpen: true });
      assert.equal(hits.affectedAppCount, 1);
      const latest = ledger.queryLatestByApp({ applicationId: 'app-1' });
      assert.equal(latest.totalApps, 1);
    }

    const maint = ledger.optimizeDatabase({ fullAnalyze: true, walCheckpoint: true });
    assert.equal(maint.skipped, false);
    assert.ok(maint.actions.includes('ANALYZE'));
    assert.ok(maint.actions.includes('PRAGMA_OPTIMIZE'));

    const health = ledger.inspectDatabaseHealth({ snapshotDate: '2026-12-24' });
    assert.equal(health.hasSqliteStat1, true, 'ANALYZE must populate sqlite_stat1');
    assert.ok(health.stat1Entries > 0);
    assert.ok(health.preparedStmtCache.hits > 0, 'Prepared statement cache must record hits on repeated queries');
    assert.equal(
      health.queryPlanAudit.allIndexed,
      true,
      `Every canonical hot query must execute via B-tree indexes with zero unexpected full table scans: ${JSON.stringify(health.queryPlanAudit.queries, null, 2)}`
    );
    assert.ok(health.queryPlanAudit.coveringIndexCount >= 3, 'Expected >= 3 covering-index query plans');

    const byName = Object.fromEntries(health.queryPlanAudit.queries.map((q) => [q.name, q]));
    assert.match(byName.findings_by_app_case_insensitive.planSteps.join(' '), /idx_findings_date_task_app_lower/);
    assert.match(byName.findings_by_cve_case_insensitive.planSteps.join(' '), /idx_findings_date_task_id_upper/);
    assert.match(byName.findings_open_kev_partial.planSteps.join(' '), /idx_findings_kev_open/);
    assert.match(byName.findings_external_record_only_partial.planSteps.join(' '), /idx_findings_external_only/);
    assert.match(byName.findings_advisory_gap_partial.planSteps.join(' '), /idx_findings_advisory_gap/);
    assert.match(byName.app_snapshots_kpi_covering.planSteps.join(' '), /USING COVERING INDEX idx_app_snapshots_kpi_cover/);
    assert.match(byName.memory_strategies_active_partial.planSteps.join(' '), /USING COVERING INDEX idx_mem_strat_active_hot/);
    assert.match(byName.v_latest_app_vulnerability_breakdown.planSteps.join(' '), /SEARCH latest USING PRIMARY KEY/);
    assert.match(byName.v_latest_app_vulnerability_breakdown.planSteps.join(' '), /USING COVERING INDEX idx_findings_breakdown_cover/);

    // Verify canonical predicate pushdown in readReconciledLedgerSnapshot loads ONLY active snapshot's findings (10, not 50!)
    const reconciled = await readReconciledLedgerSnapshot(ledger.dbPath, {
      snapshotDate: '2026-12-24',
      taskType: 'foss-remediation',
      readonly: true
    });
    assert.equal(reconciled.snapshotDate, '2026-12-24');
    assert.equal(reconciled.availableDates.length, 5, 'Should preserve all 5 snapshot dates for trend chart');
    assert.equal(reconciled.allAppSnapshots.length, 50, 'Should retain lightweight app_snapshots trend history');
    assert.equal(reconciled.findings.length, 10, 'Active snapshot should have 10 findings');
    assert.equal(
      reconciled.allFindings.length,
      10,
      'Canonical predicate pushdown must NOT pull all 5 days (50 rows) of historical findings into RAM'
    );

    // Verify private MCP `foss_query(action: "db-health")` works & is fenced as proprietary core-only
    assert.equal(isProprietaryCoreAction('foss_query', 'db-health'), true);
    const mcpHealth = await executeFossTool('foss_query', {
      action: 'db-health',
      dbPath: ledger.dbPath,
      snapshotDate: '2026-12-24'
    });
    assert.equal(mcpHealth.queryPlanAudit.allIndexed, true);
  } finally {
    ledger.close();
  }

  // Verify `code-graph.sqlite` reverse-BFS edge query uses covering index `idx_cg_edges_dst`
  const repoDir = makeTmpDir('foss-cg-sota-');
  fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'src', 'Service.java'),
    `package com.bank;
import org.yaml.snakeyaml.Yaml;
public class Service {
  public Object parse(String raw) { return new Yaml().load(raw); }
  public Object handle(String raw) { return parse(raw); }
}\n`,
    'utf8'
  );
  buildCodeGraphSqlite(repoDir, { ecosystem: 'java-maven' });
  const cgDb = new DatabaseSync(getCodeGraphDbPath(repoDir), { readOnly: true });
  try {
    const cgAudit = auditSqliteQueryPlans(cgDb, [
      {
        name: 'code_edges_reverse_bfs',
        sql: "SELECT src_symbol_id FROM code_edges WHERE dst_symbol_id = ? AND edge_type = 'CALLS'",
        params: [1]
      },
      {
        name: 'code_edges_forward_bfs',
        sql: "SELECT dst_symbol_id FROM code_edges WHERE src_symbol_id = ? AND edge_type = 'CALLS'",
        params: [1]
      }
    ]);
    assert.equal(cgAudit.allIndexed, true);
    assert.equal(cgAudit.coveringIndexCount, 2, 'Both forward and reverse code_edges lookups must be COVERING INDEX scans');
  } finally {
    cgDb.close();
  }
});

test('pr-table-1: ALL PR descriptions (evidence-bundler, 3-tier packager, and standalone lite-package) ALWAYS use GFM Markdown tables to highlight changes', async () => {
  // 1. Per-CVE evidence-bundler PR_DESCRIPTION.md
  const repoDir = makeTmpDir('foss-pr-table-ev-');
  const ev = writeEvidenceBundle(repoDir, 'CVE-2022-1471', {
    packageKey: 'org.yaml:snakeyaml',
    installedVersion: '1.33',
    targetVersion: '2.2',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    severity: 'CRITICAL',
    status: 'VERIFIED',
    buildVerified: true,
    buildStatus: 'BUILD_PASSED',
    reachability: { status: 'REACHABLE', evidence: [{ file: 'src/PolicyLoader.java', line: 44 }] },
    architecturalImpact: {
      reachabilityStatus: 'REACHABLE',
      riskTier: 'HIGH',
      structuralBlastScore: 14,
      sinkFiles: ['src/PolicyLoader.java'],
      directCallers: ['src/PolicyController.java'],
      transitiveCallers: [],
      transitiveParents: [],
      reachingEndpoints: [{ endpoint: 'POST /api/policies', file: 'src/PolicyController.java' }],
      blastRadiusWhy: ['Direct deserialization sink reachable from public HTTP endpoint'],
      mermaidDiagram: 'flowchart LR\n  A[PolicyController] --> B[PolicyLoader]',
      fmea: [],
      callPaths: [
        {
          entryPoint: 'POST /api/policies',
          hops: ['src/PolicyController.java', 'src/PolicyLoader.java'],
          sinkFile: 'src/PolicyLoader.java',
          sinkLine: 44,
          sinkSymbol: 'Yaml.load',
          whyAffected: 'Direct Yaml.load invocation'
        }
      ]
    },
    blastRadius: {
      passed: true,
      nonTestFiles: ['pom.xml', 'src/PolicyLoader.java'],
      testFiles: ['src/test/PolicyLoaderCveTest.java'],
      netChangedLines: 24,
      sealedViolations: []
    }
  });
  const evPrMd = fs.readFileSync(ev.prDescriptionPath, 'utf8');
  assert.deepEqual(validateMarkdownFormat(evPrMd).errors, [], 'Per-CVE PR_DESCRIPTION.md must be strictly valid GFM');
  assert.match(evPrMd, /\| CVE ID \| Package \(FQN\) \| Track \| Change \(From -> To\) \|/);
  assert.match(evPrMd, /\| Category \| File Path\(s\) \| Count \| Policy Limit \| Gate \|/);
  assert.match(evPrMd, /\| Entry Point \| Affected Sink \(`file:line`\) \| Impact Rationale \|/);
  assert.match(evPrMd, /\| Verification Gate \/ Principle \| Status \| Grounded Evidence \|/);

  // 2. 3-Tier PR Packager PR_DESCRIPTION.md for Tier 1, Tier 2, and Tier 3
  const wsRoot = makeTmpDir('foss-pr-table-ws-');
  const tierRes = await buildTieredPrPackagesForRepo({
    repoUrl: 'https://github.internal/org/demo-service',
    repoSlug: 'demo-service',
    ecosystem: 'java-maven',
    branch: 'main',
    workspaceOutputRoot: wsRoot,
    compress: false,
    findings: [
      {
        cveId: 'CVE-2024-25710',
        packageKey: 'org.apache.commons:commons-compress',
        installedVersion: '1.24.0',
        targetVersion: '1.26.2',
        severity: 'HIGH',
        track: TRACKS.MINOR_OR_PATCH_UPGRADE,
        status: 'VERIFIED',
        cleared: true
      },
      {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        severity: 'CRITICAL',
        track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
        status: 'MAJOR_UPGRADE_READY'
      },
      {
        cveId: 'CVE-2026-9999',
        packageKey: 'com.vendor:legacy-eol',
        installedVersion: '1.2.0',
        targetVersion: null,
        externalFixVersion: '1.4.0',
        externalFixUrl: 'https://central.sonatype.com/artifact/com.vendor/legacy-eol/1.4.0',
        severity: 'HIGH',
        track: TRACKS.NO_FIX_REMEDIATION_PLAN,
        status: 'PROPOSAL_READY_GR008'
      }
    ],
    baseFiles: { 'pom.xml': '<project/>' },
    tier1Files: { 'pom.xml': '<project><!-- t1 --></project>' },
    tier2Files: { 'src/PolicyLoader.java': 'class PolicyLoader {}' },
    tier3Files: { 'docs/EOL.md': '# EOL' },
    tier1BuildStatus: 'BUILD_PASSED',
    tier2BuildStatus: 'BUILD_PASSED',
    tier3BuildStatus: 'BUILD_PASSED'
  });

  const guideMd = fs.readFileSync(path.join(tierRes.workspaceOutputDir, 'REPO_TIERED_REMEDIATION_GUIDE.md'), 'utf8');
  assert.match(guideMd, /PR Description \(Table\)/);
  for (const tierDirName of ['tier-1-quick-wins', 'tier-2-track-d-major', 'tier-3-track-e-nofix-eol']) {
    const p = path.join(tierRes.workspaceOutputDir, tierDirName, 'PR_DESCRIPTION.md');
    assert.ok(fs.existsSync(p), `Missing PR_DESCRIPTION.md in ${tierDirName}`);
    const content = fs.readFileSync(p, 'utf8');
    assert.deepEqual(validateMarkdownFormat(content).errors, [], `${tierDirName}/PR_DESCRIPTION.md must pass strict GFM validation`);
    assert.match(content, /\| Attribute \| Value \|/);
    assert.match(content, /\| Category \| File Path \| Package Location \|/);
    assert.match(content, /\| Gate \/ Verification Check \| Status \| Evidence \/ Notes \|/);
    if (tierDirName === 'tier-3-track-e-nofix-eol') {
      assert.match(content, /External Fix \(Record-Only — NOT Applied\)/);
      assert.match(content, /1\.4\.0/);
    } else {
      assert.match(content, /\| Fully Qualified Package Name \| Type \| Upgrade \/ Action \| Change \(From -> To\) \|/);
    }
  }

  // 3. Standalone OpenCode Kit lite-package.mjs PR_DESCRIPTION.md table format
  const gitRepo = makeTmpDir('foss-pr-table-lite-');
  const gitOut = makeTmpDir('foss-pr-table-lite-out-');
  spawnSync('git', ['init'], { cwd: gitRepo });
  spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: gitRepo });
  spawnSync('git', ['config', 'user.name', 'Test'], { cwd: gitRepo });
  fs.writeFileSync(path.join(gitRepo, 'pom.xml'), '<project><version>1.0.0</version></project>\n', 'utf8');
  spawnSync('git', ['add', '.'], { cwd: gitRepo });
  spawnSync('git', ['commit', '-m', 'init'], { cwd: gitRepo });
  fs.writeFileSync(path.join(gitRepo, 'pom.xml'), '<project><version>1.0.1</version></project>\n', 'utf8');
  spawnSync('git', ['add', '.'], { cwd: gitRepo });
  spawnSync('git', ['commit', '-m', 't1'], { cwd: gitRepo });

  const triagePath = path.join(gitRepo, 'triage.json');
  fs.writeFileSync(
    triagePath,
    JSON.stringify({
      findings: [
        {
          cveId: 'CVE-2024-25710',
          packageKey: 'org.apache.commons:commons-compress',
          ecosystem: 'java-maven',
          installedVersion: '1.24.0',
          selectedVersion: '1.26.2',
          tier: 'TIER_1',
          track: 'MINOR_OR_PATCH_UPGRADE',
          ssvc: 'Attend'
        }
      ]
    }),
    'utf8'
  );

  const litePkgMod = await import(
    `file:///${path
      .resolve('packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-package.mjs')
      .replace(/\\/g, '/')}`
  );
  const liteRes = litePkgMod.exportTierLite({
    repoDir: gitRepo,
    tier: '1',
    baseRef: 'HEAD~1',
    outRoot: gitOut,
    triageJsonPath: triagePath
  });
  assert.equal(liteRes.ok, true);
  assert.ok(fs.existsSync(liteRes.prDescriptionPath), 'lite-package must emit PR_DESCRIPTION.md');
  const litePrMd = fs.readFileSync(liteRes.prDescriptionPath, 'utf8');
  assert.match(litePrMd, /\| Fully Qualified Package Name \| Ecosystem \| Action \/ Track \| Change \(From -> To\) \|/);
  assert.match(litePrMd, /\| File Path \| Category \| Verification Artifact \|/);
  assert.match(litePrMd, /\| Gate \| Status \| Evidence \|/);
  const liteReportMd = fs.readFileSync(liteRes.reportPath, 'utf8');
  assert.match(liteReportMd, /\| File Path \| Category \| Destination \|/);
});

test('compat-1: install-global.mjs and coding-agent docs explicitly skip incompatible packages (OpenCode v1 cannot use OpenCode v2 plugins)', () => {
  const cfgHome = makeTmpDir('foss-compat-install-');
  const installScript = path.resolve('scripts/install-global.mjs');

  // 1. Install v2 first so stale v2 plugin artifacts exist
  const v2Res = spawnSync(process.execPath, [installScript, '--target', 'opencode-v2', '--config-home', cfgHome], {
    encoding: 'utf8'
  });
  assert.equal(v2Res.status, 0, v2Res.stderr);
  const v2Json = JSON.parse(v2Res.stdout);
  assert.equal(v2Json.pluginVersion, 'v2');
  assert.ok(
    v2Json.skippedIncompatiblePackages.some((p) => p.package === 'packages/opencode-v1-foss-guardrail'),
    'opencode-v2 install must explicitly list opencode-v1-foss-guardrail as skipped incompatible'
  );
  assert.ok(fs.existsSync(path.join(cfgHome, 'opencode', 'plugins', 'foss-guardrail.ts')));

  // 2. Installing opencode-v1 MUST explicitly skip v2 plugin AND auto-clean stale v2 plugin artifacts!
  const v1Res = spawnSync(process.execPath, [installScript, '--target', 'opencode-v1', '--config-home', cfgHome], {
    encoding: 'utf8'
  });
  assert.equal(v1Res.status, 0, v1Res.stderr);
  const v1Json = JSON.parse(v1Res.stdout);
  assert.equal(v1Json.pluginVersion, 'v1.19.x');
  assert.ok(
    v1Json.skippedIncompatiblePackages.some(
      (p) => p.package === 'packages/opencode-foss-guardrail' && /INCOMPATIBLE with OpenCode v1/i.test(p.reason)
    ),
    'opencode-v1 install must explicitly skip OpenCode v2 plugin with incompatibility reason'
  );
  assert.equal(
    fs.existsSync(path.join(cfgHome, 'opencode', 'plugins', 'foss-guardrail.ts')),
    false,
    'opencode-v1 install must remove stale incompatible v2 plugin entry'
  );
  assert.ok(fs.existsSync(path.join(cfgHome, 'opencode', 'plugin', 'foss-guardrail.ts')));

  // 3. Verify explicit agent instructions exist in AGENTS.md, docs/INSTALLATION.md, and plugin READMEs
  const agentsMd = fs.readFileSync(path.resolve('AGENTS.md'), 'utf8');
  const installMd = fs.readFileSync(path.resolve('docs/INSTALLATION.md'), 'utf8');
  const v2Readme = fs.readFileSync(path.resolve('packages/opencode-foss-guardrail/README.md'), 'utf8');
  const v1Readme = fs.readFileSync(path.resolve('packages/opencode-v1-foss-guardrail/README.md'), 'utf8');
  for (const [label, text] of [
    ['AGENTS.md', agentsMd],
    ['docs/INSTALLATION.md', installMd],
    ['packages/opencode-foss-guardrail/README.md', v2Readme],
    ['packages/opencode-v1-foss-guardrail/README.md', v1Readme]
  ]) {
    assert.match(text, /OpenCode v1.*cannot|CANNOT.*OpenCode v2/i, `${label} must state OpenCode v1 cannot use OpenCode v2 plugins`);
    assert.match(text, /SKIP/i, `${label} must instruct coding agents to skip incompatible packages`);
  }
});
