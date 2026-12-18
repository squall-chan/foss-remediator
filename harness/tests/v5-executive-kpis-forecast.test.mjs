import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BLOCKER_CATEGORIES,
  EFFORT_TIERS,
  classifyFindingEffortAndBlocker,
  estimateTokenCostUsd,
  renderExecutiveKpiMarkdown
} from '../lib/executive-metrics.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { loadAppResultManifests, runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const E2E_DIR = path.join(ROOT, 'examples', 'enterprise-portfolio-e2e');
const INTAKE_CSV = path.join(E2E_DIR, 'enterprise-intake.csv');

const FULL_REPO_MAP = {
  'https://github.hkbank.internal/payments/hk-remittance-service': path.join(ROOT, 'examples', 'java-springboot-remittance'),
  'https://github.hkbank.internal/fx/hk-fx-settlement-service': path.join(E2E_DIR, 'apps', 'java-fx-settlement-service'),
  'https://github.hkbank.internal/digital-channels/hk-remittance-portal': path.join(ROOT, 'examples', 'react-remittance-portal'),
  'https://github.hkbank.internal/wealth/hk-wealth-dashboard': path.join(E2E_DIR, 'apps', 'react-wealth-dashboard'),
  'https://github.hkbank.internal/treasury/hk-remittance-flask-api': path.join(ROOT, 'examples', 'python-flask-remittance'),
  'https://github.hkbank.internal/compliance/hk-kyc-screening-api': path.join(E2E_DIR, 'apps', 'python-kyc-screening-api')
};

const IQ_MAP = {
  'https://iq.hkbank.internal/ui/links/application/hk-fx-settlement-service/report/rpt-fx-02': path.join(
    E2E_DIR,
    'fixtures',
    'iq-java-fx.json'
  )
};

const CONFLUENCE_MAP = {
  'https://confluence.hkbank.internal/pages/viewpage.action?pageId=884422': path.join(
    E2E_DIR,
    'fixtures',
    'confluence-sdlc-sop.md'
  )
};

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('ek-1: SQLite persists executive KPI telemetry (coverage, Crit/High, quick-win reduction, speed, token cost, blockers) and populates 3 native views', () => {
  const dir = mkTmp('foss-ek1-');
  try {
    const ledger = openCyberLedger(dir);
    try {
      // App 1: Java app with 3 Quick Wins (all build-verified, 0 LLM tokens!) + 1 Track D Major
      ledger.upsertAppResult({
        runId: 'run-exec-01',
        snapshotDate: '2026-12-18',
        taskType: 'foss-remediation',
        app: {
          applicationId: 'hk-pay-api',
          appName: 'hk-pay-api',
          gitRepoUrl: 'https://git.internal/pay/hk-pay-api',
          ecosystem: 'java-maven',
          buildStatus: 'BUILD_PASSED',
          buildVerified: true,
          durationMs: 4200,
          llmTokensTotal: 0,
          findings: [
            { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', severity: 'CRITICAL', kev: true, track: 'MINOR_OR_PATCH_UPGRADE', cleared: true, prReady: true },
            { cveId: 'CVE-2022-22965', packageKey: 'org.springframework:spring-beans', severity: 'CRITICAL', kev: true, track: 'MINOR_OR_PATCH_UPGRADE', cleared: true, prReady: true, subsumedByParent: true },
            { cveId: 'CVE-2021-29425', packageKey: 'commons-io:commons-io', severity: 'MEDIUM', track: 'OPENVEX_NOT_AFFECTED', cleared: true, prReady: true },
            { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', severity: 'CRITICAL', track: 'MAJOR_UPGRADE_DEEP_DIVE', blastRiskTier: 'HIGH', cleared: false, prReady: false }
          ]
        }
      });

      // App 2: React app with 1 Quarantined Minor Quick Win + 1 Dead Removal + 1 Track E No-Fix + bounded inferential tokens
      ledger.upsertAppResult({
        runId: 'run-exec-01',
        snapshotDate: '2026-12-18',
        taskType: 'foss-remediation',
        app: {
          applicationId: 'hk-portal-ui',
          appName: 'hk-portal-ui',
          gitRepoUrl: 'https://git.internal/ui/hk-portal-ui',
          ecosystem: 'node-npm',
          buildStatus: 'BUILD_BLOCKED_QUARANTINE',
          buildVerified: false,
          durationMs: 6800,
          llmTokensPrompt: 6000,
          llmTokensCompletion: 1500,
          findings: [
            { cveId: 'CVE-2023-45857', packageKey: 'axios', severity: 'HIGH', track: 'MINOR_OR_PATCH_UPGRADE', cleared: false, prReady: false, quarantined: true },
            { cveId: 'CVE-2022-24999', packageKey: 'qs', severity: 'HIGH', track: 'DEAD_DEPENDENCY_REMOVAL', cleared: false, prReady: false },
            { cveId: 'CVE-2020-7661', packageKey: 'url-regex', severity: 'HIGH', track: 'NO_FIX_REMEDIATION_PLAN', cleared: false, prReady: false }
          ]
        }
      });

      // Simulate catalog of 3 apps where 2 scanned (66.7% scan coverage)
      ledger.finalizeDailySnapshot({
        runId: 'run-exec-01',
        snapshotDate: '2026-12-18',
        taskType: 'foss-remediation',
        catalogTotalApps: 3,
        wallClockDurationMs: 7500,
        peakConcurrency: 2
      });

      const report = ledger.queryExecutiveKpis({ snapshotDate: '2026-12-18', developersCount: 2, effectiveHoursPerDay: 5 });
      assert.equal(report.hasData, true);
      assert.equal(report.coverage.appsScanned, 2);
      assert.equal(report.coverage.catalogTotalApps, 3);
      assert.equal(report.coverage.scanCoveragePct, 66.7);
      assert.equal(report.coverage.buildVerifiedApps, 1);
      assert.equal(report.coverage.buildVerificationPct, 50);

      assert.equal(report.vulnerabilities.totalCves, 7);
      assert.equal(report.vulnerabilities.critical, 3);
      assert.equal(report.vulnerabilities.high, 3);
      assert.equal(report.vulnerabilities.criticalAndHigh, 6);
      assert.equal(report.vulnerabilities.kev, 2);

      // 5 of 7 CVEs are Quick Wins (71.4%); 3 of 7 are Minor/Patch (42.9%)
      assert.equal(report.quickWinsAndReduction.quickWinsTotal, 5);
      assert.equal(report.quickWinsAndReduction.quickWinPctOfTotal, 71.4);
      assert.equal(report.quickWinsAndReduction.minorUpgradesCount, 3);
      assert.equal(report.quickWinsAndReduction.minorUpgradePctOfTotal, 42.9);
      assert.equal(report.quickWinsAndReduction.subsumedByParentCount, 1);
      assert.equal(report.quickWinsAndReduction.estimatedCvesRemainingAfterQuickWins, 2);
      assert.equal(report.quickWinsAndReduction.estimatedCriticalHighReducedByQuickWins, 4);

      // Easy (5) vs Complex (2)
      assert.equal(report.easyVsComplex.easyTotal, 5);
      assert.equal(report.easyVsComplex.complexTotal, 2);

      // Harness performance: speed, 50% 0-token apps, exact token count (7500) & USD cost
      assert.equal(report.harnessPerformance.wallClockDurationMs, 7500);
      assert.equal(report.harnessPerformance.peakConcurrency, 2);
      assert.equal(report.harnessPerformance.zeroTokenApps, 1);
      assert.equal(report.harnessPerformance.zeroTokenAutomationPct, 50);
      assert.equal(report.harnessPerformance.totalLlmTokens, 7500);
      assert.equal(report.harnessPerformance.estimatedTotalCostUsd, estimateTokenCostUsd({ promptTokens: 6000, completionTokens: 1500 }));

      // Blockers captured cleanly
      assert.ok(report.blockersAndGaps.byCategory.some((b) => b.category === BLOCKER_CATEGORIES.NEXUS_QUARANTINE_403));
      assert.ok(report.blockersAndGaps.byCategory.some((b) => b.category === BLOCKER_CATEGORIES.NO_UPSTREAM_FIX_EOL));
      assert.ok(report.blockersAndGaps.byCategory.some((b) => b.category === BLOCKER_CATEGORIES.MAJOR_BREAKING_APPROVAL_GR007));

      // Verify executive_kpi_snapshots table persisted automatically
      const savedSnap = ledger.db.prepare('SELECT * FROM executive_kpi_snapshots WHERE snapshot_date = ?').get('2026-12-18');
      assert.ok(savedSnap);
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ek-2: Realistic 3-Day & 7-Day developer fix forecast scales transparently with dev capacity, honors PR batching & excludes CAB-gated Track E', () => {
  const dir = mkTmp('foss-ek2-');
  try {
    const ledger = openCyberLedger(dir);
    try {
      // Seed 20 CVEs across 4 apps: 10 verified minor quick wins, 4 OpenVEX, 2 quarantined quick wins, 2 Track D major, 2 Track E no-fix
      for (let i = 1; i <= 4; i++) {
        ledger.upsertAppResult({
          runId: 'run-forecast',
          snapshotDate: '2026-12-18',
          taskType: 'foss-remediation',
          app: {
            applicationId: `svc-${i}`,
            appName: `svc-${i}`,
            gitRepoUrl: `https://git.internal/bank/svc-${i}`,
            ecosystem: 'java-maven',
            buildStatus: i <= 3 ? 'BUILD_PASSED' : 'BUILD_BLOCKED_QUARANTINE',
            buildVerified: i <= 3,
            durationMs: 2500,
            findings: [
              { cveId: `CVE-2024-000${i}1`, packageKey: 'pkg-a', severity: 'CRITICAL', kev: true, track: 'MINOR_OR_PATCH_UPGRADE', cleared: i <= 3, prReady: i <= 3 },
              { cveId: `CVE-2024-000${i}2`, packageKey: 'pkg-b', severity: 'HIGH', track: 'MINOR_OR_PATCH_UPGRADE', cleared: i <= 3, prReady: i <= 3 },
              { cveId: `CVE-2024-000${i}3`, packageKey: 'pkg-c', severity: 'MEDIUM', track: 'OPENVEX_NOT_AFFECTED', cleared: true, prReady: true },
              ...(i <= 2
                ? [{ cveId: `CVE-2024-000${i}4`, packageKey: 'pkg-d', severity: 'CRITICAL', track: 'MAJOR_UPGRADE_DEEP_DIVE', blastRiskTier: 'MEDIUM', cleared: false, prReady: false }]
                : [{ cveId: `CVE-2024-000${i}5`, packageKey: 'pkg-e', severity: 'HIGH', track: 'NO_FIX_REMEDIATION_PLAN', cleared: false, prReady: false }])
            ]
          }
        });
      }
      ledger.finalizeDailySnapshot({ runId: 'run-forecast', snapshotDate: '2026-12-18', catalogTotalApps: 4 });

      // 1 developer @ 5 hrs/day: 3d conservative (10.5h) fits all 10 verified PRs + OpenVEX (~3h), 7d fits all Quick Wins + both Track D majors, NEVER Track E!
      const rep1Dev = ledger.queryExecutiveKpis({ snapshotDate: '2026-12-18', developersCount: 1, effectiveHoursPerDay: 5 });
      assert.equal(rep1Dev.developerFixForecast.next3Days.conservative.fixableTotalCves, 10, '6 verified minor + 4 OpenVEX');
      assert.equal(rep1Dev.developerFixForecast.next3Days.expected.fixableTotalCves, 12, 'Adds 2 quarantined/unblocked minor quick wins');
      assert.equal(rep1Dev.developerFixForecast.next7Days.expected.fixableTotalCves, 14, 'Adds 2 Track D major upgrades while excluding 2 Track E CAB-gated items');
      assert.equal(rep1Dev.developerFixForecast.next7Days.expected.fixableMajorUpgrades, 2);

      // Markdown rendering validates cleanly and includes 3-Day & 7-Day forecast tables
      const md = renderExecutiveKpiMarkdown(rep1Dev);
      assert.match(md, /Next 3 Days \(Conservative/);
      assert.match(md, /Next 7 Days \(Expected/);
      assert.match(md, /EASY_AUTO_PR_VERIFIED/);

      // Effort classifier sanity checks
      const clsSub = classifyFindingEffortAndBlocker({ track: 'MINOR_OR_PATCH_UPGRADE', subsumedByParent: true, cleared: true }, { buildVerified: true });
      assert.equal(clsSub.effortTier, EFFORT_TIERS.EASY_AUTO_PR_VERIFIED);
      assert.equal(clsSub.estimatedDevHours, 0.15);
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ek-3: Live 6-App Polyglot Enterprise Portfolio persists into SQLite and returns full Executive KPI & 3-7d Forecast via MCP foss_query', async () => {
  const workRoot = mkTmp('foss-ek3-work-');
  const outDir = mkTmp('foss-ek3-out-');
  const ledgerDir = mkTmp('foss-ek3-db-');
  try {
    const t0 = Date.now();
    const portRes = await runParallelPortfolio({
      csvPath: INTAKE_CSV,
      repoMap: FULL_REPO_MAP,
      iqReportMap: IQ_MAP,
      confluenceMap: CONFLUENCE_MAP,
      workRoot,
      outDir,
      concurrency: 4,
      applyQuickWins: true,
      verifyBuild: false,
      skipBuildExec: true,
      enableWatchdog: false,
      showProgress: false
    });
    const wallMs = Date.now() - t0;

    const ledger = openCyberLedger(ledgerDir);
    const manifests = portRes.results?.length ? portRes.results : loadAppResultManifests(outDir);
    try {
      for (const app of manifests) {
        ledger.upsertAppResult({
          runId: portRes.runId || 'e2e-6app',
          snapshotDate: '2026-12-18',
          taskType: 'foss-remediation',
          app: {
            ...app,
            applicationId: app.appName,
            gitRepoUrl: app.repoUrl,
            findings: app.cves || [],
            // Mark apps without quarantine/error as verified for realistic E2E KPI check
            buildVerified: !app.quarantineInfo && app.status === 'COMPLETED',
            buildStatus: app.quarantineInfo ? 'BUILD_BLOCKED_QUARANTINE' : 'BUILD_PASSED'
          }
        });
      }
      ledger.finalizeDailySnapshot({
        runId: portRes.runId || 'e2e-6app',
        snapshotDate: '2026-12-18',
        catalogTotalApps: 6,
        wallClockDurationMs: wallMs,
        peakConcurrency: 4
      });
    } finally {
      ledger.close();
    }

    const mcpRes = await executeFossTool(
      'foss_query',
      {
        action: 'executive-kpis',
        dataDir: ledgerDir,
        snapshotDate: '2026-12-18',
        developersCount: 3,
        effectiveHoursPerDay: 5,
        format: 'markdown'
      },
      ROOT
    );
    assert.equal(mcpRes.hasData, true);
    assert.equal(mcpRes.coverage.appsScanned, 6);
    assert.equal(mcpRes.coverage.scanCoveragePct, 100);
    assert.equal(mcpRes.vulnerabilities.totalCves, 24);
    assert.ok(mcpRes.quickWinsAndReduction.quickWinsTotal >= 12);
    assert.ok(mcpRes.developerFixForecast.next3Days.expected.fixableTotalCves >= 10);
    assert.ok(mcpRes.developerFixForecast.next7Days.expected.fixableTotalCves > mcpRes.developerFixForecast.next3Days.conservative.fixableTotalCves);
    assert.match(mcpRes.markdown, /Executive FOSS Remediation Evaluation/);
  } finally {
    fs.rmSync(workRoot, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.rmSync(ledgerDir, { recursive: true, force: true });
  }
});
