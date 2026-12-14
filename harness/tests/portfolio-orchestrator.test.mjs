import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  aggregatePortfolioResults,
  collectAppResultsFromWorkspaces,
  runParallelPortfolio,
  writeExecutivePortfolioSummary
} from '../lib/portfolio-orchestrator.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { PHASES, transitionPhase } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

const ENTERPRISE_CSV = path.join(ROOT, 'examples', 'sample-enterprise-portfolio.csv');
const REPO_MAP = {
  'https://github.hkbank.internal/payments/hk-remittance-service': path.join(ROOT, 'examples', 'java-springboot-remittance'),
  'https://github.hkbank.internal/digital-channels/hk-remittance-portal': path.join(ROOT, 'examples', 'react-remittance-portal'),
  'https://github.hkbank.internal/treasury/hk-remittance-flask-api': path.join(ROOT, 'examples', 'python-flask-remittance')
};

function collectMarkdownFiles(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectMarkdownFiles(full, acc);
    else if (entry.isFile() && entry.name.endsWith('.md')) acc.push(full);
  }
  return acc;
}

test('parallel portfolio orchestrator executes application workers concurrently (divide and conquer)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-parallel-conc-'));
  let active = 0;
  let maxActive = 0;

  const res = await runParallelPortfolio({
    csvPath: ENTERPRISE_CSV,
    repoMap: REPO_MAP,
    workRoot: path.join(tmpDir, 'work'),
    outDir: path.join(tmpDir, 'out'),
    concurrency: 3,
    runId: 'conc-test-1',
    executeAppWorker: async (ctx) => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setTimeout(r, 40));
      active -= 1;
      return {
        repoUrl: ctx.repoUrl,
        appName: ctx.appName,
        ecosystem: 'mock',
        repoDir: ctx.repoDir,
        branch: ctx.branch,
        status: 'COMPLETED',
        durationMs: 40,
        reviewReportPath: null,
        cves: ctx.rows.map((r) => ({
          repoUrl: ctx.repoUrl,
          appName: ctx.appName,
          ecosystem: 'mock',
          cveId: r.cveId,
          packageKey: r.packageKey || 'pkg',
          severity: r.severity,
          track: 'MINOR_OR_PATCH_UPGRADE',
          status: 'EVIDENCE_READY',
          cleared: true,
          prReady: true
        }))
      };
    }
  });

  assert.equal(res.metrics.totalApps, 3);
  assert.ok(maxActive >= 2, `Expected parallel execution (maxActive >= 2), got ${maxActive}`);
  assert.equal(res.metrics.totalCves, 15);
  assert.equal(res.metrics.clearedTotal, 15);
  assert.equal(res.metrics.remainingTotal, 0);
});

test('parallel polyglot portfolio run across Java + React + Python emits Quick-Wins-first reports, linked DEEP_DIVE.md files, criticality breakdown, and multi-run trend', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-portfolio-e2e-'));
  const outDir = path.join(tmpDir, 'portfolio-out');
  const workRoot = path.join(tmpDir, 'workspaces');

  // Run 1: Parallel divide-and-conquer across all 3 real applications (15 CVEs)
  const run1 = await runParallelPortfolio({
    csvPath: ENTERPRISE_CSV,
    repoMap: REPO_MAP,
    workRoot,
    outDir,
    concurrency: 3,
    runId: '2026-12-14-run1',
    referenceDate: '2026-12-14'
  });

  assert.equal(run1.metrics.totalApps, 3);
  assert.equal(run1.metrics.succeededApps, 3);
  assert.equal(run1.metrics.failedApps, 0);
  assert.equal(run1.metrics.totalCves, 15);

  // Each of the 3 apps has 3 Quick Wins (Track B unused, Track C minor, Track A VEX) + 2 Scrutiny (Track D major, Track E no-fix)
  assert.equal(run1.metrics.clearedTotal, 9);
  assert.equal(run1.metrics.remainingTotal, 6);
  assert.equal(run1.metrics.clearanceRatePct, 60);

  // Remaining items categorized by criticality:
  // Java: CVE-2022-1471 (CRITICAL, Track D) + CVE-2014-3577 (MEDIUM, Track E)
  // React: CVE-2022-21680 (HIGH, Track D) + CVE-2020-7661 (HIGH, Track E)
  // Python: CVE-2022-34749 (HIGH, Track D) + CVE-2024-23342 (HIGH, Track E)
  assert.equal(run1.metrics.remainingByCriticality.CRITICAL, 1);
  assert.equal(run1.metrics.remainingByCriticality.HIGH, 4);
  assert.equal(run1.metrics.remainingByCriticality.MEDIUM, 1);
  assert.equal(run1.metrics.remainingByCriticality.LOW, 0);

  // Validate per-application HUMAN_REVIEW_REPORT.md ordering & linked DEEP_DIVE.md files
  for (const app of run1.metrics.apps) {
    assert.ok(fs.existsSync(app.reviewReportPath), `Missing HUMAN_REVIEW_REPORT.md for ${app.appName}`);
    const reviewMd = fs.readFileSync(app.reviewReportPath, 'utf8');
    const idxQuick = reviewMd.indexOf('## 1. Quick Wins');
    const idxUnused = reviewMd.indexOf('### 1A. Unused / Dead Dependencies Removed');
    const idxMinor = reviewMd.indexOf('### 1B. Safe Minor & Patch Upgrades');
    const idxScrutiny = reviewMd.indexOf('## 2. Scrutiny Required');
    const idxMajor = reviewMd.indexOf('### 2A. Major Version Upgrades');
    const idxNoFix = reviewMd.indexOf('### 2B. No Upstream Fix / EOL Libraries');

    assert.ok(idxQuick > 0 && idxUnused > idxQuick && idxMinor > idxUnused, 'Quick Wins subsections must be upfront');
    assert.ok(idxScrutiny > idxMinor && idxMajor > idxScrutiny && idxNoFix > idxMajor, 'Scrutiny section must follow Quick Wins');
    assert.ok(!/Principal Engineer/i.test(reviewMd), `Principal Engineer wording leaked in ${app.appName}`);

    // Every CVE must have its own linked DEEP_DIVE.md file
    for (const cve of app.cves) {
      assert.ok(fs.existsSync(cve.deepDivePath), `Missing DEEP_DIVE.md for ${cve.cveId}`);
      assert.ok(reviewMd.includes(`[Deep Dive](./${cve.cveId}/DEEP_DIVE.md)`), `Missing link to ${cve.cveId}/DEEP_DIVE.md`);
    }
  }

  // Validate Executive Portfolio Summary content & GFM Markdown compliance across EVERY generated .md file
  const execMd1 = fs.readFileSync(run1.outputs.executiveSummaryPath, 'utf8');
  assert.match(execMd1, /# Executive Portfolio Summary — FOSS Vulnerability Remediation/);
  assert.match(execMd1, /## 1\. Remaining Open Items by Criticality/);
  assert.match(execMd1, /## 2\. Remediation Burn-Down Trend/);
  assert.match(execMd1, /xychart-beta/);
  assert.match(execMd1, /hk-remittance-service/);
  assert.match(execMd1, /hk-remittance-portal/);
  assert.match(execMd1, /hk-remittance-flask-api/);
  assert.ok(!/Principal Engineer/i.test(execMd1));

  // Simulate Run 2 after engineering completes the Track D major upgrade in Java (CVE-2022-1471)
  const javaApp = run1.metrics.apps.find((a) => a.ecosystem === 'java-maven');
  transitionPhase(javaApp.repoDir, 'CVE-2022-1471', PHASES.BASELINE_LOCKED);
  transitionPhase(javaApp.repoDir, 'CVE-2022-1471', PHASES.REMEDIATED);
  transitionPhase(javaApp.repoDir, 'CVE-2022-1471', PHASES.VERIFIED);
  transitionPhase(javaApp.repoDir, 'CVE-2022-1471', PHASES.EVIDENCE_READY);

  const collectedRun2 = collectAppResultsFromWorkspaces(run1.metrics.apps.map((a) => a.repoDir));
  const metricsRun2 = aggregatePortfolioResults(collectedRun2, { runId: '2026-12-21-run2', concurrency: 3 });
  const outRun2 = writeExecutivePortfolioSummary(outDir, metricsRun2);

  assert.equal(metricsRun2.clearedTotal, 10);
  assert.equal(metricsRun2.remainingTotal, 5);
  assert.equal(metricsRun2.remainingByCriticality.CRITICAL, 0);
  assert.equal(outRun2.historyCount, 2);

  const execMd2 = fs.readFileSync(outRun2.executiveSummaryPath, 'utf8');
  assert.match(execMd2, /Run 1 \(2026-12-14-run1\)/);
  assert.match(execMd2, /Run 2 \(2026-12-21-run2\)/);
  assert.match(execMd2, /Remaining Open \*\*-1\*\*/);

  // Strict GFM lint every single generated Markdown file in outDir + all 3 app workspaces
  const allMdFiles = [
    ...collectMarkdownFiles(outDir),
    ...run1.metrics.apps.flatMap((a) => collectMarkdownFiles(path.join(a.repoDir, '.foss-remediator')))
  ];
  assert.ok(allMdFiles.length >= 20, `Expected >= 20 generated markdown files, got ${allMdFiles.length}`);
  for (const mdFile of allMdFiles) {
    const content = fs.readFileSync(mdFile, 'utf8');
    const check = validateMarkdownFormat(content);
    assert.equal(check.valid, true, `GFM validation failed for ${mdFile}: ${check.errors.join('; ')}`);
    assert.ok(!/Principal Engineer/i.test(content), `Principal Engineer wording found in ${mdFile}`);
  }
});
