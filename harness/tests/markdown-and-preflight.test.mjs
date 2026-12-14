import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { buildRepoMap } from '../lib/repo-map.mjs';
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from '../lib/impact-analyzer.mjs';
import { generateTestPlan } from '../lib/test-generator.mjs';
import { writeEvidenceBundle, writeHumanReviewReport, writeSessionSummary } from '../lib/evidence-bundler.mjs';
import { writePortfolioReport } from '../lib/csv-intake.mjs';
import { runEnvPreflight } from '../lib/env-preflight.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { TRACKS, initSession, registerCve } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const PY_EXAMPLE = path.join(ROOT, 'examples', 'python-flask-remittance');

test('all generated Markdown reports pass strict GFM validation even with pipes and newlines in inputs', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-md-valid-'));
  fs.cpSync(PY_EXAMPLE, dir, {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}.venv`) && !src.includes(`${path.sep}__pycache__`)
  });

  const repoMap = buildRepoMap(dir, { ecosystem: 'python-pip' });
  initSession(dir, { ecosystem: 'python-pip' });

  // Inject adversarial pipe (`r||s`) and multi-line strings to prove table escaping works cleanly
  const trackDFinding = {
    cveId: 'CVE-2022-34749',
    packageKey: 'mistune',
    installedVersion: '0.8.4',
    targetVersion: '3.0.2',
    importPrefixes: ['mistune'],
    vulnerableSymbols: ['mistune\\.Markdown', 'mistune\\.Renderer'],
    breakingChanges: ['Renderer() | Markdown() removed\nin favor of create_markdown(escape=True)']
  };
  const trackEFinding = {
    cveId: 'CVE-2024-23342',
    packageKey: 'ecdsa',
    installedVersion: '0.19.0',
    latestOverallVersion: '0.19.0',
    eol: true,
    importPrefixes: ['ecdsa'],
    vulnerableSymbols: ['SigningKey', 'NIST256p'],
    recommendedAlternatives: ['cryptography (preserve raw r||s wire contract)']
  };

  registerCve(dir, {
    cveId: trackDFinding.cveId,
    packageKey: trackDFinding.packageKey,
    installedVersion: '0.8.4',
    targetVersion: '3.0.2',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    reachability: 'REACHABLE'
  });
  registerCve(dir, {
    cveId: trackEFinding.cveId,
    packageKey: trackEFinding.packageKey,
    installedVersion: '0.19.0',
    targetVersion: null,
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    reachability: 'REACHABLE'
  });

  const impact = analyzeMajorUpgradeImpact({
    repoDir: dir,
    repoMap,
    finding: trackDFinding,
    reachability: { status: 'REACHABLE', evidence: [{ file: 'services/disclosure_service.py', line: 7 }] }
  });
  const prop = generateNoFixProposal({
    repoDir: dir,
    repoMap,
    finding: trackEFinding,
    reachability: { status: 'REACHABLE', evidence: [{ file: 'services/audit_signer.py', line: 12 }] }
  });
  const planD = generateTestPlan({
    repoDir: dir,
    repoMap,
    ecosystem: 'python-pip',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    finding: trackDFinding
  });
  const planE = generateTestPlan({
    repoDir: dir,
    repoMap,
    ecosystem: 'python-pip',
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    finding: trackEFinding
  });
  const evD = writeEvidenceBundle(dir, trackDFinding.cveId, {
    packageKey: 'mistune',
    installedVersion: '0.8.4',
    targetVersion: '3.0.2',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    status: 'VERIFIED',
    architecturalImpact: impact.architecturalImpact,
    testPlan: planD,
    summary: 'Upgraded mistune 0.8.4 -> 3.0.2 with zero | breakage'
  });
  const sessPath = writeSessionSummary(dir, [
    { cveId: 'CVE-2022-34749', packageKey: 'mistune', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, status: 'VERIFIED', targetVersion: '3.0.2', note: 'OK | clean' }
  ]);
  const hr = writeHumanReviewReport(dir, {
    testVerificationSummary: 'pytest: 39 passed | 1 skipped (Track E)'
  });
  const port = writePortfolioReport(path.join(dir, '.foss-remediator', 'portfolio'), [
    {
      repoUrl: 'https://github.internal/treasury/app',
      cveId: 'CVE-2022-34749',
      status: 'FIXED',
      ecosystem: 'python-pip',
      packageKey: 'mistune',
      installedVersion: '0.8.4',
      targetVersion: '3.0.2',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      evidencePath: '.foss-remediator/evidence/CVE-2022-34749/SUMMARY.md'
    }
  ]);
  const pre = await runEnvPreflight(dir, { writeGuide: true });

  const filesToValidate = [
    impact.markdownPath,
    prop.markdownPath,
    planD.planMdPath,
    planE.planMdPath,
    evD.summaryMdPath,
    evD.prDescriptionPath,
    sessPath,
    hr.reportPath,
    port.summaryPath,
    pre.guidePath
  ];

  for (const mdPath of filesToValidate) {
    const content = fs.readFileSync(mdPath, 'utf8');
    const check = validateMarkdownFormat(content);
    assert.equal(check.valid, true, `${path.basename(mdPath)} failed Markdown validation:\n${check.errors.join('\n')}`);
  }
});

test('runEnvPreflight and CLI preflight guide restricted-environment preparation cleanly', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-preflight-react-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo-react', dependencies: { react: '18.3.1' } }));

  const out = JSON.parse(
    execFileSync(process.execPath, [path.join(ROOT, 'harness', 'cli.mjs'), 'preflight', '--target', dir], {
      encoding: 'utf8'
    })
  );
  assert.equal(out.ecosystem, 'node-npm');
  assert.ok(out.prepNeeded.some((n) => /node_modules/i.test(n)), 'missing node_modules must be flagged as PREP_NEEDED');
  assert.ok(fs.existsSync(out.guidePath));
  const guide = fs.readFileSync(out.guidePath, 'utf8');
  assert.match(guide, /NODE_EXTRA_CA_CERTS/);
  assert.match(guide, /npm install/);
  const check = validateMarkdownFormat(guide);
  assert.equal(check.valid, true, `ENV_PREPARATION_GUIDE.md invalid Markdown: ${check.errors.join('; ')}`);
});
