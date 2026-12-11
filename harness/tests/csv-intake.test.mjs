import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { parseCiCsv, groupByRepo, writePortfolioReport } from '../lib/csv-intake.mjs';
import { acquireRepo } from '../lib/repo-manager.mjs';

test('parseCiCsv handles minimal 2-column CSV, BOM, CRLF, quoted commas, aliased headers, and deduplication', () => {
  const csv =
    '\uFEFF"Repository URL","CVE Number",Severity,"Notes"\r\n' +
    'https://github.hkbank.internal/payments/remit,CVE-2022-42889,CRITICAL,"Text4Shell, urgent"\r\n' +
    'https://github.hkbank.internal/payments/remit,CVE-2022-42889,CRITICAL,"Duplicate row"\r\n' +
    '\r\n' +
    'https://github.hkbank.internal/payments/remit,CVE-2022-1471,CRITICAL,"SnakeYAML"\r\n' +
    'https://github.hkbank.internal/fx/pricer,CVE-2024-29041,MEDIUM,"Express redirect"\r\n';

  const { rows, warnings } = parseCiCsv(csv);
  assert.equal(rows.length, 3);
  assert.equal(rows[0].repoUrl, 'https://github.hkbank.internal/payments/remit');
  assert.equal(rows[0].cveId, 'CVE-2022-42889');
  assert.equal(rows[0].notes, 'Text4Shell, urgent');
  assert.ok(warnings.some((w) => w.includes('Duplicate')));

  const grouped = groupByRepo(rows);
  assert.equal(grouped.size, 2);
  assert.equal(grouped.get('https://github.hkbank.internal/payments/remit').length, 2);
});

test('writePortfolioReport emits round-trip CSV and markdown summary', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-port-'));
  try {
    const out = writePortfolioReport(dir, [
      {
        repoUrl: 'https://github.hkbank.internal/payments/remit',
        cveId: 'CVE-2022-42889',
        status: 'REMEDIATED',
        ecosystem: 'java-maven',
        packageKey: 'org.apache.commons:commons-text',
        installedVersion: '1.9',
        targetVersion: '1.12.0',
        reachability: 'REACHABLE',
        track: 'MINOR_OR_PATCH_UPGRADE',
        branch: 'foss-remediate/demo',
        prReady: true,
        evidencePath: '.foss-remediator/evidence/CVE-2022-42889/SUMMARY.md',
        vexPath: ''
      }
    ]);
    assert.ok(fs.existsSync(out.csvPath));
    assert.ok(fs.existsSync(out.summaryPath));
    const csvText = fs.readFileSync(out.csvPath, 'utf8');
    assert.match(csvText, /CVE-2022-42889/);
    assert.match(csvText, /REMEDIATED/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('acquireRepo isolates local repo-map target into dedicated workspace copy', () => {
  const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-src-'));
  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-work-'));
  try {
    fs.writeFileSync(path.join(srcDir, 'pom.xml'), '<project/>', 'utf8');
    const res = acquireRepo('https://github.hkbank.internal/payments/remit', {
      workRoot,
      repoMap: { 'https://github.hkbank.internal/payments/remit': srcDir },
      runId: 'run-01'
    });
    assert.equal(res.sourceMode, 'repo-map-copy');
    assert.ok(fs.existsSync(path.join(res.repoDir, 'pom.xml')));
    assert.notEqual(path.resolve(res.repoDir), path.resolve(srcDir));
    assert.equal(res.branch, 'foss-remediate/run-01');
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true });
    fs.rmSync(workRoot, { recursive: true, force: true });
  }
});
