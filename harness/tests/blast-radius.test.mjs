import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  snapshotWorkspaceFiles,
  measureBlastRadius,
  createCheckpoint,
  rollbackCheckpoint
} from '../lib/blast-radius.mjs';
import { writeEvidenceBundle, writeSessionSummary } from '../lib/evidence-bundler.mjs';

test('measureBlastRadius enforces file/line limits and sealed baseline protection in non-git temp workspace', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-br-'));
  try {
    fs.mkdirSync(path.join(dir, 'src/main'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'pom.xml'), '<v>1.9</v>\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src/main/App.java'), 'line1\nline2\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src/test/GoldenTest.java'), 'assertOk();\n', 'utf8');

    const baselineSnap = snapshotWorkspaceFiles(dir);

    // Modify 1 non-test file -> passes
    fs.writeFileSync(path.join(dir, 'pom.xml'), '<v>1.12.0</v>\n', 'utf8');
    const passRes = measureBlastRadius(dir, {
      baselineSnapshot: baselineSnap,
      policy: { maxNonTestFiles: 2, maxNetLines: 50 },
      sealedBaselineFiles: ['src/test/GoldenTest.java']
    });
    assert.equal(passRes.passed, true);
    assert.equal(passRes.nonTestFiles.length, 1);

    // Tamper with sealed baseline test -> fails
    fs.writeFileSync(path.join(dir, 'src/test/GoldenTest.java'), '// weakened\n', 'utf8');
    const failRes = measureBlastRadius(dir, {
      baselineSnapshot: baselineSnap,
      policy: { maxNonTestFiles: 2, maxNetLines: 50 },
      sealedBaselineFiles: ['src/test/GoldenTest.java']
    });
    assert.equal(failRes.passed, false);
    assert.equal(failRes.sealedViolations.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('createCheckpoint and rollbackCheckpoint restore production files while preserving sealed baseline tests', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-cp-'));
  try {
    fs.mkdirSync(path.join(dir, 'src/main'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'pom.xml'), '<v>1.33</v>\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src/main/Svc.java'), 'original();\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src/test/GoldenTest.java'), 'sealed();\n', 'utf8');

    const cp = createCheckpoint(dir, 'CVE-2022-1471');
    fs.writeFileSync(path.join(dir, 'pom.xml'), '<v>2.2</v>\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src/main/Svc.java'), 'broken_attempt();\n', 'utf8');

    const rb = rollbackCheckpoint(dir, cp, ['src/test/GoldenTest.java']);
    assert.ok(rb.restoredFiles.includes('pom.xml'));
    assert.equal(fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8'), '<v>1.33</v>\n');
    assert.equal(fs.readFileSync(path.join(dir, 'src/main/Svc.java'), 'utf8'), 'original();\n');
    assert.equal(fs.readFileSync(path.join(dir, 'src/test/GoldenTest.java'), 'utf8'), 'sealed();\n');

    const ev = writeEvidenceBundle(dir, 'CVE-2022-1471', {
      track: 'MAJOR_UPGRADE_DEEP_DIVE',
      status: 'PROPOSAL_READY',
      summary: 'Rolled back cleanly after 3 attempts'
    });
    assert.ok(fs.existsSync(ev.bundleJsonPath));
    assert.ok(fs.existsSync(ev.summaryMdPath));
    assert.ok(fs.existsSync(ev.prDescriptionPath));
    const sessPath = writeSessionSummary(dir, [{ cveId: 'CVE-2022-1471', track: 'MAJOR_UPGRADE_DEEP_DIVE', status: 'PROPOSAL_READY' }]);
    assert.ok(fs.existsSync(sessPath));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
