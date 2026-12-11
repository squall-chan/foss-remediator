import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  PHASES,
  TRACKS,
  initSession,
  loadState,
  registerCve,
  transitionPhase,
  sealBaselineFiles,
  appendAuditLog
} from '../lib/state-machine.mjs';
import { compactToolOutput } from '../lib/aci-logger.mjs';

test('initSession initializes state with banking defaults', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-sm-'));
  try {
    const state = initSession(dir, { ecosystem: 'java-maven' });
    assert.equal(state.ecosystem, 'java-maven');
    assert.equal(state.policy.maxNonTestFiles, 5);
    assert.equal(state.policy.maxNetLines, 150);
    assert.equal(state.policy.minEolMonths, 3);
    assert.equal(state.policy.maxRepairAttempts, 3);
    const loaded = loadState(dir);
    assert.equal(loaded.ecosystem, 'java-maven');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('transitionPhase enforces strict state machine order and rejects illegal jumps', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-sm-'));
  try {
    initSession(dir, { ecosystem: 'java-maven' });
    registerCve(dir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE
    });

    transitionPhase(dir, 'CVE-2022-1471', PHASES.TRIAGED);
    assert.throws(
      () => transitionPhase(dir, 'CVE-2022-1471', PHASES.REMEDIATED),
      /Invalid phase transition/
    );

    transitionPhase(dir, 'CVE-2022-1471', PHASES.IMPACT_ASSESSED, { impactAssessed: true });
    transitionPhase(dir, 'CVE-2022-1471', PHASES.BASELINE_LOCKED);
    transitionPhase(dir, 'CVE-2022-1471', PHASES.REMEDIATED);
    transitionPhase(dir, 'CVE-2022-1471', PHASES.VERIFIED);
    const finalState = transitionPhase(dir, 'CVE-2022-1471', PHASES.EVIDENCE_READY);
    assert.equal(finalState.cves['CVE-2022-1471'].phase, PHASES.EVIDENCE_READY);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('sealBaselineFiles records SHA-256 hashes and appends audit log', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-sm-'));
  try {
    initSession(dir, { ecosystem: 'java-maven' });
    registerCve(dir, { cveId: 'CVE-2022-42889', track: TRACKS.MINOR_OR_PATCH_UPGRADE });
    const testFile = path.join(dir, 'GoldenMasterTest.java');
    fs.writeFileSync(testFile, 'assertEquals(200, status);\n', 'utf8');

    const sealed = sealBaselineFiles(dir, 'CVE-2022-42889', ['GoldenMasterTest.java']);
    assert.equal(sealed.sealedBaselineFiles.length, 1);
    assert.match(sealed.sealedBaselineHashes['GoldenMasterTest.java'], /^[a-f0-9]{64}$/);

    appendAuditLog(dir, { actor: 'test', tool: 'foss-state', decision: 'ALLOW' });
    const auditLines = fs
      .readFileSync(path.join(dir, '.foss-remediator', 'audit-log.jsonl'), 'utf8')
      .trim()
      .split('\n');
    assert.equal(auditLines.length, 1);
    assert.equal(JSON.parse(auditLines[0]).decision, 'ALLOW');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('compactToolOutput writes full log to disk and returns <= 80 lines with error highlights', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-aci-'));
  try {
    const rawStdout = Array.from({ length: 300 }, (_, i) =>
      i === 120
        ? '[ERROR] src/main/java/FxRuleService.java:[42,15] cannot find symbol: constructor Constructor(Class)'
        : `[INFO] build output line ${i + 1}`
    ).join('\n');
    const result = compactToolOutput({
      logDir: path.join(dir, '.foss-remediator', 'logs'),
      phase: 'verify',
      rawStdout,
      rawStderr: '',
      exitCode: 1,
      maxLines: 80
    });
    assert.ok(fs.existsSync(result.logPath));
    assert.ok(result.summaryLines.length <= 80);
    assert.ok(result.errorHighlights.some((l) => l.includes('FxRuleService.java')));
    assert.equal(result.exitCode, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
