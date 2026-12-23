#!/usr/bin/env node
/**
 * Lightweight Guardrail & Verification Gate (Single-Repo, Zero-Dependency, Cross-Platform)
 *
 * On-demand CLI verification helper:
 *   1. `seal`        — SHA-256 seals baseline test files into `.foss-remediator/baseline-seal.sha256` (GR-002).
 *   2. `verify-seal` — Verifies 0 sealed baseline test files were modified or deleted (GR-002).
 *   3. `audit-tests` — Enforces GR-010v2: blocks static templates, tautologies, empty tests, target-library
 *                      mocks (P2), and requires all 6 structured developer comment tags.
 *   4. `check-blast` — Enforces GR-005 (<= 5 non-test files, <= 150 net lines per CVE, excluding lockfiles),
 *                      GR-002 seal integrity, zero corporate <parent> detachment, and zero external-only
 *                      fix versions applied to manifests.
 *   5. `verify-build`— Runs real native build/test command with generous timeout (default 20m), blocks
 *                      GR-003 test-skip flags, saves `tier-{1,2,3}-build.log`, flags Nexus 403/401,
 *                      and enforces STOP-003 (`testsExecuted >= 1`).
 *
 * Usage:
 *   node lite-gate.mjs seal --repo <dir> --files <f1,f2>
 *   node lite-gate.mjs verify-seal --repo <dir>
 *   node lite-gate.mjs audit-tests --repo <dir> --files <f1,f2> [--forbidden-mock <lib1,lib2>]
 *   node lite-gate.mjs check-blast --repo <dir> [--base HEAD] [--cves 1] [--triage-json triage.json]
 *   node lite-gate.mjs verify-build --repo <dir> --tier 1 --cmd "<build cmd>" [--log <path>] [--timeout-min 20]
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isLockfilePath,
  isSecretPath,
  isTestPath,
  parseCliArgs,
  runProcess,
  sha256File,
  toPosixRel
} from './lite-utils.mjs';

const SEAL_REL = '.foss-remediator/baseline-seal.sha256';
const REQUIRED_COMMENT_TAGS = ['CVE:', 'Call-Site:', 'Return-Contract:', 'Failure-Mode:', 'Principles:', 'Rationale:'];
const SKIP_FLAG_RE = /(?:^|\s)(?:-DskipTests(?:=true)?|-Dmaven\.test\.skip(?:=true)?|--skip-tests|--no-verify|git\s+push\s+--force(?:\s|$))/i;
const STATIC_TEMPLATE_RE = /\b(?:STATIC_TEMPLATE_FORBIDDEN|TODO:\s*add real assertions|AUTO-GENERATED BOILERPLATE|GENERIC_SCAFFOLD_PLACEHOLDER)\b/i;
const TAUTOLOGY_RE = /\b(?:assertTrue\s*\(\s*true\s*\)|assertEquals\s*\(\s*true\s*,\s*true\s*\)|expect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)|assert\.equal\s*\(\s*true\s*,\s*true\s*\)|assert\s+True\b)/;
const EMPTY_TEST_BODY_RE = /(?:@Test[\s\S]{0,80}?\)\s*\{\s*\}|\b(?:it|test)\s*\([^)]*,\s*(?:async\s*)?\(\s*\)\s*=>\s*\{\s*\})/;

export function sealBaselineTests(repoDir, files = []) {
  const absRepo = path.resolve(repoDir);
  const sealPath = path.join(absRepo, SEAL_REL);
  const entries = [];
  for (const rawFile of files) {
    const absFile = path.resolve(absRepo, rawFile);
    if (!fs.existsSync(absFile)) {
      return { ok: false, error: `Cannot seal missing file: ${rawFile}` };
    }
    const rel = toPosixRel(absRepo, absFile);
    entries.push({ file: rel, sha256: sha256File(absFile) });
  }
  if (entries.length === 0) {
    return { ok: false, error: 'At least one baseline test file is required for sealing (GR-001).' };
  }
  fs.mkdirSync(path.dirname(sealPath), { recursive: true });
  fs.writeFileSync(
    sealPath,
    entries.map((e) => `${e.sha256}  ${e.file}`).join('\n') + '\n',
    'utf8'
  );
  return { ok: true, sealFile: SEAL_REL, sealedCount: entries.length, entries };
}

export function verifyBaselineSeal(repoDir) {
  const absRepo = path.resolve(repoDir);
  const sealPath = path.join(absRepo, SEAL_REL);
  if (!fs.existsSync(sealPath)) {
    return { ok: false, ruleId: 'GR-001', error: `Missing baseline seal manifest: ${SEAL_REL}` };
  }
  const lines = fs.readFileSync(sealPath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
  const violations = [];
  let verifiedCount = 0;
  for (const line of lines) {
    const m = line.match(/^([a-f0-9]{64})\s+(.+)$/i);
    if (!m) continue;
    const expected = m[1].toLowerCase();
    const rel = m[2].trim();
    const absFile = path.resolve(absRepo, rel);
    if (!fs.existsSync(absFile)) {
      violations.push({ file: rel, reason: 'SEALED_TEST_DELETED' });
      continue;
    }
    const actual = sha256File(absFile).toLowerCase();
    if (actual !== expected) {
      violations.push({ file: rel, reason: 'SEALED_TEST_MODIFIED', expected, actual });
    } else {
      verifiedCount += 1;
    }
  }
  return {
    ok: violations.length === 0 && verifiedCount > 0,
    ruleId: violations.length > 0 ? 'GR-002' : null,
    verifiedCount,
    violations
  };
}

export function auditTestsLite(repoDir, files = [], { forbiddenMocks = [] } = {}) {
  const absRepo = path.resolve(repoDir);
  const violations = [];
  const audited = [];

  for (const rawFile of files) {
    const absFile = path.resolve(absRepo, rawFile);
    const rel = toPosixRel(absRepo, absFile);
    if (!fs.existsSync(absFile)) {
      violations.push({ file: rel, code: 'FILE_MISSING', message: `Test file not found: ${rel}` });
      continue;
    }
    const src = fs.readFileSync(absFile, 'utf8');
    const fileIssues = [];

    if (STATIC_TEMPLATE_RE.test(src)) {
      fileIssues.push({ code: 'STATIC_TEMPLATE_FORBIDDEN', message: 'Static boilerplate template marker detected (GR-010v2).' });
    }
    if (TAUTOLOGY_RE.test(src)) {
      fileIssues.push({ code: 'TAUTOLOGICAL_ASSERTION', message: 'Tautological assertion (e.g. assertTrue(true) / expect(true).toBe(true)) detected (GR-010v2).' });
    }
    if (EMPTY_TEST_BODY_RE.test(src)) {
      fileIssues.push({ code: 'EMPTY_TEST_BODY', message: 'Empty test method body detected (GR-010v2).' });
    }

    const missingTags = REQUIRED_COMMENT_TAGS.filter((tag) => !src.includes(tag));
    if (missingTags.length > 0) {
      fileIssues.push({
        code: 'MISSING_6_TAG_COMMENTS',
        message: `Missing structured developer comment tag(s): ${missingTags.join(', ')}`
      });
    }

    for (const lib of forbiddenMocks || []) {
      const token = String(lib || '').trim();
      if (!token) continue;
      const esc = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const mockRe = new RegExp(
        `(?:@Mock(?:Bean)?[^\\n]*${esc}|Mockito\\.mock\\s*\\([^)]*${esc}|(?:vi|jest)\\.mock\\s*\\(\\s*['"][^'"]*${esc}|@patch\\s*\\(\\s*['"][^'"]*${esc})`,
        'i'
      );
      if (mockRe.test(src)) {
        fileIssues.push({
          code: 'TARGET_LIBRARY_MOCKED',
          message: `P2 violation: target FOSS library '${token}' MUST remain real (mock only external I/O collaborators).`
        });
      }
    }

    audited.push({ file: rel, passed: fileIssues.length === 0, issues: fileIssues });
    for (const iss of fileIssues) violations.push({ file: rel, ...iss });
  }

  return {
    ok: violations.length === 0 && audited.length > 0,
    ruleId: violations.length > 0 ? 'GR-010v2' : null,
    auditedCount: audited.length,
    audited,
    violations
  };
}

export function checkBlastRadiusLite(repoDir, { baseRef = 'HEAD', cveCount = 1, triageJsonPath = null } = {}) {
  const absRepo = path.resolve(repoDir);
  const maxFiles = 5 * Math.max(1, Number(cveCount) || 1);
  const maxLines = 150 * Math.max(1, Number(cveCount) || 1);

  const numstat = runProcess('git', ['diff', '--numstat', baseRef], { cwd: absRepo });
  const rawDiff = runProcess('git', ['diff', baseRef], { cwd: absRepo });
  const violations = [];

  let nonTestFiles = 0;
  let nonTestNetLines = 0;
  const changedNonTest = [];

  for (const line of numstat.stdout.split(/\r?\n/)) {
    const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
    if (!m) continue;
    const added = m[1] === '-' ? 0 : Number(m[1]);
    const deleted = m[2] === '-' ? 0 : Number(m[2]);
    const rel = m[3].trim().replace(/\\/g, '/');
    if (isSecretPath(rel)) {
      violations.push({ ruleId: 'GR-004', message: `Secret/keystore file modified in diff: ${rel}` });
    }
    if (isLockfilePath(rel) || isTestPath(rel) || rel.startsWith('.foss-remediator/')) continue;
    nonTestFiles += 1;
    nonTestNetLines += added + deleted;
    changedNonTest.push({ file: rel, added, deleted });
  }

  if (nonTestFiles > maxFiles) {
    violations.push({ ruleId: 'GR-005', message: `Modified ${nonTestFiles} non-test files (limit <= ${maxFiles}).` });
  }
  if (nonTestNetLines > maxLines) {
    violations.push({ ruleId: 'GR-005', message: `Modified ${nonTestNetLines} net non-test lines (limit <= ${maxLines}).` });
  }

  // Corporate parent detachment guard (detect deleted <parent> block without replacement)
  const diffText = rawDiff.stdout || '';
  if (/^-\s*<parent>/m.test(diffText) && !/^\+\s*<parent>/m.test(diffText)) {
    violations.push({ ruleId: 'PARENT-GUARD', message: 'Detected <parent> POM detachment in pom.xml diff (NEVER detach corporate/grandparent POMs).' });
  }

  // External-only fix record-only provenance guard
  if (triageJsonPath && fs.existsSync(path.resolve(triageJsonPath))) {
    const triage = JSON.parse(fs.readFileSync(path.resolve(triageJsonPath), 'utf8'));
    const recordOnlyItems = (triage.findings || []).filter((f) => f.externalFixRecordOnly && f.externalFixVersion);
    const addedLines = diffText.split(/\r?\n/).filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
    for (const item of recordOnlyItems) {
      if (addedLines.includes(String(item.externalFixVersion))) {
        violations.push({
          ruleId: 'EXTERNAL-RECORD-ONLY',
          message: `Record-only external fix version '${item.externalFixVersion}' for ${item.cveId} (${item.packageKey}) appears in added diff lines — NEVER apply external-only fixes!`
        });
      }
    }
  }

  // Verify sealed baseline tests if seal manifest exists
  const sealPath = path.join(absRepo, SEAL_REL);
  let sealResult = null;
  if (fs.existsSync(sealPath)) {
    sealResult = verifyBaselineSeal(absRepo);
    if (!sealResult.ok) {
      violations.push({ ruleId: 'GR-002', message: `Baseline seal check failed: ${JSON.stringify(sealResult.violations)}` });
    }
  }

  return {
    ok: violations.length === 0,
    nonTestFiles,
    maxFiles,
    nonTestNetLines,
    maxLines,
    changedNonTest,
    sealChecked: Boolean(sealResult),
    violations
  };
}

export function parseTestsExecutedCount(output) {
  const text = String(output || '');
  let total = 0;

  // Maven Surefire / Failsafe: `Tests run: 12, Failures: 0`
  const mvnMatches = [...text.matchAll(/Tests run:\s*(\d+)/gi)];
  if (mvnMatches.length > 0) {
    // Use the summary line (last match or sum of non-summary); taking max avoids double-counting summary + class lines
    total = Math.max(total, ...mvnMatches.map((m) => Number(m[1])));
  }
  // Node test runner: `ℹ pass 6` / `ℹ tests 6`
  const nodeMatch = text.match(/ℹ\s+tests\s+(\d+)/i);
  if (nodeMatch) total = Math.max(total, Number(nodeMatch[1]));
  // Jest / Vitest: `Tests: 5 passed, 5 total`
  const jestMatch = text.match(/Tests:\s*(?:\d+\s+failed,\s*)?(\d+)\s+passed/i);
  if (jestMatch) total = Math.max(total, Number(jestMatch[1]));
  // Pytest: `4 passed in 0.12s`
  const pyMatch = text.match(/(\d+)\s+passed\b/i);
  if (pyMatch) total = Math.max(total, Number(pyMatch[1]));
  // .NET: `Passed:\s*5` or `Total tests: 5`
  const dnMatch = text.match(/(?:Total tests|Passed):\s*(\d+)/i);
  if (dnMatch) total = Math.max(total, Number(dnMatch[1]));
  // Go: count `--- PASS:`
  const goPasses = text.match(/---\s+PASS:/g);
  if (goPasses) total = Math.max(total, goPasses.length);
  // Cargo: `test result: ok. 7 passed`
  const cargoMatch = text.match(/test result:\s*ok\.\s*(\d+)\s+passed/i);
  if (cargoMatch) total = Math.max(total, Number(cargoMatch[1]));

  return total;
}

export function verifyBuildLite(repoDir, { cmd, tier = '1', logPath = null, timeoutMin = 20 } = {}) {
  const absRepo = path.resolve(repoDir);
  if (!cmd || !String(cmd).trim()) {
    return { ok: false, ruleId: 'STOP-003', error: '--cmd is required to execute real build verification.' };
  }
  if (SKIP_FLAG_RE.test(cmd)) {
    return { ok: false, ruleId: 'GR-003', error: `Blocked forbidden test-skip or destructive flag in command: ${cmd}` };
  }
  if (/\bcompileall\b|\bpy_compile\b/i.test(cmd)) {
    return { ok: false, ruleId: 'STOP-003', error: 'Syntax-only compileall/py_compile cannot satisfy STOP-003; run a real test runner (testsExecuted >= 1).' };
  }

  const startedAt = Date.now();
  const timeoutMs = Math.max(60_000, Number(timeoutMin || 20) * 60_000);
  const raw = spawnSync(cmd, [], {
    cwd: absRepo,
    timeout: timeoutMs,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    shell: true,
    windowsHide: true
  });
  const res = {
    status: typeof raw.status === 'number' ? raw.status : 1,
    stdout: raw.stdout || '',
    stderr: raw.stderr || '',
    timedOut: Boolean(raw.error && raw.error.code === 'ETIMEDOUT')
  };
  const durationMs = Date.now() - startedAt;
  const combined = `${res.stdout}\n${res.stderr}`.trim();

  const resolvedLog = path.resolve(
    logPath || path.join(absRepo, '.foss-remediator', `tier-${tier}-build.log`)
  );
  fs.mkdirSync(path.dirname(resolvedLog), { recursive: true });
  fs.writeFileSync(resolvedLog, combined + '\n', 'utf8');

  const quarantineDetected = /(?:403\s+Forbidden|quarantine|policy\s+violation|Nexus\s+Firewall)/i.test(combined);
  const authErrorDetected = /(?:401\s+Unauthorized|Not\s+Authorized)/i.test(combined);
  const testsExecuted = parseTestsExecutedCount(combined);

  let status = 'VERIFIED';
  let ok = true;
  if (res.timedOut) {
    status = 'BUILD_TIMEOUT_PIVOT_NEEDED';
    ok = false;
  } else if (quarantineDetected) {
    status = 'QUARANTINE_BLOCKED';
    ok = false;
  } else if (authErrorDetected) {
    status = 'AUTH_ERROR_FAIL_FAST';
    ok = false;
  } else if (res.status !== 0) {
    status = 'BUILD_FAILED';
    ok = false;
  } else if (testsExecuted === 0) {
    status = 'STOP_003_ZERO_TESTS_EXECUTED';
    ok = false;
  }

  return {
    ok,
    status,
    tier: String(tier),
    exitCode: res.status,
    durationMs,
    testsExecuted,
    quarantineDetected,
    authErrorDetected,
    logPath: resolvedLog,
    tailExcerpt: combined.split(/\r?\n/).slice(-40).join('\n')
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { positional, flags } = parseCliArgs(process.argv.slice(2));
  const sub = positional[0];
  const repoDir = flags.repo || '.';
  let result;

  if (sub === 'seal') {
    const files = String(flags.files || '').split(',').map((s) => s.trim()).filter(Boolean);
    result = sealBaselineTests(repoDir, files);
  } else if (sub === 'verify-seal') {
    result = verifyBaselineSeal(repoDir);
  } else if (sub === 'audit-tests') {
    const files = String(flags.files || '').split(',').map((s) => s.trim()).filter(Boolean);
    const forbiddenMocks = String(flags['forbidden-mock'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    result = auditTestsLite(repoDir, files, { forbiddenMocks });
  } else if (sub === 'check-blast') {
    result = checkBlastRadiusLite(repoDir, {
      baseRef: flags.base || 'HEAD',
      cveCount: Number(flags.cves || 1),
      triageJsonPath: flags['triage-json'] || null
    });
  } else if (sub === 'verify-build') {
    result = verifyBuildLite(repoDir, {
      cmd: flags.cmd,
      tier: flags.tier || '1',
      logPath: flags.log || null,
      timeoutMin: Number(flags['timeout-min'] || 20)
    });
  } else {
    result = { ok: false, error: `Unknown subcommand '${sub}'. Use: seal | verify-seal | audit-tests | check-blast | verify-build` };
  }

  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.ok) process.exit(2);
}
