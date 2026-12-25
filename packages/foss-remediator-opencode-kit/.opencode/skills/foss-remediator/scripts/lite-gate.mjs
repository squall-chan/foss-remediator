#!/usr/bin/env node
/**
 * Lightweight Guardrail & Verification Gate (Single-Repo, Zero-Dependency, Cross-Platform)
 *
 * On-demand CLI verification helper:
 *   1. `seal`        — SHA-256 seals baseline test files into `.foss-remediator/baseline-seal.sha256` (GR-002).
 *   2. `verify-seal` — Verifies 0 sealed baseline test files were modified or deleted (GR-002).
 *   3. `audit-tests` — Enforces GR-010v2: blocks static templates, tautologies, empty tests (exempting
 *                      Spring Boot `contextLoads`), target-library mocks across 8 ecosystems (P2),
 *                      and requires all 6 structured developer comment tags.
 *   4. `check-blast` — Enforces GR-005 (<= 5 non-test files, <= 150 net lines per CVE, counting both
 *                      tracked diffs and untracked non-test files while excluding lockfiles),
 *                      GR-002 seal integrity, zero corporate <parent> detachment, and zero external-only
 *                      fix versions applied to manifests.
 *   5. `syntax-check`— Sub-second pre-build syntax validator (JS/MJS/JSON/XML/Python) before invoking slow builds.
 *   6. `mutate-check`— Automated P12 call-site mutation sensitivity check (injects <= 2 targeted semantic
 *                      mutants inside a byte-exact try/finally rollback sandbox and proves test kills mutant).
 *   7. `verify-build`— Runs real native build/test command with sanitized env (GR-004), streaming < 2s
 *                      early-abort on Nexus 403/401, rolling idle timeout calibrated from local-memory.json,
 *                      GR-003 skip-flag blocking, complete tier-*-build.log capture, and STOP-003 (`testsExecuted >= 1`).
 *   8. `verify-all`  — Single-command CI-GATE-01..09 orchestrator writing `.foss-remediator/ci-gate-tier<N>.{json,md}`.
 *
 * Usage:
 *   node lite-gate.mjs seal --repo <dir> --files <f1,f2>
 *   node lite-gate.mjs verify-seal --repo <dir>
 *   node lite-gate.mjs audit-tests --repo <dir> --files <f1,f2> [--forbidden-mock <lib1,lib2>]
 *   node lite-gate.mjs check-blast --repo <dir> [--base HEAD] [--cves 1] [--triage-json triage.json]
 *   node lite-gate.mjs syntax-check --repo <dir> --files <f1,f2>
 *   node lite-gate.mjs mutate-check --repo <dir> --file <rel> --line <n> --cmd "<targeted test cmd>"
 *   node lite-gate.mjs verify-build --repo <dir> --tier 1 --cmd "<build cmd>" [--log <path>] [--timeout-min 20]
 *   node lite-gate.mjs verify-all --repo <dir> --tier 1 --base <ref> --cmd "<build cmd>" [--files <testCsv>] [--triage-json <file>] [--cves 1] [--forbidden-mock <csv>]
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildMultiNexusBuildOverlayLite,
  discoverInstalledRuntimesLite,
  resolveToolchainLite,
  selectBestMatchingRuntimeLite
} from './lite-runtime.mjs';
import {
  buildSanitizedEnv,
  isLockfilePath,
  isSecretPath,
  isTestPath,
  parseCliArgs,
  readLocalRepoMemory,
  runProcess,
  runProcessStreaming,
  sha256File,
  toPosixRel,
  updateLocalRepoMemory
} from './lite-utils.mjs';

const SEAL_REL = '.foss-remediator/baseline-seal.sha256';
const REQUIRED_COMMENT_TAGS = ['CVE:', 'Call-Site:', 'Return-Contract:', 'Failure-Mode:', 'Principles:', 'Rationale:'];
const SKIP_FLAG_RE =
  /(?:^|\s)(?:-DskipTests(?:=true)?|-Dmaven\.test\.skip(?:=true)?|-DskipITs(?:=true)?|-DfailIfNoTests=false|-x\s+test\b|--skip-tests|--passWithNoTests|--no-verify|git\s+commit[^\n]*\s-n(?:\s|$)|git\s+push\s+--force(?:\s|$))|\bgo\s+test[^\n]*\s-skip\b/i;
const STATIC_TEMPLATE_RE =
  /\b(?:STATIC_TEMPLATE_FORBIDDEN|TODO:\s*add real assertions|AUTO-GENERATED BOILERPLATE|GENERIC_SCAFFOLD_PLACEHOLDER)\b/i;
const TAUTOLOGY_RE =
  /\b(?:assertTrue\s*\(\s*true\s*\)|assertEquals\s*\(\s*true\s*,\s*true\s*\)|expect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)|assert\.equal\s*\(\s*true\s*,\s*true\s*\)|assert\s+True\b)/;
const EMPTY_TEST_BODY_RE =
  /(?:@Test[\s\S]{0,120}?\b(?!contextLoads\b)([A-Za-z_]\w*)\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{\s*\}|\b(?:it|test)\s*\([^)]*,\s*(?:async\s*)?\(\s*\)\s*=>\s*\{\s*\})/;
const STREAM_ABORT_RE =
  /(?:403\s+Forbidden|Nexus\s+Firewall|quarantined?\s+by\s+policy|401\s+Unauthorized|Not\s+Authorized)/i;

function stripCodeComments(src) {
  return String(src || '')
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\r\n]/g, ' '))
    .replace(/(^|[^:\\])\/\/[^\r\n]*/g, '$1')
    .replace(/^\s*#[^\r\n]*/gm, '');
}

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
    const codeOnly = stripCodeComments(src);
    const fileIssues = [];

    if (STATIC_TEMPLATE_RE.test(src)) {
      fileIssues.push({ code: 'STATIC_TEMPLATE_FORBIDDEN', message: 'Static boilerplate template marker detected (GR-010v2).' });
    }
    if (TAUTOLOGY_RE.test(codeOnly)) {
      fileIssues.push({ code: 'TAUTOLOGICAL_ASSERTION', message: 'Tautological assertion (e.g. assertTrue(true) / expect(true).toBe(true)) detected (GR-010v2).' });
    }
    if (EMPTY_TEST_BODY_RE.test(codeOnly)) {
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
        `(?:@Mock(?:Bean)?[^\\n]*${esc}` +
          `|Mockito\\.mock\\s*\\([^)]*${esc}` +
          `|(?:vi|jest)\\.mock\\s*\\(\\s*['"][^'"]*${esc}` +
          `|@patch\\s*\\(\\s*['"][^'"]*${esc}` +
          `|gomock\\.NewController[\\s\\S]{0,120}?NewMock[^\\n(]*${esc}` +
          `|new\\s+Mock\\s*<[^>]*${esc}[^>]*>` +
          `|(?:instance_)?double\\s*\\([^)]*${esc}` +
          `|->createMock\\s*\\([^)]*${esc})`,
        'i'
      );
      if (mockRe.test(codeOnly)) {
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
  const untrackedRes = runProcess('git', ['status', '--porcelain', '-uall'], { cwd: absRepo });
  const violations = [];

  let nonTestFiles = 0;
  let nonTestNetLines = 0;
  const changedNonTest = [];
  const seenFiles = new Set();

  for (const line of numstat.stdout.split(/\r?\n/)) {
    const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
    if (!m) continue;
    const added = m[1] === '-' ? 0 : Number(m[1]);
    const deleted = m[2] === '-' ? 0 : Number(m[2]);
    const rel = m[3].trim().replace(/\\/g, '/');
    seenFiles.add(rel);
    if (isSecretPath(rel)) {
      violations.push({ ruleId: 'GR-004', message: `Secret/keystore file modified in diff: ${rel}` });
    }
    if (isLockfilePath(rel) || isTestPath(rel) || rel.startsWith('.foss-remediator/')) continue;
    nonTestFiles += 1;
    nonTestNetLines += added + deleted;
    changedNonTest.push({ file: rel, added, deleted });
  }

  // Also count untracked non-test files so newly added source files cannot evade GR-005
  for (const line of untrackedRes.stdout.split(/\r?\n/)) {
    if (!line.startsWith('?? ')) continue;
    const rel = line.slice(3).trim().replace(/^"(.*)"$/, '$1').replace(/\\/g, '/');
    if (!rel || seenFiles.has(rel)) continue;
    if (isSecretPath(rel)) {
      violations.push({ ruleId: 'GR-004', message: `Untracked secret/keystore file detected: ${rel}` });
    }
    if (isLockfilePath(rel) || isTestPath(rel) || rel.startsWith('.foss-remediator/')) continue;
    const absFile = path.join(absRepo, rel);
    let lineCount = 0;
    try {
      if (fs.existsSync(absFile) && fs.statSync(absFile).isFile()) {
        lineCount = fs.readFileSync(absFile, 'utf8').split(/\r?\n/).length;
      }
    } catch {
      lineCount = 0;
    }
    nonTestFiles += 1;
    nonTestNetLines += lineCount;
    changedNonTest.push({ file: rel, added: lineCount, deleted: 0, untracked: true });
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

function checkXmlWellFormed(text) {
  const cleaned = String(text || '')
    .replace(/<\?[\s\S]*?\?>/g, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '')
    .replace(/<!DOCTYPE[^>]*>/gi, '');
  const stack = [];
  const tagRe = /<\/?([A-Za-z_][\w:.-]*)(?:\s[^<>]*?)?(\/?)>/g;
  let m;
  while ((m = tagRe.exec(cleaned))) {
    const full = m[0];
    const name = m[1];
    const selfClosing = m[2] === '/';
    if (selfClosing) continue;
    if (full.startsWith('</')) {
      const top = stack.pop();
      if (top !== name) {
        return { ok: false, error: `Mismatched XML closing tag </${name}> (expected </${top || 'NONE'}>)` };
      }
    } else {
      stack.push(name);
    }
  }
  if (stack.length > 0) {
    return { ok: false, error: `Unclosed XML tag(s): ${stack.join(', ')}` };
  }
  return { ok: true };
}

/**
 * Sub-second pre-build syntax sanity check (JS/MJS/CJS, JSON, XML/POM/CSPROJ, Python).
 */
export function syntaxCheckLite(repoDir, files = []) {
  const absRepo = path.resolve(repoDir);
  const results = [];
  const errors = [];

  for (const rawFile of files) {
    const absFile = path.resolve(absRepo, rawFile);
    const rel = toPosixRel(absRepo, absFile);
    if (!fs.existsSync(absFile)) {
      errors.push({ file: rel, error: 'File not found' });
      results.push({ file: rel, ok: false, error: 'File not found' });
      continue;
    }
    const lower = rel.toLowerCase();
    let check = { ok: true, checker: 'skipped' };

    if (lower.endsWith('.json')) {
      check.checker = 'json-parse';
      try {
        JSON.parse(fs.readFileSync(absFile, 'utf8'));
      } catch (err) {
        check = { ok: false, checker: 'json-parse', error: String(err.message || err) };
      }
    } else if (/\.(?:xml|csproj|fsproj|vbproj|props|targets)$/i.test(lower)) {
      check.checker = 'xml-balance';
      const xmlRes = checkXmlWellFormed(fs.readFileSync(absFile, 'utf8'));
      check = { ...xmlRes, checker: 'xml-balance' };
    } else if (/\.(?:mjs|cjs|js)$/i.test(lower)) {
      check.checker = 'node-check';
      const res = runProcess(process.execPath, ['--check', absFile], {
        cwd: absRepo,
        timeoutMs: 10_000,
        env: buildSanitizedEnv(process.env)
      });
      if (res.status !== 0) {
        check = { ok: false, checker: 'node-check', error: (res.stderr || res.stdout || 'SyntaxError').trim() };
      }
    } else if (lower.endsWith('.py')) {
      check.checker = 'python-ast';
      const pyBin = process.platform === 'win32' ? 'python' : 'python3';
      const res = runProcess(
        pyBin,
        ['-c', 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())', absFile],
        { cwd: absRepo, timeoutMs: 10_000, env: buildSanitizedEnv(process.env) }
      );
      if (res.error && /ENOENT/i.test(res.error)) {
        check = { ok: true, checker: 'python-not-installed' };
      } else if (res.status !== 0) {
        check = { ok: false, checker: 'python-ast', error: (res.stderr || res.stdout || 'SyntaxError').trim() };
      }
    }

    results.push({ file: rel, ...check });
    if (!check.ok) errors.push({ file: rel, error: check.error });
  }

  return {
    ok: errors.length === 0,
    checkedCount: results.length,
    results,
    errors
  };
}

function generateLineMutants(lineText) {
  const mutants = [];
  if (/\breturn\s+(?!null\b|None\b|undefined\b|false\b)([^;]+)(;?)/.test(lineText)) {
    const isPy = !lineText.trim().endsWith(';');
    const mutated = lineText.replace(/\breturn\s+([^;]+)(;?)/, isPy ? 'return None' : 'return null$2');
    if (mutated !== lineText) mutants.push({ kind: 'RETURN_NULL_MUTANT', mutated });
  }
  if (/===/.test(lineText)) {
    mutants.push({ kind: 'NEGATE_STRICT_EQ', mutated: lineText.replace('===', '!==') });
  } else if (/!==/.test(lineText)) {
    mutants.push({ kind: 'NEGATE_STRICT_NEQ', mutated: lineText.replace('!==', '===') });
  } else if (/==(?!=)/.test(lineText)) {
    mutants.push({ kind: 'NEGATE_EQ', mutated: lineText.replace(/==(?!=)/, '!=') });
  } else if (/!=(?!=)/.test(lineText)) {
    mutants.push({ kind: 'NEGATE_NEQ', mutated: lineText.replace(/!=(?!=)/, '==') });
  } else if (/\btrue\b/.test(lineText)) {
    mutants.push({ kind: 'FLIP_BOOL_TRUE', mutated: lineText.replace(/\btrue\b/, 'false') });
  } else if (/\bfalse\b/.test(lineText)) {
    mutants.push({ kind: 'FLIP_BOOL_FALSE', mutated: lineText.replace(/\bfalse\b/, 'true') });
  } else if (/\bTrue\b/.test(lineText)) {
    mutants.push({ kind: 'FLIP_PY_TRUE', mutated: lineText.replace(/\bTrue\b/, 'False') });
  } else if (/\bFalse\b/.test(lineText)) {
    mutants.push({ kind: 'FLIP_PY_FALSE', mutated: lineText.replace(/\bFalse\b/, 'True') });
  }
  // Fallback: throw an explicit sentinel error inside the executed line
  if (mutants.length < 2) {
    const indent = (lineText.match(/^(\s*)/) || ['', ''])[1];
    if (lineText.trim().endsWith(';')) {
      mutants.push({ kind: 'STATEMENT_GUARD_MUTANT', mutated: `${indent}if (true) throw new RuntimeException("P12_MUTANT");` });
    } else {
      mutants.push({ kind: 'STATEMENT_GUARD_MUTANT', mutated: `${indent}throw new Error("P12_MUTANT")` });
    }
  }
  return mutants.slice(0, 2);
}

/**
 * Automated P12 call-site mutation sensitivity check inside a byte-exact `try/finally` rollback sandbox.
 * Proves the targeted characterization test actually exercises and kills a defect at `file:line`.
 */
export async function mutateCheckLite(repoDir, { file, line, cmd, timeoutMin = 5 } = {}) {
  const absRepo = path.resolve(repoDir);
  if (!file || !line || !cmd) {
    return { ok: false, error: '--file, --line, and --cmd are required for P12 mutate-check.' };
  }
  if (SKIP_FLAG_RE.test(cmd)) {
    return { ok: false, ruleId: 'GR-003', error: `Blocked forbidden test-skip flag in --cmd: ${cmd}` };
  }
  const absFile = path.resolve(absRepo, file);
  if (!fs.existsSync(absFile)) {
    return { ok: false, error: `Target source file not found: ${file}` };
  }
  const origBuf = fs.readFileSync(absFile);
  const origSha = sha256File(absFile);
  const origText = origBuf.toString('utf8');
  const eol = origText.includes('\r\n') ? '\r\n' : '\n';
  const lines = origText.split(/\r?\n/);
  const idx = Math.max(0, Number(line) - 1);
  if (idx >= lines.length) {
    return { ok: false, error: `Line ${line} out of range for ${file} (${lines.length} lines).` };
  }

  const mutants = generateLineMutants(lines[idx]);
  const attempts = [];
  let killed = false;
  let killedKind = null;

  try {
    for (const m of mutants) {
      const nextLines = [...lines];
      nextLines[idx] = m.mutated;
      fs.writeFileSync(absFile, nextLines.join(eol), 'utf8');

      const res = await runProcessStreaming(cmd, [], {
        cwd: absRepo,
        shell: true,
        sanitizeEnv: true,
        idleTimeoutMs: Math.max(30_000, Number(timeoutMin || 5) * 60_000),
        maxTimeoutMs: Math.max(60_000, Number(timeoutMin || 5) * 60_000)
      });
      const combined = `${res.stdout}\n${res.stderr}`;
      const isStillbornCompileError =
        res.status !== 0 &&
        /(?:COMPILATION ERROR|SyntaxError:|cannot find symbol|illegal start of expression|error TS\d+)/i.test(combined) &&
        !/(?:AssertionError|AssertionFailedError|Tests run:|FAILED|not ok\b|P12_MUTANT)/i.test(combined);

      attempts.push({
        kind: m.kind,
        exitCode: res.status,
        stillbornCompileError: isStillbornCompileError,
        killed: res.status !== 0 && !isStillbornCompileError
      });

      if (res.status !== 0 && !isStillbornCompileError) {
        killed = true;
        killedKind = m.kind;
        break;
      }
    }
  } finally {
    // Byte-exact restoration guaranteed even on crash/timeout
    fs.writeFileSync(absFile, origBuf);
  }

  const restoredSha = sha256File(absFile);
  const byteExactRestored = restoredSha === origSha;

  return {
    ok: killed && byteExactRestored,
    ruleId: killed ? null : 'P12_MUTANT_SURVIVED',
    file: toPosixRel(absRepo, absFile),
    line: Number(line),
    killed,
    killedKind,
    byteExactRestored,
    attempts
  };
}

export function parseTestsExecutedCount(output) {
  const text = String(output || '');
  let total = 0;

  // Maven Surefire / Failsafe: `Tests run: 12, Failures: 0`
  const mvnMatches = [...text.matchAll(/Tests run:\s*(\d+)/gi)];
  if (mvnMatches.length > 0) {
    total = Math.max(total, ...mvnMatches.map((m) => Number(m[1])));
  }
  // Node test runner: `ℹ tests 6`
  const nodeMatch = text.match(/ℹ\s+tests\s+(\d+)/i);
  if (nodeMatch) total = Math.max(total, Number(nodeMatch[1]));
  // Jest / Vitest: `Tests: 5 passed, 5 total`
  const jestMatch = text.match(/Tests:\s*(?:\d+\s+failed,\s*)?(\d+)\s+passed/i);
  if (jestMatch) total = Math.max(total, Number(jestMatch[1]));
  // Pytest: `4 passed in 0.12s`
  const pyMatch = text.match(/(\d+)\s+passed\b/i);
  if (pyMatch) total = Math.max(total, Number(pyMatch[1]));
  // .NET: `Passed: 5` or `Total tests: 5`
  const dnMatch = text.match(/(?:Total tests|Passed):\s*(\d+)/i);
  if (dnMatch) total = Math.max(total, Number(dnMatch[1]));
  // Go: count `--- PASS:`
  const goPasses = text.match(/---\s+PASS:/g);
  if (goPasses) total = Math.max(total, goPasses.length);
  // Cargo: `test result: ok. 7 passed`
  const cargoMatch = text.match(/test result:\s*ok\.\s*(\d+)\s+passed/i);
  if (cargoMatch) total = Math.max(total, Number(cargoMatch[1]));
  // Ruby RSpec (`5 examples, 0 failures`) / Minitest (`4 runs, 8 assertions`)
  const rspecMatch = text.match(/(\d+)\s+examples?,\s*0\s+failures?/i);
  if (rspecMatch) total = Math.max(total, Number(rspecMatch[1]));
  const minitestMatch = text.match(/(\d+)\s+runs?,\s*\d+\s+assertions?/i);
  if (minitestMatch) total = Math.max(total, Number(minitestMatch[1]));
  // PHPUnit (`OK (6 tests, 12 assertions)`)
  const phpMatch = text.match(/OK\s*\(\s*(\d+)\s+tests?/i);
  if (phpMatch) total = Math.max(total, Number(phpMatch[1]));

  return total;
}

function resolveAdaptiveTimeoutMs(repoDir, requestedTimeoutMin = 20) {
  const mem = readLocalRepoMemory(repoDir);
  const baseMs = Math.max(60_000, Number(requestedTimeoutMin || 20) * 60_000);
  const p95 = Number(mem.p95BuildDurationMs || 0);
  const adaptiveMs = p95 > 0 ? Math.min(45 * 60_000, Math.max(baseMs, Math.round(p95 * 1.5))) : baseMs;
  return {
    timeoutMs: adaptiveMs,
    idleTimeoutMs: Math.max(10 * 60_000, Math.min(adaptiveMs, Math.round(adaptiveMs * 0.6))),
    calibratedFromP95Ms: p95
  };
}

function finalizeBuildResult(absRepo, { cmd, tier, logPath, res, durationMs, timeoutInfo }) {
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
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

  // Record observed build timing / verified command in repo-local memory for adaptive future runs
  try {
    if (ok && durationMs > 0) {
      updateLocalRepoMemory(absRepo, { buildDurationMs: durationMs, verifiedBuildCmd: cmd });
    } else if (!ok) {
      updateLocalRepoMemory(absRepo, {
        rejectedAttempt: { tier: String(tier), status, cmd }
      });
    }
  } catch {
    // non-fatal local-memory persistence error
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
    abortedEarly: Boolean(res.abortedEarly),
    abortMatch: res.abortMatch || null,
    calibratedTimeoutMs: timeoutInfo.timeoutMs,
    logPath: resolvedLog,
    tailExcerpt: combined.split(/\r?\n/).slice(-40).join('\n')
  };
}

function buildAcceleratedBuildEnv(
  absRepo,
  { javaHome = null, nodeHome = null, pythonHome = null, dotnetRoot = null, goRoot = null, rustToolchain = null, runtimeBin = null } = {}
) {
  const env = buildSanitizedEnv(process.env);
  const sep = process.platform === 'win32' ? ';' : ':';
  const prependBin = (dir) => {
    if (!dir) return;
    env.PATH = env.PATH ? `${dir}${sep}${env.PATH}` : dir;
  };
  if (javaHome && String(javaHome).trim()) {
    const jh = String(javaHome).trim();
    env.JAVA_HOME = jh;
    prependBin(path.join(jh, 'bin'));
  }
  if (nodeHome && String(nodeHome).trim()) {
    const nh = String(nodeHome).trim();
    env.NODE_HOME = nh;
    const bin = process.platform === 'win32' && !fs.existsSync(path.join(nh, 'bin', 'node.exe')) ? nh : path.join(nh, 'bin');
    prependBin(bin);
  }
  if (pythonHome && String(pythonHome).trim()) {
    const ph = String(pythonHome).trim();
    env.PYTHON_HOME = ph;
    const bin = process.platform === 'win32' && fs.existsSync(path.join(ph, 'python.exe')) ? ph : path.join(ph, 'bin');
    prependBin(bin);
  }
  if (dotnetRoot && String(dotnetRoot).trim()) {
    const dr = String(dotnetRoot).trim();
    env.DOTNET_ROOT = dr;
    prependBin(dr);
  }
  if (goRoot && String(goRoot).trim()) {
    const gr = String(goRoot).trim();
    env.GOROOT = gr;
    prependBin(path.join(gr, 'bin'));
  }
  if (rustToolchain && String(rustToolchain).trim()) {
    env.RUSTUP_TOOLCHAIN = String(rustToolchain).trim();
  }
  if (runtimeBin && String(runtimeBin).trim()) {
    prependBin(String(runtimeBin).trim());
  }
  if (!env.NODE_COMPILE_CACHE) {
    env.NODE_COMPILE_CACHE = path.join(absRepo, '.foss-remediator', 'node-compile-cache');
  }
  if (!env.MAVEN_OPTS || !/TieredStopAtLevel/i.test(env.MAVEN_OPTS)) {
    env.MAVEN_OPTS = `${env.MAVEN_OPTS ? `${env.MAVEN_OPTS} ` : ''}-XX:+TieredCompilation -XX:TieredStopAtLevel=1`;
  }
  env.DOTNET_CLI_TELEMETRY_OPTOUT = env.DOTNET_CLI_TELEMETRY_OPTOUT || '1';
  env.DOTNET_NOLOGO = env.DOTNET_NOLOGO || '1';
  env.DOTNET_SKIP_FIRST_TIME_EXPERIENCE = env.DOTNET_SKIP_FIRST_TIME_EXPERIENCE || '1';
  env.PIP_DISABLE_PIP_VERSION_CHECK = env.PIP_DISABLE_PIP_VERSION_CHECK || '1';
  env.RUBY_YJIT_ENABLE = env.RUBY_YJIT_ENABLE || '1';
  env.COMPOSER_MEMORY_LIMIT = env.COMPOSER_MEMORY_LIMIT || '-1';
  return env;
}

export function detectRuntimeMismatchLite(output) {
  const txt = String(output || '');
  const m1 = txt.match(/class file (?:has wrong )?version\s+(\d+)\.\d+/i);
  if (m1) {
    const req = Math.max(8, Number(m1[1]) - 44);
    return { mismatched: true, runtimeKind: 'jdk', requiredVersion: String(req), requiredJdkMajor: req, signal: m1[0] };
  }
  const m2 = txt.match(/(?:invalid\s+(?:target|source)\s+release|release\s+version)\s*:?\s*(?:1\.)?(8|11|17|21|22|23|24)/i);
  if (m2) {
    return { mismatched: true, runtimeKind: 'jdk', requiredVersion: String(Number(m2[1])), requiredJdkMajor: Number(m2[1]), signal: m2[0] };
  }
  const mNode =
    txt.match(/The engine "node" is incompatible[^\n]*Expected version[^\d]*(\d{2})/i) ||
    txt.match(/EBADENGINE[^\n]*wanted:\s*\{[^}]*node["']?\s*:\s*["'][^"'\d]*(\d{2})/i) ||
    txt.match(/Unsupported engine[^\n]*node[^\d]*(\d{2})/i) ||
    txt.match(/requires\s+Node(?:\.js)?\s*(?:>=|\^|~|v)?\s*(\d{2})/i);
  if (mNode) {
    return { mismatched: true, runtimeKind: 'node', requiredVersion: mNode[1], requiredJdkMajor: null, signal: mNode[0] };
  }
  const mPy =
    txt.match(/requires\s+a\s+different\s+Python:[^\n]*not\s+in\s+['"][^'"]*?(3\.\d+)/i) ||
    txt.match(/requires\s+Python\s*(?:>=|~=|==)?\s*(3\.\d+)/i) ||
    txt.match(/Python\s+(3\.\d+)\s+(?:or\s+(?:higher|later|newer))\s+is\s+required/i);
  if (mPy) {
    return { mismatched: true, runtimeKind: 'python', requiredVersion: mPy[1], requiredJdkMajor: null, signal: mPy[0] };
  }
  const mNet = txt.match(/NETSDK1045[^\n]*targeting\s+\.NET\s+(\d+\.\d+)/i);
  if (mNet) {
    return { mismatched: true, runtimeKind: 'dotnet', requiredVersion: mNet[1], requiredJdkMajor: null, signal: mNet[0] };
  }
  const mGo = txt.match(/requires\s+[Gg]o\s*(?:>=)?\s*(1\.\d+)/i);
  if (mGo) {
    return { mismatched: true, runtimeKind: 'go', requiredVersion: mGo[1], requiredJdkMajor: null, signal: mGo[0] };
  }
  const mRust = txt.match(/requires\s+rustc\s+(1\.\d+(?:\.\d+)?)/i);
  if (mRust) {
    return { mismatched: true, runtimeKind: 'rust', requiredVersion: mRust[1], requiredJdkMajor: null, signal: mRust[0] };
  }
  return { mismatched: false, runtimeKind: null, requiredVersion: null, requiredJdkMajor: null, signal: null };
}

/**
 * Synchronous real build verifier (sanitized + SOTA accelerated env, adaptive timeout, STOP-003, GR-003).
 */
export function verifyBuildLite(
  repoDir,
  {
    cmd,
    tier = '1',
    logPath = null,
    timeoutMin = 20,
    javaHome = null,
    nodeHome = null,
    pythonHome = null,
    dotnetRoot = null,
    goRoot = null,
    rustToolchain = null,
    runtimeBin = null
  } = {}
) {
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
  const timeoutInfo = resolveAdaptiveTimeoutMs(absRepo, timeoutMin);
  const raw = spawnSync(cmd, [], {
    cwd: absRepo,
    env: buildAcceleratedBuildEnv(absRepo, { javaHome, nodeHome, pythonHome, dotnetRoot, goRoot, rustToolchain, runtimeBin }),
    timeout: timeoutInfo.timeoutMs,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    shell: true,
    windowsHide: true
  });
  const res = {
    status: typeof raw.status === 'number' ? raw.status : 1,
    stdout: raw.stdout || '',
    stderr: raw.stderr || '',
    timedOut: Boolean(raw.error && raw.error.code === 'ETIMEDOUT'),
    abortedEarly: false,
    abortMatch: null
  };
  return finalizeBuildResult(absRepo, {
    cmd,
    tier,
    logPath,
    res,
    durationMs: Date.now() - startedAt,
    timeoutInfo
  });
}

/**
 * Streaming async real build verifier:
 *   - sanitized environment (GR-004) + scoped per-subprocess polyglot runtime pins (`--java-home`,
 *     `--node-home`, `--python-home`, `--dotnet-root`, `--go-root`, `--rust-toolchain`, `--runtime-bin`)
 *   - instant (< 2s) streaming early-abort on Nexus 403 quarantine / 401 auth errors
 *   - adaptive timeout expansion (1.5x -> 2.0x up to 60m) instead of immediately failing on a single build timeout
 *   - deterministic polyglot runtime mismatch diagnosis (`runtimeMismatch`)
 */
export async function verifyBuildLiteAsync(
  repoDir,
  {
    cmd,
    fastCmd = null,
    tier = '1',
    ecosystem = null,
    userInstructions = null,
    logPath = null,
    timeoutMin = 20,
    idleTimeoutMin = null,
    javaHome = null,
    nodeHome = null,
    pythonHome = null,
    dotnetRoot = null,
    goRoot = null,
    rustToolchain = null,
    runtimeBin = null,
    autoSwitchRuntime = true,
    installedRuntimesByKind = null,
    internalNexusUrls = [],
    winningRegistryUrls = [],
    maxAdaptiveTimeoutRetries = 2,
    processRunner = runProcessStreaming
  } = {}
) {
  const absRepo = path.resolve(repoDir);
  if (!cmd || !String(cmd).trim()) {
    return { ok: false, ruleId: 'STOP-003', error: '--cmd is required to execute real build verification.' };
  }
  if (SKIP_FLAG_RE.test(cmd) || (fastCmd && SKIP_FLAG_RE.test(fastCmd))) {
    return { ok: false, ruleId: 'GR-003', error: `Blocked forbidden test-skip or destructive flag in command: ${fastCmd || cmd}` };
  }
  if (/\bcompileall\b|\bpy_compile\b/i.test(cmd)) {
    return { ok: false, ruleId: 'STOP-003', error: 'Syntax-only compileall/py_compile cannot satisfy STOP-003; run a real test runner (testsExecuted >= 1).' };
  }

  const runtimeOpts = { javaHome, nodeHome, pythonHome, dotnetRoot, goRoot, rustToolchain, runtimeBin };
  let effectiveEnv = buildAcceleratedBuildEnv(absRepo, runtimeOpts);
  const hasExplicitRuntimePin = Boolean(javaHome || nodeHome || pythonHome || dotnetRoot || goRoot || rustToolchain || runtimeBin);
  if (!hasExplicitRuntimePin && ecosystem) {
    const resolvedTc = resolveToolchainLite({
      repoDir: absRepo,
      ecosystem,
      userInstructions,
      installedRuntimesByKind,
      env: effectiveEnv
    });
    if (resolvedTc.matched && resolvedTc.scopedEnv) {
      effectiveEnv = { ...effectiveEnv, ...resolvedTc.scopedEnv };
    }
  }
  if (ecosystem && (internalNexusUrls.length > 0 || winningRegistryUrls.length > 0)) {
    const multiOverlay = buildMultiNexusBuildOverlayLite({
      ecosystem,
      repoDir: absRepo,
      internalNexusUrls,
      winningRegistryUrls,
      userMavenSettingsPath: /\s(?:-s|--settings)(?:\s|=)/.test(cmd) ? 'explicit-in-cmd' : null
    });
    if (multiOverlay.applied) {
      effectiveEnv = { ...effectiveEnv, ...(multiOverlay.extraEnv || {}) };
    }
  }

  const timeoutInfo = resolveAdaptiveTimeoutMs(absRepo, timeoutMin);
  let curMaxMs = timeoutInfo.timeoutMs;
  let curIdleMs = idleTimeoutMin ? Math.max(30_000, Number(idleTimeoutMin) * 60_000) : timeoutInfo.idleTimeoutMs;
  const hardCeilingMs = 60 * 60_000;
  const multipliers = [1.5, 2.0];
  let adaptiveRetriesUsed = 0;
  let runtimeSwitched = null;

  // Stage 1 (Optional Principle #15 2-Stage Fast Inner Check): fail fast on targeted tests before full suite!
  if (fastCmd && String(fastCmd).trim()) {
    const fastRes = await processRunner(fastCmd, [], {
      cwd: absRepo,
      env: effectiveEnv,
      shell: true,
      sanitizeEnv: false,
      idleTimeoutMs: Math.min(curIdleMs, 5 * 60_000),
      maxTimeoutMs: Math.min(curMaxMs, 10 * 60_000),
      abortOnPattern: STREAM_ABORT_RE
    });
    if (fastRes.status !== 0 && !fastRes.timedOut) {
      const fastFinalized = finalizeBuildResult(absRepo, {
        cmd: fastCmd,
        tier,
        logPath,
        res: fastRes,
        durationMs: fastRes.durationMs,
        timeoutInfo: { ...timeoutInfo, timeoutMs: curMaxMs }
      });
      return {
        ...fastFinalized,
        failedAtFastStage: true,
        adaptiveRetriesUsed: 0,
        runtimeSwitched: null,
        runtimeMismatch: detectRuntimeMismatchLite(`${fastRes.stdout || ''}\n${fastRes.stderr || ''}`)
      };
    }
  }

  const runFullOnce = (envObj) =>
    processRunner(cmd, [], {
      cwd: absRepo,
      env: envObj,
      shell: true,
      sanitizeEnv: false,
      idleTimeoutMs: curIdleMs,
      maxTimeoutMs: curMaxMs,
      abortOnPattern: STREAM_ABORT_RE
    });

  let res = await runFullOnce(effectiveEnv);

  // Automatic 0-Token Polyglot Runtime Switch (`PIVOT_SWITCH_BUILD_RUNTIME`) on version mismatch!
  if (autoSwitchRuntime && res.status !== 0 && !res.timedOut) {
    const mm = detectRuntimeMismatchLite(`${res.stdout || ''}\n${res.stderr || ''}`);
    if (mm.mismatched && mm.runtimeKind && mm.requiredVersion) {
      const avail =
        installedRuntimesByKind?.[mm.runtimeKind] ||
        (mm.runtimeKind !== 'rust' ? discoverInstalledRuntimesLite({ runtimeKind: mm.runtimeKind }) : []);
      const sel = selectBestMatchingRuntimeLite({
        runtimeKind: mm.runtimeKind,
        requiredVersion: mm.requiredVersion,
        installedRuntimes: avail,
        baseEnv: effectiveEnv
      });
      if (sel.matched && sel.selectedRuntime) {
        effectiveEnv = { ...effectiveEnv, ...sel.scopedEnv };
        const retryRes = await runFullOnce(effectiveEnv);
        runtimeSwitched = {
          runtimeKind: mm.runtimeKind,
          toVersion: sel.selectedRuntime.version,
          home: sel.selectedRuntime.home,
          signal: mm.signal,
          succeeded: retryRes.status === 0
        };
        res = retryRes;
      }
    }
  }

  // Adaptive Build Timeout Expansion (1.5x -> 2.0x up to 60m) instead of immediately failing on timeout!
  while (res.timedOut && adaptiveRetriesUsed < Math.min(Number(maxAdaptiveTimeoutRetries || 0), multipliers.length) && curMaxMs < hardCeilingMs) {
    const mult = multipliers[adaptiveRetriesUsed];
    curMaxMs = Math.min(hardCeilingMs, Math.round(curMaxMs * mult));
    curIdleMs = Math.min(curMaxMs, Math.round(curIdleMs * mult));
    adaptiveRetriesUsed += 1;
    res = await runFullOnce(effectiveEnv);
  }

  const finalized = finalizeBuildResult(absRepo, {
    cmd,
    tier,
    logPath,
    res,
    durationMs: res.durationMs,
    timeoutInfo: { ...timeoutInfo, timeoutMs: curMaxMs }
  });
  const runtimeMismatch = detectRuntimeMismatchLite(`${res.stdout || ''}\n${res.stderr || ''}`);
  return {
    ...finalized,
    status: finalized.ok && runtimeSwitched?.succeeded ? 'VERIFIED_AFTER_RUNTIME_SWITCH' : finalized.status,
    adaptiveRetriesUsed,
    runtimeSwitched,
    runtimeMismatch
  };
}

/**
 * Single-command CI-GATE-01..09 runner:
 *   Runs verify-seal, audit-tests, syntax-check, streaming verify-build, optional P12 mutate-check,
 *   and check-blast in one invocation, writing `.foss-remediator/ci-gate-tier<N>.{json,md}`.
 */
export async function verifyAllLite(
  repoDir,
  {
    tier = '1',
    baseRef = 'HEAD',
    cmd,
    testFiles = [],
    triageJsonPath = null,
    cveCount = 1,
    forbiddenMocks = [],
    logPath = null,
    timeoutMin = 20,
    mutateFile = null,
    mutateLine = null,
    mutateCmd = null
  } = {}
) {
  const absRepo = path.resolve(repoDir);
  const sealPath = path.join(absRepo, SEAL_REL);
  const seal = fs.existsSync(sealPath)
    ? verifyBaselineSeal(absRepo)
    : { ok: false, ruleId: 'GR-001', error: `Missing baseline seal manifest: ${SEAL_REL}` };

  const testAudit =
    testFiles.length > 0
      ? auditTestsLite(absRepo, testFiles, { forbiddenMocks })
      : { ok: true, skipped: true, reason: 'No --files supplied for audit-tests' };

  const blast = checkBlastRadiusLite(absRepo, { baseRef, cveCount, triageJsonPath });
  const syntaxFiles = blast.changedNonTest.map((f) => f.file).concat(testFiles);
  const syntax = syntaxFiles.length > 0 ? syntaxCheckLite(absRepo, syntaxFiles) : { ok: true, checkedCount: 0, results: [], errors: [] };

  let inferredEco = null;
  let inferredNexusUrls = [];
  let inferredWinningUrls = [];
  if (triageJsonPath && fs.existsSync(path.resolve(triageJsonPath))) {
    try {
      const td = JSON.parse(fs.readFileSync(path.resolve(triageJsonPath), 'utf8'));
      inferredEco = td.ecosystem || null;
      inferredNexusUrls = td.configuredInternalNexusUrls || [];
      inferredWinningUrls = [
        ...new Set(
          (td.findings || []).flatMap((f) => [f.selectedRegistryUrl, ...(f.winningRegistryUrls || [])].filter(Boolean))
        )
      ];
    } catch {
      // ignore invalid triage json
    }
  }

  const build = await verifyBuildLiteAsync(absRepo, {
    cmd,
    tier,
    ecosystem: inferredEco,
    internalNexusUrls: inferredNexusUrls,
    winningRegistryUrls: inferredWinningUrls,
    logPath,
    timeoutMin
  });

  const mutation =
    mutateFile && mutateLine
      ? await mutateCheckLite(absRepo, { file: mutateFile, line: mutateLine, cmd: mutateCmd || cmd })
      : { ok: true, skipped: true, reason: 'No --mutate-file/--mutate-line supplied' };

  const gates = [
    { id: 'CI-GATE-01', name: 'Baseline Seal Integrity (GR-001/GR-002)', status: seal.ok ? 'PASS' : 'BLOCK', detail: seal.ok ? `${seal.verifiedCount} sealed test(s) intact` : seal.error || JSON.stringify(seal.violations) },
    { id: 'CI-GATE-02', name: 'Real Native Build & Tests (STOP-003/GR-003)', status: build.ok ? 'PASS' : 'BLOCK', detail: `${build.status} (testsExecuted=${build.testsExecuted ?? 0}, ${build.durationMs ?? 0}ms)` },
    { id: 'CI-GATE-04', name: 'Zero Static Templates & 6-Tag Comments (GR-010v2)', status: testAudit.ok ? (testAudit.skipped ? 'SKIP' : 'PASS') : 'BLOCK', detail: testAudit.skipped ? testAudit.reason : `${testAudit.auditedCount} test file(s) audited` },
    { id: 'CI-GATE-06', name: 'Call-Site Mutation Sensitivity (P12)', status: mutation.ok ? (mutation.skipped ? 'SKIP' : 'PASS') : 'BLOCK', detail: mutation.skipped ? mutation.reason : `killed=${mutation.killed} (${mutation.killedKind || 'none'}), restored=${mutation.byteExactRestored}` },
    { id: 'CI-GATE-SYNTAX', name: 'Pre-Build Syntax Sanity', status: syntax.ok ? 'PASS' : 'BLOCK', detail: `${syntax.checkedCount} file(s) checked` },
    { id: 'CI-GATE-09', name: 'Blast Radius, Parent & External-Only Guard (GR-005)', status: blast.ok ? 'PASS' : 'BLOCK', detail: `${blast.nonTestFiles}/${blast.maxFiles} files, ${blast.nonTestNetLines}/${blast.maxLines} lines` }
  ];

  const ok = Boolean(seal.ok && testAudit.ok && syntax.ok && build.ok && mutation.ok && blast.ok);
  const report = {
    ok,
    tier: String(tier),
    evaluatedAt: new Date().toISOString(),
    gates,
    seal,
    testAudit,
    syntax,
    build,
    mutation,
    blast
  };

  const outDir = path.join(absRepo, '.foss-remediator');
  fs.mkdirSync(outDir, { recursive: true });
  const jsonPath = path.join(outDir, `ci-gate-tier${tier}.json`);
  const mdPath = path.join(outDir, `ci-gate-tier${tier}.md`);
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2) + '\n', 'utf8');

  const mdLines = [
    `# Verification Gate Report — Tier ${tier}`,
    '',
    `- **Overall Verdict:** **${ok ? 'PASS' : 'BLOCK'}**`,
    `- **Evaluated At:** \`${report.evaluatedAt}\``,
    '',
    '| Gate | Check | Verdict | Evidence |',
    '| :--- | :--- | :---: | :--- |',
    ...gates.map((g) => `| \`${g.id}\` | ${g.name} | **${g.status}** | ${g.detail} |`),
    ''
  ];
  fs.writeFileSync(mdPath, mdLines.join('\n'), 'utf8');

  return { ...report, jsonPath, mdPath };
}

async function main() {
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
  } else if (sub === 'syntax-check') {
    const files = String(flags.files || '').split(',').map((s) => s.trim()).filter(Boolean);
    result = syntaxCheckLite(repoDir, files);
  } else if (sub === 'mutate-check') {
    result = await mutateCheckLite(repoDir, {
      file: flags.file,
      line: Number(flags.line || 0),
      cmd: flags.cmd,
      timeoutMin: Number(flags['timeout-min'] || 5)
    });
  } else if (sub === 'verify-build') {
    result = await verifyBuildLiteAsync(repoDir, {
      cmd: flags.cmd,
      fastCmd: flags['fast-cmd'] || null,
      tier: flags.tier || '1',
      ecosystem: flags.ecosystem || null,
      userInstructions: flags['user-instructions'] || null,
      logPath: flags.log || null,
      javaHome: flags['java-home'] || null,
      nodeHome: flags['node-home'] || null,
      pythonHome: flags['python-home'] || null,
      dotnetRoot: flags['dotnet-root'] || null,
      goRoot: flags['go-root'] || null,
      rustToolchain: flags['rust-toolchain'] || null,
      runtimeBin: flags['runtime-bin'] || null,
      autoSwitchRuntime: !flags['no-auto-runtime'],
      timeoutMin: Number(flags['timeout-min'] || 20),
      idleTimeoutMin: flags['idle-timeout-min'] ? Number(flags['idle-timeout-min']) : null
    });
  } else if (sub === 'verify-all') {
    const testFiles = String(flags.files || '').split(',').map((s) => s.trim()).filter(Boolean);
    const forbiddenMocks = String(flags['forbidden-mock'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    result = await verifyAllLite(repoDir, {
      tier: flags.tier || '1',
      baseRef: flags.base || 'HEAD',
      cmd: flags.cmd,
      testFiles,
      triageJsonPath: flags['triage-json'] || null,
      cveCount: Number(flags.cves || 1),
      forbiddenMocks,
      logPath: flags.log || null,
      timeoutMin: Number(flags['timeout-min'] || 20),
      mutateFile: flags['mutate-file'] || null,
      mutateLine: flags['mutate-line'] ? Number(flags['mutate-line']) : null,
      mutateCmd: flags['mutate-cmd'] || null
    });
  } else {
    result = {
      ok: false,
      error: `Unknown subcommand '${sub}'. Use: seal | verify-seal | audit-tests | check-blast | syntax-check | mutate-check | verify-build | verify-all`
    };
  }

  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.ok) process.exit(2);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  });
}
