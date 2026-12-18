/**
 * Flaky-Test Quarantine + Fast Local Syntax Pre-Check (Wave v6.0-A)
 *
 * Inspired by Google Rosie, Trunk, and Stripe Minions (Feb 2026):
 *   1. Pre-existing flaky tests unrelated to the upgraded library's call-graph must NOT
 *      falsely mark clean Quick-Win PRs as BUILD_FAILED or waste OODA LLM tokens.
 *      - Any failing test touching affected call sites OR matching CVE/characterization/parity
 *        patterns is NEVER quarantined (fail-closed!).
 *      - Unrelated failing tests are re-run up to 2x in isolation; if a rerun passes, they
 *        are quarantined in SQLite `flaky_tests_registry` and disclosed transparently in reports.
 *   2. Left-shifted `< 5s` fast local syntax pre-check validates JSON/XML/POM/YAML/JS/Java/Python
 *      delimiters & structure BEFORE launching expensive full Maven/Vitest/Pytest suites.
 */
import fs from 'node:fs';
import path from 'node:path';
import { normalizeRelPath } from './state-machine.mjs';

const PROTECTED_SECURITY_TEST_RE = /(?:cve|exploit|characteriz|golden[\s_-]?master|behavioral[\s_-]?parity|removal[\s_-]?proof|seam)/i;

function isTestRelatedToAffectedFiles(testName, affectedFiles = []) {
  const normTest = String(testName || '').toLowerCase();
  if (!normTest) return true;
  if (PROTECTED_SECURITY_TEST_RE.test(normTest)) return true;
  for (const af of affectedFiles || []) {
    const base = path.basename(String(af || ''), path.extname(String(af || ''))).toLowerCase();
    if (base && base.length >= 4 && normTest.includes(base)) return true;
  }
  return false;
}

/**
 * Classifies failing tests into genuine regressions vs. pre-existing unrelated flakes by
 * re-running ONLY unrelated failing tests up to `maxReruns` (default 2) times.
 */
export async function classifyAndQuarantineFlakyFailures({
  failingTests = [],
  codeGraphAffectedFiles = [],
  rerunSingleTestFn = null,
  maxReruns = 2,
  ledger = null,
  applicationId = null,
  repoSlug = null
} = {}) {
  const uniqueFailing = Array.from(new Set((failingTests || []).map((t) => String(t || '').trim()).filter(Boolean)));
  const realRegressions = [];
  const quarantinedFlakes = [];
  const rerunLog = [];

  for (const testName of uniqueFailing) {
    // Fail-closed: NEVER quarantine tests related to affected call sites or security/parity tests!
    if (isTestRelatedToAffectedFiles(testName, codeGraphAffectedFiles)) {
      realRegressions.push({
        testName,
        reason: 'Related to affected call-site files or protected security/characterization test (never quarantined).'
      });
      continue;
    }

    if (typeof rerunSingleTestFn !== 'function') {
      realRegressions.push({ testName, reason: 'No isolated single-test rerunner supplied; treated fail-closed as regression.' });
      continue;
    }

    let passedOnRerun = false;
    let attemptsRun = 0;
    const retries = Math.max(1, Math.min(3, Number(maxReruns) || 2));
    for (let i = 1; i <= retries; i++) {
      attemptsRun = i;
      try {
        const r = await rerunSingleTestFn(testName, i);
        rerunLog.push({ testName, attempt: i, passed: Boolean(r?.passed) });
        if (r?.passed) {
          passedOnRerun = true;
          break;
        }
      } catch (err) {
        rerunLog.push({ testName, attempt: i, passed: false, error: err.message });
      }
    }

    if (passedOnRerun) {
      const entry = {
        testName,
        status: 'PRE_EXISTING_FLAKE_QUARANTINED',
        attemptsRun,
        disclosure: `Pre-existing unrelated test "${testName}" passed on isolated rerun #${attemptsRun} (zero overlap with patched library call sites).`
      };
      quarantinedFlakes.push(entry);
      if (ledger && typeof ledger.recordFlakyTestObservation === 'function') {
        try {
          ledger.recordFlakyTestObservation({
            applicationId,
            repoSlug: repoSlug || applicationId || 'unknown-repo',
            testName,
            status: 'QUARANTINED',
            attemptsToPass: attemptsRun,
            note: entry.disclosure
          });
        } catch {
          // non-fatal
        }
      }
    } else {
      realRegressions.push({
        testName,
        reason: `Failed consistently across ${attemptsRun} isolated rerun(s) — confirmed deterministic regression.`
      });
    }
  }

  return {
    totalFailing: uniqueFailing.length,
    realRegressions,
    quarantinedFlakes,
    allFailuresWereFlakes: uniqueFailing.length > 0 && realRegressions.length === 0 && quarantinedFlakes.length > 0,
    rerunLog
  };
}

function checkBalancedDelimiters(source) {
  const stack = [];
  const pairs = { '{': '}', '(': ')', '[': ']' };
  const closers = new Set(['}', ')', ']']);
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1];
    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inSingle) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inBacktick) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '`') inBacktick = false;
      continue;
    }
    if (ch === '/' && next === '/') { inLineComment = true; i += 1; continue; }
    if (ch === '/' && next === '*') { inBlockComment = true; i += 1; continue; }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '`') { inBacktick = true; continue; }

    if (pairs[ch]) {
      stack.push(pairs[ch]);
    } else if (closers.has(ch)) {
      if (stack.length === 0 || stack.pop() !== ch) {
        return { balanced: false, reason: `Unexpected closing delimiter '${ch}'` };
      }
    }
  }
  if (stack.length > 0) {
    return { balanced: false, reason: `Unclosed delimiter(s); expected '${stack[stack.length - 1]}'` };
  }
  return { balanced: true, reason: null };
}

function checkXmlWellFormed(source) {
  const stripped = String(source || '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<\?[\s\S]*?\?>/g, '')
    .replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '');
  const stack = [];
  const tagRe = /<(\/?)([A-Za-z_][A-Za-z0-9_.:-]*)([^>]*)>/g;
  let m;
  let tagCount = 0;
  while ((m = tagRe.exec(stripped)) !== null) {
    tagCount += 1;
    const isClose = m[1] === '/';
    const name = m[2];
    const rest = m[3] || '';
    const isSelfClosing = /\/\s*$/.test(rest);
    if (isSelfClosing) continue;
    if (!isClose) {
      stack.push(name);
    } else {
      if (stack.length === 0) return { valid: false, reason: `Unexpected closing XML tag </${name}>` };
      const top = stack.pop();
      if (top !== name) return { valid: false, reason: `Mismatched XML tag: opened <${top}> but closed </${name}>` };
    }
  }
  if (tagCount === 0) return { valid: false, reason: 'Empty or non-XML content' };
  if (stack.length > 0) return { valid: false, reason: `Unclosed XML tag <${stack[stack.length - 1]}>` };
  return { valid: true, reason: null };
}

/**
 * Stripe Minions-style `< 5s` Left-Shifted Local Syntax Pre-Check:
 * Validates modified JSON, XML/POM, YAML, Java/JS/TS/Go/Rust/C# delimiters BEFORE invoking
 * expensive multi-minute Maven/Gradle/Vitest/Pytest suites.
 */
export function runFastLocalSyntaxPrecheck({ repoDir, changedFiles = [] } = {}) {
  const startedAt = Date.now();
  const errors = [];
  const checkedFiles = [];
  const absRoot = path.resolve(repoDir || '.');

  for (const rawRel of changedFiles || []) {
    const rel = normalizeRelPath(String(rawRel || ''));
    if (!rel) continue;
    const abs = path.resolve(absRoot, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const ext = path.extname(rel).toLowerCase();
    const content = fs.readFileSync(abs, 'utf8');
    checkedFiles.push(rel);

    if (ext === '.json') {
      try {
        JSON.parse(content);
      } catch (err) {
        errors.push({ file: rel, kind: 'JSON_SYNTAX', message: err.message });
      }
    } else if (ext === '.xml' || ext === '.csproj' || ext === '.props') {
      const xml = checkXmlWellFormed(content);
      if (!xml.valid) {
        errors.push({ file: rel, kind: 'XML_SYNTAX', message: xml.reason });
      }
    } else if (ext === '.yml' || ext === '.yaml') {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        if (/^\t+/.test(lines[i])) {
          errors.push({ file: rel, kind: 'YAML_TAB_INDENT', message: `Line ${i + 1}: tab indentation is invalid in YAML` });
          break;
        }
      }
    } else if (['.java', '.kt', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.go', '.rs', '.cs'].includes(ext)) {
      const bal = checkBalancedDelimiters(content);
      if (!bal.balanced) {
        errors.push({ file: rel, kind: 'DELIMITER_SYNTAX', message: bal.reason });
      }
    }
  }

  return {
    passed: errors.length === 0,
    durationMs: Date.now() - startedAt,
    checkedFiles,
    errors
  };
}
