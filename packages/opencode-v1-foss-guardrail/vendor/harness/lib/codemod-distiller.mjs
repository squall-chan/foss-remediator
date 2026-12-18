/**
 * LLM-to-Codemod & Cohesive-Family Distillation Flywheel (Wave 4 C->I #1)
 *
 * Turns O(N) LLM Track D migrations into O(1):
 *   1. After Repo #1 passes real build verification (STOP-003) + GR-002 + GR-005,
 *      1 Tier-3 distillation call converts `{ gitDiff, codeGraphDelta, errorSignature }`
 *      into a STRICTLY DECLARATIVE JSON structural rewrite spec (ZERO `eval()` / `Function()`).
 *   2. Deterministic Replay Equivalence Sensor replays the candidate rule against a clean
 *      pre-patch snapshot of Repo #1 and requires 100% normalized byte-for-byte equivalence
 *      with the verified post-patch files before persisting into SQLite `verified_codemods`.
 *   3. Repos #2..#500 hit `verified_codemods` inside `executeDeterministicCodemod()` at
 *      0 LLM tokens in < 50ms!
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';

export const ALLOWED_CODEMOD_OPS = Object.freeze({
  REPLACE_LITERAL: 'REPLACE_LITERAL',
  REPLACE_IMPORT: 'REPLACE_IMPORT',
  INSERT_IMPORT_IF_MISSING: 'INSERT_IMPORT_IF_MISSING',
  REPLACE_REGEX_BOUNDED: 'REPLACE_REGEX_BOUNDED'
});

const UNSAFE_CODE_RE = /\b(?:eval\s*\(|new\s+Function\b|child_process|require\s*\(|process\.exit|rm\s+-rf|__proto__|constructor\.constructor)\b/i;
const REDOS_NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)[+*?]|\(\?![^)]*[+*]\)[+*]/;

function normalizeEol(text) {
  return String(text || '').replace(/\r\n/g, '\n');
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Deterministic Safety Sensor: validates that a distilled codemod spec is 100% declarative JSON
 * (ZERO executable JS, ZERO ReDoS regexes, bounded operation count & valid extensions).
 */
export function validateDeclarativeCodemodSpec(spec = {}) {
  const violations = [];
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    return { valid: false, violations: ['Codemod spec must be a plain JSON object'] };
  }
  const rawSerialized = JSON.stringify(spec);
  if (UNSAFE_CODE_RE.test(rawSerialized)) {
    violations.push('FORBIDDEN_DYNAMIC_EXECUTION: Codemod spec contains executable code or unsafe prototype/shell tokens (0 eval policy).');
  }
  const ops = Array.isArray(spec.operations) ? spec.operations : [];
  if (ops.length === 0) {
    violations.push('EMPTY_OPERATIONS: Codemod spec must include 1..15 declarative operations.');
  }
  if (ops.length > 15) {
    violations.push(`TOO_MANY_OPERATIONS: ${ops.length} exceeds safe declarative cap (<= 15).`);
  }
  const exts = Array.isArray(spec.extensions) ? spec.extensions : [];
  for (const ext of exts) {
    if (!/^\.[a-z0-9]{1,8}$/i.test(String(ext))) {
      violations.push(`INVALID_EXTENSION: "${ext}" must match .ext format.`);
    }
  }
  for (let i = 0; i < ops.length; i++) {
    const op = ops[i];
    const kind = String(op?.op || '').toUpperCase();
    if (!ALLOWED_CODEMOD_OPS[kind]) {
      violations.push(`UNSUPPORTED_OP[${i}]: "${op?.op}" not in [${Object.values(ALLOWED_CODEMOD_OPS).join(', ')}]`);
      continue;
    }
    if (kind === ALLOWED_CODEMOD_OPS.REPLACE_LITERAL) {
      if (!op.find || typeof op.find !== 'string' || typeof op.replace !== 'string') {
        violations.push(`INVALID_REPLACE_LITERAL[${i}]: requires non-empty string 'find' and string 'replace'.`);
      }
    } else if (kind === ALLOWED_CODEMOD_OPS.REPLACE_IMPORT) {
      if (!op.fromImport || !op.toImport || typeof op.fromImport !== 'string' || typeof op.toImport !== 'string') {
        violations.push(`INVALID_REPLACE_IMPORT[${i}]: requires non-empty 'fromImport' and 'toImport'.`);
      }
    } else if (kind === ALLOWED_CODEMOD_OPS.INSERT_IMPORT_IF_MISSING) {
      if (!op.importLine || typeof op.importLine !== 'string') {
        violations.push(`INVALID_INSERT_IMPORT[${i}]: requires non-empty 'importLine'.`);
      }
    } else if (kind === ALLOWED_CODEMOD_OPS.REPLACE_REGEX_BOUNDED) {
      const pat = String(op.pattern || '');
      if (!pat || pat.length > 220 || typeof op.replace !== 'string') {
        violations.push(`INVALID_REPLACE_REGEX[${i}]: pattern must be 1..220 chars with string 'replace'.`);
      } else if (REDOS_NESTED_QUANTIFIER_RE.test(pat)) {
        violations.push(`REDOS_RISK[${i}]: nested quantifier regex blocked for safety.`);
      } else {
        try {
          new RegExp(pat, String(op.flags || 'gm').replace(/[^gimsu]/g, ''));
        } catch (err) {
          violations.push(`MALFORMED_REGEX[${i}]: ${err.message}`);
        }
      }
    }
  }
  return { valid: violations.length === 0, violations };
}

/**
 * Pure deterministic declarative transform engine (ZERO `eval()` / `Function()`).
 */
export function applyDeclarativeRulesToSource(source, operations = []) {
  let out = normalizeEol(source);
  const original = out;
  const notes = [];

  for (const rawOp of operations || []) {
    const op = String(rawOp?.op || '').toUpperCase();
    if (rawOp.requireContains && !out.includes(String(rawOp.requireContains))) continue;

    if (op === ALLOWED_CODEMOD_OPS.REPLACE_LITERAL) {
      const find = String(rawOp.find);
      const replace = String(rawOp.replace);
      if (out.includes(find)) {
        out = out.split(find).join(replace);
        notes.push(rawOp.note || `Replaced literal "${find.slice(0, 48)}"`);
      }
    } else if (op === ALLOWED_CODEMOD_OPS.REPLACE_IMPORT) {
      const fromImport = String(rawOp.fromImport);
      const toImport = String(rawOp.toImport);
      const re = new RegExp(`^(${escapeRegExp(fromImport)})$`, 'gm');
      if (re.test(out)) {
        out = out.replace(re, toImport);
        notes.push(rawOp.note || `Replaced import "${fromImport}" -> "${toImport}"`);
      } else if (out.includes(fromImport)) {
        out = out.split(fromImport).join(toImport);
        notes.push(rawOp.note || `Replaced import "${fromImport}" -> "${toImport}"`);
      }
    } else if (op === ALLOWED_CODEMOD_OPS.INSERT_IMPORT_IF_MISSING) {
      const importLine = String(rawOp.importLine).trim();
      if (rawOp.onlyIfChanged && out === original) continue;
      if (!out.includes(importLine)) {
        const importRe = /^((?:import|from)\s+[^\n]+\n)/m;
        const pkgRe = /^(package\s+[^\n]+\n)/m;
        if (importRe.test(out)) {
          out = out.replace(importRe, `$1${importLine}\n`);
        } else if (pkgRe.test(out)) {
          out = out.replace(pkgRe, `$1\n${importLine}\n`);
        } else {
          out = `${importLine}\n${out}`;
        }
        notes.push(rawOp.note || `Inserted import "${importLine}"`);
      }
    } else if (op === ALLOWED_CODEMOD_OPS.REPLACE_REGEX_BOUNDED) {
      const safeFlags = String(rawOp.flags || 'gm').replace(/[^gimsu]/g, '') || 'g';
      const re = new RegExp(String(rawOp.pattern), safeFlags.includes('g') ? safeFlags : `${safeFlags}g`);
      if (re.test(out)) {
        re.lastIndex = 0;
        out = out.replace(re, String(rawOp.replace));
        notes.push(rawOp.note || `Applied bounded pattern /${String(rawOp.pattern).slice(0, 48)}/`);
      }
    }
  }

  return {
    changed: out !== original,
    output: out,
    notes
  };
}

/**
 * Builds a 3-Zone Static-Prefix-First distillation prompt packet for Tier-3 distillation
 * after Repo #1 passes real build verification.
 */
export function buildCodemodDistillationPacket({
  ecosystem,
  packageKey,
  fromVersion,
  toVersion,
  gitDiff = '',
  codeGraphDelta = null,
  errorSignature = null,
  sourceRepo = null,
  cveId = null
} = {}) {
  const fromMajor = Number.parseInt(String(fromVersion || '0').split('.')[0], 10) || 0;
  const toMajor = Number.parseInt(String(toVersion || '0').split('.')[0], 10) || 0;

  const compactPromptDigest = [
    `[CODEMOD DISTILLATION PACKET — STATIC PREFIX]`,
    `Role: Tier-3 declarative AST/codemod distiller converting a verified Repo #1 upgrade diff into a reusable 0-token JSON rewrite rule.`,
    `Allowed Declarative Ops (ZERO eval/JS): ${Object.values(ALLOWED_CODEMOD_OPS).join(' | ')}`,
    `Hard Sensor: Every emitted rule is deterministically replayed against Repo #1's clean pre-patch files and MUST produce exact diff equivalence before saving.`,
    `Output Contract: Return strict JSON { "ruleId", "extensions": [".java"|".ts"|".py"], "operations": [{ "op", ... }], "cohesiveFamilyPackages": [...], "rationale": "..." }.`,
    `--- SHARED UPGRADE TRANSITION ---`,
    `Ecosystem: ${ecosystem || 'unknown'} | Package: ${packageKey || 'unknown'} | Major Transition: ${fromMajor}.x (${fromVersion}) -> ${toMajor}.x (${toVersion}) | CVE: ${cveId || 'N/A'}`,
    ...(errorSignature ? [`Solved Error Signature: ${errorSignature}`] : []),
    `--- VOLATILE REPO #1 VERIFIED DIFF ---`,
    `Source Repo: ${sourceRepo || 'repo-1'}`,
    ...(codeGraphDelta ? [`Code-Graph Delta: ${JSON.stringify(codeGraphDelta).slice(0, 500)}`] : []),
    `Verified Git Diff (Bounded <= 3000 chars):\n${String(gitDiff || '').slice(0, 3000)}`
  ].join('\n');

  return {
    schemaVersion: '1.0',
    ecosystem: String(ecosystem || 'unknown').toLowerCase(),
    packageKey: String(packageKey || '').toLowerCase(),
    fromVersion: String(fromVersion || ''),
    toVersion: String(toVersion || ''),
    fromMajor,
    toMajor,
    cveId: cveId || null,
    sourceRepo: sourceRepo || null,
    errorSignature: errorSignature || null,
    allowedOps: Object.values(ALLOWED_CODEMOD_OPS),
    compactPromptDigest
  };
}

/**
 * Deterministic Replay Equivalence Sensor + Flywheel Persistence:
 * Verifies a candidate declarative codemod rule by replaying it over Repo #1's clean
 * pre-patch file map and asserting 100% exact equivalence with Repo #1's verified post-patch
 * files before persisting to SQLite `verified_codemods` (+ optional `learned_cohesive_families`).
 */
export async function verifyAndDistillCodemod({
  ecosystem,
  packageKey,
  fromVersion,
  toVersion,
  prePatchFiles = {},
  postPatchFiles = {},
  gitDiff = '',
  codeGraphDelta = null,
  errorSignature = null,
  sourceRepo = null,
  cveId = null,
  candidateRule = null,
  distillerCallback = null,
  cohesiveFamilyPackages = [],
  ledger = null
} = {}) {
  const fromMajor = Number.parseInt(String(fromVersion || '0').split('.')[0], 10) || 0;
  const toMajor = Number.parseInt(String(toVersion || '0').split('.')[0], 10) || 0;
  const packet = buildCodemodDistillationPacket({
    ecosystem,
    packageKey,
    fromVersion,
    toVersion,
    gitDiff,
    codeGraphDelta,
    errorSignature,
    sourceRepo,
    cveId
  });

  const modelRouting = selectModelForTask({ component: 'codemod_distillation', isCodemodDistillation: true });
  let spec = candidateRule;
  let usedLlm = false;
  let latencyMs = 0;

  if (!spec && typeof distillerCallback === 'function') {
    usedLlm = true;
    const t0 = Date.now();
    spec = await distillerCallback(packet, { modelRouting });
    latencyMs = Date.now() - t0;
  }

  const safety = validateDeclarativeCodemodSpec(spec);
  if (!safety.valid) {
    if (usedLlm && ledger && typeof ledger.recordLlmInvocation === 'function') {
      try {
        ledger.recordLlmInvocation({
          applicationId: sourceRepo,
          cveId,
          component: 'codemod_distillation',
          modelTier: modelRouting.tier,
          modelName: modelRouting.model,
          promptTokens: spec?.usage?.promptTokens ?? estimateTokensFromText(packet.compactPromptDigest),
          cachedTokens: spec?.usage?.cachedTokens ?? 0,
          completionTokens: spec?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(spec || {})),
          latencyMs,
          succeeded: false,
          outcomeCode: 'SAFETY_SENSOR_REJECTED'
        });
      } catch {
        // non-fatal
      }
    }
    return {
      distilled: false,
      replayVerified: false,
      reason: `Safety sensor rejected candidate codemod: ${safety.violations.join('; ')}`,
      violations: safety.violations,
      modelRouting,
      packet
    };
  }

  // Deterministic Replay Equivalence Check against Repo #1 clean pre-patch snapshot!
  const fileNames = Object.keys(prePatchFiles || {});
  if (fileNames.length === 0) {
    return {
      distilled: false,
      replayVerified: false,
      reason: 'Cannot verify codemod replay equivalence without prePatchFiles & postPatchFiles.',
      violations: ['MISSING_REPLAY_SNAPSHOT'],
      modelRouting,
      packet
    };
  }

  const mismatches = [];
  let filesReplayed = 0;
  let filesChanged = 0;
  for (const rel of fileNames) {
    const before = normalizeEol(prePatchFiles[rel]);
    const expectedAfter = normalizeEol(postPatchFiles[rel] ?? before);
    const replayed = applyDeclarativeRulesToSource(before, spec.operations);
    filesReplayed += 1;
    if (replayed.changed) filesChanged += 1;
    if (normalizeEol(replayed.output) !== expectedAfter) {
      mismatches.push({
        file: rel,
        expectedExcerpt: expectedAfter.slice(0, 200),
        replayedExcerpt: replayed.output.slice(0, 200)
      });
    }
  }

  if (mismatches.length > 0 || filesChanged === 0) {
    if (usedLlm && ledger && typeof ledger.recordLlmInvocation === 'function') {
      try {
        ledger.recordLlmInvocation({
          applicationId: sourceRepo,
          cveId,
          component: 'codemod_distillation',
          modelTier: modelRouting.tier,
          modelName: modelRouting.model,
          promptTokens: spec?.usage?.promptTokens ?? estimateTokensFromText(packet.compactPromptDigest),
          cachedTokens: spec?.usage?.cachedTokens ?? 0,
          completionTokens: spec?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(spec)),
          latencyMs,
          succeeded: false,
          outcomeCode: 'REPLAY_MISMATCH'
        });
      } catch {
        // non-fatal
      }
    }
    return {
      distilled: false,
      replayVerified: false,
      reason:
        filesChanged === 0
          ? 'Replay sensor rejected no-op codemod (0 files changed during replay).'
          : `Replay sensor detected ${mismatches.length} file mismatch(es) vs Repo #1 verified post-patch files.`,
      mismatches,
      modelRouting,
      packet
    };
  }

  const ruleId =
    String(spec.ruleId || '').trim() ||
    `distilled-${String(packageKey).replace(/[^a-z0-9]+/gi, '-').toLowerCase()}-${fromMajor}-to-${toMajor}-${crypto
      .createHash('sha256')
      .update(JSON.stringify(spec.operations))
      .digest('hex')
      .slice(0, 8)}`;

  const persistedRule = {
    ruleId,
    ecosystem: String(ecosystem || 'unknown').toLowerCase(),
    packageKey: String(packageKey || '').toLowerCase(),
    fromMajor,
    toMajor,
    extensions: Array.isArray(spec.extensions) && spec.extensions.length > 0 ? spec.extensions : ['.java', '.js', '.ts', '.py'],
    operations: spec.operations,
    replayVerified: true,
    sourceRepo,
    cveId,
    rationale: String(spec.rationale || 'Distilled from verified Repo #1 build-passing migration')
  };

  let savedToLedger = false;
  let learnedFamilySaved = null;
  const familyPkgs = Array.from(
    new Set([
      ...(Array.isArray(cohesiveFamilyPackages) ? cohesiveFamilyPackages : []),
      ...(Array.isArray(spec.cohesiveFamilyPackages) ? spec.cohesiveFamilyPackages : [])
    ])
  ).filter(Boolean);

  if (ledger && typeof ledger.upsertVerifiedCodemod === 'function') {
    ledger.upsertVerifiedCodemod(persistedRule);
    savedToLedger = true;
    if (familyPkgs.length >= 2 && typeof ledger.upsertLearnedCohesiveFamily === 'function') {
      const famId = `learned-${String(ecosystem).toLowerCase()}-${crypto
        .createHash('sha256')
        .update(familyPkgs.map((p) => p.toLowerCase()).sort().join('|'))
        .digest('hex')
        .slice(0, 10)}`;
      learnedFamilySaved = ledger.upsertLearnedCohesiveFamily({
        familyId: famId,
        ecosystem,
        memberPackages: familyPkgs,
        sourceSignatureId: errorSignature
      });
    }
    if (usedLlm && typeof ledger.recordLlmInvocation === 'function') {
      try {
        ledger.recordLlmInvocation({
          applicationId: sourceRepo,
          cveId,
          component: 'codemod_distillation',
          modelTier: modelRouting.tier,
          modelName: modelRouting.model,
          promptTokens: spec?.usage?.promptTokens ?? estimateTokensFromText(packet.compactPromptDigest),
          cachedTokens: spec?.usage?.cachedTokens ?? 0,
          completionTokens: spec?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(spec)),
          latencyMs,
          succeeded: true,
          outcomeCode: `DISTILLED:${ruleId}`
        });
      } catch {
        // non-fatal
      }
    }
  }

  return {
    distilled: true,
    replayVerified: true,
    savedToLedger,
    filesReplayed,
    filesChanged,
    rule: persistedRule,
    learnedFamilySaved,
    modelRouting,
    packet
  };
}

function yamlQuote(str) {
  return JSON.stringify(String(str ?? ''));
}

function extractJavaTypeFromImport(line) {
  const m = String(line || '').match(/^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;?/);
  return m ? m[1].trim() : String(line || '').trim();
}

/**
 * Exports a distilled, replay-verified declarative codemod rule as a standards-compliant
 * OpenRewrite YAML LST recipe (`specs.openrewrite.org/v1beta/recipe`) for zero-token
 * CI/CD execution via `mvn org.openrewrite.maven:rewrite-maven-plugin:run` or Moderne CLI (v6.0-C).
 */
export function exportDistilledRuleAsOpenRewriteYaml(rule, { outPath = null } = {}) {
  const spec = rule?.rule || rule;
  if (!spec || !Array.isArray(spec.operations) || spec.operations.length === 0) {
    throw new Error('Cannot export OpenRewrite YAML: codemod rule must contain a non-empty `operations` array.');
  }

  const slug = String(spec.ruleId || spec.packageKey || 'migration')
    .replace(/[^A-Za-z0-9]+/g, '.')
    .replace(/^\.+|\.+$/g, '')
    .slice(0, 64);
  const recipeName = `dev.fossremediator.generated.${slug || 'CodemodRecipe'}`;
  const displayName = `FOSS Remediator Distilled Upgrade: ${spec.packageKey || slug} (${spec.fromVersion || spec.fromMajor || '?'} -> ${spec.toVersion || spec.toMajor || '?'})`;
  const description = String(
    spec.rationale ||
      `Auto-distilled and replay-verified migration recipe generated by FOSS Remediator for ${spec.packageKey || slug}.`
  ).replace(/\r?\n/g, ' ');

  const recipeListLines = [];
  let mappedOperationsCount = 0;

  for (const opObj of spec.operations) {
    const op = String(opObj.op || '').toUpperCase();
    if (op === ALLOWED_CODEMOD_OPS.REPLACE_IMPORT) {
      const oldImp = extractJavaTypeFromImport(opObj.fromImport || opObj.from);
      const newImp = extractJavaTypeFromImport(opObj.toImport || opObj.to);
      if (oldImp.endsWith('.*') || newImp.endsWith('.*') || (!/[A-Z]/.test(oldImp.split('.').pop() || '') && oldImp.includes('.'))) {
        const oldPkg = oldImp.replace(/\.\*$/, '');
        const newPkg = newImp.replace(/\.\*$/, '');
        recipeListLines.push(
          `  - org.openrewrite.java.ChangePackage:`,
          `      oldPackageName: ${yamlQuote(oldPkg)}`,
          `      newPackageName: ${yamlQuote(newPkg)}`,
          `      recursive: true`
        );
      } else {
        recipeListLines.push(
          `  - org.openrewrite.java.ChangeType:`,
          `      oldFullyQualifiedTypeName: ${yamlQuote(oldImp)}`,
          `      newFullyQualifiedTypeName: ${yamlQuote(newImp)}`
        );
      }
      mappedOperationsCount++;
    } else if (op === ALLOWED_CODEMOD_OPS.INSERT_IMPORT_IF_MISSING || op === 'ENSURE_IMPORT') {
      const fqType = extractJavaTypeFromImport(opObj.importLine || opObj.value);
      recipeListLines.push(
        `  - org.openrewrite.java.AddImport:`,
        `      type: ${yamlQuote(fqType)}`,
        `      onlyIfReferenced: true`
      );
      mappedOperationsCount++;
    } else if (op === ALLOWED_CODEMOD_OPS.REPLACE_LITERAL) {
      recipeListLines.push(
        `  - org.openrewrite.text.FindAndReplace:`,
        `      find: ${yamlQuote(opObj.find ?? opObj.from)}`,
        `      replace: ${yamlQuote(opObj.replace ?? opObj.to)}`,
        `      regex: false`
      );
      mappedOperationsCount++;
    } else if (op === ALLOWED_CODEMOD_OPS.REPLACE_REGEX_BOUNDED) {
      recipeListLines.push(
        `  - org.openrewrite.text.FindAndReplace:`,
        `      find: ${yamlQuote(opObj.pattern)}`,
        `      replace: ${yamlQuote(opObj.replace)}`,
        `      regex: true`
      );
      mappedOperationsCount++;
    }
  }

  const yaml = [
    `---`,
    `type: specs.openrewrite.org/v1beta/recipe`,
    `name: ${recipeName}`,
    `displayName: ${yamlQuote(displayName)}`,
    `description: ${yamlQuote(description)}`,
    `tags:`,
    `  - foss-remediator`,
    `  - distilled-codemod`,
    ...(spec.cveId ? [`  - ${String(spec.cveId).toLowerCase()}`] : []),
    `recipeList:`,
    ...recipeListLines,
    ''
  ].join('\n');

  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(path.resolve(outPath), yaml, 'utf8');
  }

  return {
    recipeName,
    mappedOperationsCount,
    yaml,
    outPath: outPath ? path.resolve(outPath) : null
  };
}
