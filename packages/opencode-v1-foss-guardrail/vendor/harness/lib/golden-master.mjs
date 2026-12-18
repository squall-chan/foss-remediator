import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DEFAULT_SCRUB_KEYS = new Set([
  'timestamp',
  'createdAt',
  'updatedAt',
  'requestId',
  'traceId',
  'refId',
  'id'
]);

export function scrubPayload(value, { scrubKeys = DEFAULT_SCRUB_KEYS } = {}, keyName = '') {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    if (UUID_RE.test(value)) return '<UUID>';
    if (ISO_TIMESTAMP_RE.test(value)) return '<TIMESTAMP>';
    if (scrubKeys.has(keyName) && /^(REM|TXN|REQ)-[A-Z0-9-]+$/i.test(value)) {
      return '<GENERATED_REF>';
    }
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => scrubPayload(item, { scrubKeys }));
  }

  if (typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      const v = value[k];
      if (scrubKeys.has(k) && (typeof v === 'number' || (typeof v === 'string' && v.length > 0))) {
        if (k === 'id' && typeof v === 'number') {
          out[k] = '<ID>';
          continue;
        }
        if (k === 'refId' || k === 'requestId' || k === 'traceId') {
          out[k] = `<${k.toUpperCase()}>`;
          continue;
        }
      }
      out[k] = scrubPayload(v, { scrubKeys }, k);
    }
    return out;
  }

  return value;
}

export function hashCanonical(obj) {
  return crypto.createHash('sha256').update(JSON.stringify(obj)).digest('hex');
}

export function captureGoldenMaster(filePath, records, scrubRules = {}) {
  const normalized = records.map((r) => scrubPayload(r, scrubRules));
  const sorted = [...normalized].sort((a, b) =>
    String(a.scenario || '').localeCompare(String(b.scenario || ''))
  );
  const hash = hashCanonical(sorted);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(
    filePath,
    JSON.stringify({ schemaVersion: '1.0.0', hash, count: sorted.length, records: sorted }, null, 2) + '\n',
    'utf8'
  );
  return { filePath, hash, count: sorted.length };
}

function deepDiff(a, b, currentPath = '$', diffs = [], meta = null) {
  if (a === b) return diffs;
  const attach = (entry) => (meta ? { ...entry, ...meta } : entry);
  if (typeof a !== typeof b || a === null || b === null || Array.isArray(a) !== Array.isArray(b)) {
    diffs.push(attach({ path: currentPath, expected: a, actual: b }));
    return diffs;
  }
  if (Array.isArray(a)) {
    const maxLen = Math.max(a.length, b.length);
    for (let i = 0; i < maxLen; i++) {
      const recMeta =
        meta ||
        (currentPath === '$'
          ? (() => {
              const rec = (a[i] && typeof a[i] === 'object' ? a[i] : null) || (b[i] && typeof b[i] === 'object' ? b[i] : null);
              if (!rec) return null;
              const scenario = rec.scenario != null ? String(rec.scenario) : null;
              const isExploitScenario =
                Boolean(rec.isExploitScenario || rec.securityScenario || rec.exploit) ||
                Boolean(scenario && /exploit|malicious|attack|xss|injection|payload|gadget|rce|ssrf/i.test(scenario));
              return scenario || isExploitScenario ? { scenario, isExploitScenario } : null;
            })()
          : null);
      deepDiff(a[i], b[i], `${currentPath}[${i}]`, diffs, recMeta);
    }
    return diffs;
  }
  if (typeof a === 'object') {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of Array.from(keys).sort()) {
      deepDiff(a[k], b[k], `${currentPath}.${k}`, diffs, meta);
    }
    return diffs;
  }
  diffs.push(attach({ path: currentPath, expected: a, actual: b }));
  return diffs;
}

export function diffGoldenMaster(baselinePath, candidatePath, scrubRules = {}) {
  const baseDoc = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
  const candDoc = JSON.parse(fs.readFileSync(candidatePath, 'utf8'));
  const baseRecords = (baseDoc.records || baseDoc).map((r) => scrubPayload(r, scrubRules));
  const candRecords = (candDoc.records || candDoc).map((r) => scrubPayload(r, scrubRules));
  const baselineHash = hashCanonical(baseRecords);
  const candidateHash = hashCanonical(candRecords);
  // O(1) hash short-circuit: skip recursive deepDiff completely when canonical hashes match!
  if (baselineHash === candidateHash) {
    return {
      matched: true,
      baselineHash,
      candidateHash,
      diffs: []
    };
  }
  const diffs = deepDiff(baseRecords, candRecords);
  return {
    matched: diffs.length === 0,
    baselineHash,
    candidateHash,
    diffs
  };
}

export const GOLDEN_DIFF_CLASSES = Object.freeze({
  BENIGN_COSMETIC_OR_WORDING: 'BENIGN_COSMETIC_OR_WORDING',
  INTENTIONAL_SECURITY_HARDENING: 'INTENTIONAL_SECURITY_HARDENING',
  BREAKING_SCHEMA_OR_PRECISION_REGRESSION: 'BREAKING_SCHEMA_OR_PRECISION_REGRESSION'
});

const DECIMAL_STRING_RE = /^-?\d+(?:\.\d+)?$/;
const STATUS_KEY_RE = /(?:^|\.)(?:status|statusCode|httpStatus|code)$/i;

/**
 * Deterministic Computational Safety Fence (0 LLM tokens):
 * Immediately hard-blocks Golden Master diffs involving financial/numeric precision drift,
 * primitive type changes, schema field removals, or HTTP status regressions — an inferential
 * model can NEVER talk its way past these invariants!
 */
export function classifyDeterministicHardBlockDiff(diff) {
  const p = String(diff?.path || '');
  const exp = diff?.expected;
  const act = diff?.actual;

  // 1. Field removal or structural container break
  if (exp !== undefined && act === undefined) {
    return {
      hardBlocked: true,
      code: 'HARD_BLOCK_SCHEMA_REMOVAL',
      reason: `Field removed at ${p} (expected ${JSON.stringify(exp)}, got undefined).`
    };
  }
  if (
    (exp !== null && typeof exp === 'object') !== (act !== null && typeof act === 'object') ||
    Array.isArray(exp) !== Array.isArray(act)
  ) {
    return {
      hardBlocked: true,
      code: 'HARD_BLOCK_SCHEMA_TYPE_BREAK',
      reason: `Structural schema mismatch at ${p}.`
    };
  }

  // 2. HTTP status code regression (e.g. 200 -> 500, 400 -> 500, 200 -> 404)
  if (STATUS_KEY_RE.test(p)) {
    const expNum = Number(exp);
    const actNum = Number(act);
    if (!Number.isNaN(expNum) && !Number.isNaN(actNum)) {
      const scenarioContext = `${diff?.scenario || ''} ${p}`;
      const isSecurityRejection =
        (Boolean(diff?.isExploitScenario) || /exploit|malicious|attack|xss|injection|payload|gadget|rce|ssrf/i.test(scenarioContext)) &&
        actNum >= 400 &&
        actNum < 500;
      if (!isSecurityRejection) {
        return {
          hardBlocked: true,
          code: 'HARD_BLOCK_STATUS_REGRESSION',
          reason: `HTTP/response status changed at ${p} (${expNum} -> ${actNum}).`
        };
      }
      // Intentional 4xx security rejection on an exploit scenario is eligible for semantic triage (do NOT fall through to numeric check!)
      return { hardBlocked: false, code: null, reason: null };
    }
  }

  // 3. Numeric / financial precision drift or primitive type flip (e.g. "100.50" -> 100.5, "0.1280" -> "0.128", boolean flip)
  if (typeof exp === 'number' || typeof act === 'number' || typeof exp === 'boolean' || typeof act === 'boolean') {
    return {
      hardBlocked: true,
      code: 'HARD_BLOCK_NUMERIC_OR_TYPE_REGRESSION',
      reason: `Numeric/boolean/type change at ${p} (${JSON.stringify(exp)} -> ${JSON.stringify(act)}).`
    };
  }
  if (typeof exp === 'string' && typeof act === 'string') {
    if (DECIMAL_STRING_RE.test(exp.trim()) || DECIMAL_STRING_RE.test(act.trim())) {
      return {
        hardBlocked: true,
        code: 'HARD_BLOCK_FINANCIAL_PRECISION_DRIFT',
        reason: `Numeric/decimal string changed at ${p} ("${exp}" -> "${act}").`
      };
    }
  }

  return { hardBlocked: false, code: null, reason: null };
}

/**
 * Builds a bounded computational Golden-Master Diff Triage Packet (<= 1,500 tokens)
 * ONLY when `diffResult.matched === false`, separating deterministic hard-blocks from
 * ambiguous text/wording diffs where semantic judgment adds genuine ROI.
 */
export function buildGoldenDiffTriagePacket({
  diffResult,
  cveId = null,
  packageKey = null,
  installedVersion = null,
  targetVersion = null,
  repoDir = null
} = {}) {
  const diffs = Array.isArray(diffResult?.diffs) ? diffResult.diffs : [];
  const hardBlockedDiffs = [];
  const ambiguousStringDiffs = [];

  for (const d of diffs) {
    const check = classifyDeterministicHardBlockDiff(d);
    if (check.hardBlocked) {
      hardBlockedDiffs.push({ ...d, hardBlockCode: check.code, hardBlockReason: check.reason });
    } else {
      ambiguousStringDiffs.push(d);
    }
  }

  // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT)
  const compactPromptDigest = [
    `[GOLDEN-MASTER SEMANTIC DIFF TRIAGE — STATIC PREFIX]`,
    `Role: Behavioral-parity diff auditor.`,
    `Allowed Classes: ${Object.values(GOLDEN_DIFF_CLASSES).join(' | ')}.`,
    `Hard Policy: Classify EVERY diff path below strictly into allowed classes. Numeric/precision, HTTP status, and schema removals are ALWAYS hard-blocked; benign/hardening diffs still require human sign-off checkbox.`,
    `--- SHARED CVE & UPGRADE CONTEXT ---`,
    `CVE: ${cveId || 'UNKNOWN'} | Transition: ${packageKey || 'pkg'} ${installedVersion || '?'} -> ${targetVersion || '?'}`,
    `--- VOLATILE RUN DIFF CONTEXT ---`,
    `Total Diffs: ${diffs.length} | Deterministic Hard-Blocks: ${hardBlockedDiffs.length} | Ambiguous Text Diffs: ${ambiguousStringDiffs.length}`,
    ...ambiguousStringDiffs.map(
      (d) =>
        `  - ${d.path}${d.scenario ? ` (scenario=${d.scenario})` : ''}: expected=${JSON.stringify(d.expected).slice(0, 120)} | actual=${JSON.stringify(d.actual).slice(0, 120)}`
    )
  ].join('\n');

  const packet = {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    cveId,
    packageKey,
    installedVersion,
    targetVersion,
    matched: Boolean(diffResult?.matched),
    totalDiffs: diffs.length,
    hardBlockedDiffs,
    ambiguousStringDiffs,
    allowedClasses: Object.values(GOLDEN_DIFF_CLASSES),
    compactPromptDigest
  };

  if (repoDir && cveId) {
    try {
      const outPath = path.join(path.resolve(repoDir), '.foss-remediator', 'evidence', cveId, 'GOLDEN_DIFF_TRIAGE_PACKET.json');
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, JSON.stringify(packet, null, 2) + '\n', 'utf8');
      packet.packetPath = outPath;
    } catch {
      packet.packetPath = null;
    }
  }
  return packet;
}

/**
 * Deterministic Computational Verification Sensor for Golden-Master Semantic Diff Triage:
 *   - Confirms every diff path is classified.
 *   - OVERRIDES & REJECTS any inferential attempt to mark a numeric/precision/status/schema
 *     hard-blocked diff as benign!
 *   - Requires explicit human review sign-off checkbox even when all diffs are benign/hardening.
 */
export function verifyGoldenMasterDiffTriage({ diffResult, triage } = {}) {
  const diffs = Array.isArray(diffResult?.diffs) ? diffResult.diffs : [];
  const violations = [];
  if (!triage || typeof triage !== 'object' || !Array.isArray(triage.classifications)) {
    return {
      verified: false,
      allowProceedWithReviewNote: false,
      requiresHumanApprovalCheckbox: true,
      violations: ['Triage must include a classifications[] array covering every diff path.']
    };
  }

  const byPath = new Map(triage.classifications.map((c) => [String(c?.path || ''), c]));
  const verifiedClassifications = [];
  let breakingCount = 0;

  for (const d of diffs) {
    const hard = classifyDeterministicHardBlockDiff(d);
    const entry = byPath.get(String(d.path || ''));
    const cls = String(entry?.classification || '').trim();

    if (!entry || !Object.values(GOLDEN_DIFF_CLASSES).includes(cls)) {
      violations.push(`Missing or invalid classification for diff path ${d.path}.`);
      breakingCount += 1;
      continue;
    }

    if (hard.hardBlocked && cls !== GOLDEN_DIFF_CLASSES.BREAKING_SCHEMA_OR_PRECISION_REGRESSION) {
      violations.push(
        `Deterministic safety override at ${d.path}: ${hard.code} (${hard.reason}) CANNOT be classified as ${cls}.`
      );
      breakingCount += 1;
      verifiedClassifications.push({
        path: d.path,
        classification: GOLDEN_DIFF_CLASSES.BREAKING_SCHEMA_OR_PRECISION_REGRESSION,
        overriddenByDeterministicFence: true,
        rationale: hard.reason
      });
      continue;
    }

    if (cls === GOLDEN_DIFF_CLASSES.BREAKING_SCHEMA_OR_PRECISION_REGRESSION) {
      breakingCount += 1;
    }
    verifiedClassifications.push({
      path: d.path,
      classification: cls,
      overriddenByDeterministicFence: false,
      rationale: String(entry.rationale || '').trim()
    });
  }

  const verified = violations.length === 0;
  const allowProceedWithReviewNote = verified && breakingCount === 0;

  return {
    verified,
    breakingCount,
    allowProceedWithReviewNote,
    requiresHumanApprovalCheckbox: diffs.length > 0,
    verifiedClassifications,
    summary: triage.summary || '',
    violations
  };
}

/**
 * Full Hybrid Golden-Master Diff Triage:
 *   1. Runs deterministic `diffGoldenMaster()`. If `matched === true` -> returns immediately (`0` tokens!).
 *   2. Runs deterministic hard-block safety fence. If any numeric/financial/status/schema regression
 *      exists -> fast-fails (`HARD_BLOCKED_REGRESSION`) at `0` LLM tokens without waking an agent!
 *   3. If ONLY ambiguous string/wording diffs remain -> builds `GOLDEN_DIFF_TRIAGE_PACKET.json`,
 *      invokes optional `reasonerCallback(packet)`, verifies via `verifyGoldenMasterDiffTriage()`,
 *      and writes `GOLDEN_DIFF_TRIAGE.json` & `.md` with mandatory human sign-off checkbox!
 */
export async function triageGoldenMasterDiff({
  baselinePath,
  candidatePath,
  scrubRules = {},
  cveId = null,
  packageKey = null,
  installedVersion = null,
  targetVersion = null,
  repoDir = null,
  reasonerCallback = null
} = {}) {
  const diffResult = diffGoldenMaster(baselinePath, candidatePath, scrubRules);
  if (diffResult.matched) {
    return {
      matched: true,
      tokensUsed: 0,
      verdict: 'EXACT_MATCH',
      allowProceedWithReviewNote: true,
      requiresHumanApprovalCheckbox: false,
      diffResult
    };
  }

  const packet = buildGoldenDiffTriagePacket({
    diffResult,
    cveId,
    packageKey,
    installedVersion,
    targetVersion,
    repoDir
  });

  // Fast-fail at 0 LLM tokens whenever a deterministic numeric/financial/status/schema hard-block exists!
  if (packet.hardBlockedDiffs.length > 0) {
    return {
      matched: false,
      tokensUsed: 0,
      verdict: 'HARD_BLOCKED_REGRESSION',
      allowProceedWithReviewNote: false,
      requiresHumanApprovalCheckbox: true,
      hardBlockedDiffs: packet.hardBlockedDiffs,
      packet,
      diffResult
    };
  }

  if (typeof reasonerCallback !== 'function') {
    return {
      matched: false,
      tokensUsed: 0,
      verdict: 'NEEDS_SEMANTIC_DIFF_TRIAGE',
      allowProceedWithReviewNote: false,
      requiresHumanApprovalCheckbox: true,
      packetPath: packet.packetPath || null,
      compactPromptDigest: packet.compactPromptDigest,
      packet,
      diffResult
    };
  }

  const rawTriage = await reasonerCallback(packet);
  const verifiedRes = verifyGoldenMasterDiffTriage({ diffResult, triage: rawTriage });

  let jsonPath = null;
  let mdPath = null;
  if (repoDir && cveId) {
    const outDir = path.join(path.resolve(repoDir), '.foss-remediator', 'evidence', cveId);
    fs.mkdirSync(outDir, { recursive: true });
    jsonPath = path.join(outDir, 'GOLDEN_DIFF_TRIAGE.json');
    mdPath = path.join(outDir, 'GOLDEN_DIFF_TRIAGE.md');
    fs.writeFileSync(jsonPath, JSON.stringify({ cveId, ...verifiedRes, diffResult }, null, 2) + '\n', 'utf8');
    const md = [
      `# Golden-Master Semantic Diff Triage — ${cveId}`,
      '',
      `- **Package:** \`${packageKey || 'unknown'}\` (\`${installedVersion || '?'}\` -> \`${targetVersion || '?'}\`)`,
      `- **Verdict:** \`${verifiedRes.allowProceedWithReviewNote ? 'BENIGN_OR_SECURITY_HARDENING_PENDING_SIGNOFF' : 'BREAKING_REGRESSION_BLOCKED'}\``,
      `- **Deterministic Fence Verified:** \`${verifiedRes.verified}\` | **Breaking Regressions:** \`${verifiedRes.breakingCount}\``,
      '',
      '## Classified Diffs',
      ...verifiedRes.verifiedClassifications.map(
        (c) => `- \`${c.path}\` — **\`${c.classification}\`**: ${c.rationale || 'Classified'}`
      ),
      '',
      '## Mandatory Human Review Checkbox',
      '- [ ] Engineer confirmed benign wording / intentional security hardening diffs above do not affect downstream consumers.',
      ''
    ].join('\n');
    fs.writeFileSync(mdPath, md, 'utf8');
  }

  return {
    matched: false,
    verdict: verifiedRes.allowProceedWithReviewNote
      ? 'BENIGN_OR_SECURITY_HARDENING_PENDING_SIGNOFF'
      : 'BREAKING_REGRESSION_BLOCKED',
    ...verifiedRes,
    jsonPath,
    mdPath,
    packet,
    diffResult
  };
}
