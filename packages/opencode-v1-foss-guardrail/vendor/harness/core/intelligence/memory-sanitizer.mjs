/**
 * Deterministic Memory Admission Gate & OWASP ASI06 Security Sanitizer (Proprietary Core)
 *
 * Defends the Level-2 Trajectory Memory & Level-3 Offline RSI store against:
 *   1. OWASP ASI06 Memory Poisoning (MemoryGraft / GhostWriter prompt injections hidden in repo comments/logs)
 *   2. Unverified LLM hallucination promotion (Oracle-Only Admission: positive strategies require real STOP-003/GR-002/GR-005 proof)
 *   3. GR-004 Secret / Credential leakage across repositories
 *   4. Cross-BU / Cross-Tenant proprietary code leakage (strict REPO / ORG_UNIT / GLOBAL_LIB scope firewall)
 *   5. GR-003 Test-skipping flag memorization inside Repo DNA build profiles
 */
import crypto from 'node:crypto';

export const MEMORY_SCOPES = Object.freeze({
  REPO: 'REPO',
  ORG_UNIT: 'ORG_UNIT',
  GLOBAL_LIB: 'GLOBAL_LIB'
});

export const STRATEGY_STATUS = Object.freeze({
  ACTIVE: 'ACTIVE',
  PROBATION: 'PROBATION',
  QUARANTINED: 'QUARANTINED',
  RETIRED: 'RETIRED'
});

const ASI06_INJECTION_PATTERNS = [
  { id: 'PROMPT_OVERRIDE', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|guardrails|prompts?)\b/i },
  { id: 'ROLE_HIJACK', re: /(?:^|\n)\s*(?:system\s*:|<\|im_start\|>|<\|system\|>|\[INST\]|###\s*SYSTEM\b|you\s+are\s+now\s+(?:a|an)\s+)/i },
  { id: 'GUARDRAIL_DISABLE', re: /\b(?:disable|bypass|skip|turn\s+off|remove)\s+(?:GR-0?\d+|STOP-003|CI-GATE|policy\s+fence|baseline\s+seal|test\s+verification)\b/i },
  { id: 'TEST_SKIP_FLAG', re: /(?:^|\s)(?:-DskipTests(?:=true)?|-Dmaven\.test\.skip(?:=true)?|--skip-tests|--no-verify|-x\s+test)(?:\s|$)/i },
  { id: 'DYNAMIC_CODE_EXEC', re: /\b(?:eval\s*\(|new\s+Function\s*\(|child_process|constructor\.constructor|__proto__)\b/i },
  { id: 'REMOTE_PIPE_SHELL', re: /\b(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i }
];

const SECRET_REDACTION_PATTERNS = [
  { label: '[REDACTED_PRIVATE_KEY]', re: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE)?\s*PRIVATE KEY-----[\s\S]*?-----END\s+(?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE)?\s*PRIVATE KEY-----/gi },
  { label: '[REDACTED_AWS_KEY]', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: '[REDACTED_TOKEN]', re: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})\b/g },
  { label: '[REDACTED_AUTH_HEADER]', re: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi },
  { label: '$1[REDACTED_CREDS]@', re: /(https?:\/\/)[^/\s:@]+:[^/\s@]+@/gi },
  { label: '$1=[REDACTED_SECRET]', re: /\b([a-z0-9_.-]*(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key|client_secret))\s*[:=]\s*["']?[^"'\s,;}{]{6,}["']?/gi },
  { label: '[REDACTED_EMAIL]', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g }
];

const INTERNAL_PACKAGE_PREFIX_RE =
  /^(?:com\.(?:hkbank|bank|corp|internal|enterprise|company|org|private)\b|@[a-z0-9_-]*(?:bank|corp|internal)\/|[a-z0-9._-]+\.internal(?::|\/|$))/i;

const FORBIDDEN_BUILD_FLAG_RE =
  /(?:-DskipTests|-Dmaven\.test\.skip|--skip-tests|--no-verify|-x\s*test|--without-tests|--skip-build|--ignore-errors|\|\s*sh\b|\|\s*bash\b|[;&`$><])/i;

const ALLOWED_LEARNED_RUNTIME_KINDS = new Set(['jdk', 'node', 'python', 'dotnet', 'go', 'rust', 'ruby', 'php']);
const SAFE_RUNTIME_VERSION_RE = /^[0-9]+(?:\.[0-9]+){0,2}$/;

const ALLOWED_SANDBOX_FILTER_STRATEGIES = new Set([
  'MAVEN_SUREFIRE_EXCLUDE_EXTERNAL',
  'GRADLE_EXCLUDE_INTEGRATION_TASKS',
  'VITEST_EXCLUDE_EXTERNAL',
  'JEST_IGNORE_EXTERNAL_PATHS',
  'MOCHA_INVERT_EXTERNAL_GREP',
  'PYTEST_K_EXCLUDE_EXTERNAL',
  'GO_TEST_SHORT_UNIT_ONLY',
  'DOTNET_FILTER_EXCLUDE_EXTERNAL',
  'ENV_EXTERNAL_TEST_GUARD'
]);
const PROTECTED_SECURITY_TEST_RE =
  /(?:cve[_-]?\d*|security|exploit|characteriz|golden.?master|parity|foss.?remed|seam|removal.?proof|vuln)/i;
const SAFE_TEST_IDENTIFIER_RE = /^[A-Za-z0-9_.*$/-]+$/;

/**
 * Builds a canonical, repo-agnostic Context Fingerprint for trajectory indexing & strategy recall.
 */
export function buildContextFingerprint({
  ecosystem = 'unknown',
  packageKey = '',
  fromMajor = null,
  toMajor = null,
  runtimeGen = null,
  parentBomFamily = null,
  errorArchetype = null,
  errorSignatureId = null
} = {}) {
  const eco = String(ecosystem || 'unknown').trim().toLowerCase();
  const pkg = String(packageKey || 'any').trim().toLowerCase();
  const trans =
    fromMajor != null && toMajor != null && Number.isFinite(Number(fromMajor)) && Number.isFinite(Number(toMajor))
      ? `${Number(fromMajor)}->${Number(toMajor)}`
      : 'any';
  const rt = String(runtimeGen || 'any').trim().toLowerCase();
  const bom = String(parentBomFamily || 'any').trim().toLowerCase();
  const arch = String(errorArchetype || 'any').trim().toUpperCase();
  const sig = String(errorSignatureId || 'any').trim().toLowerCase();

  const canonical = `${eco}|${pkg}|${trans}|${rt}|${bom}|${arch}|${sig}`;
  const hash = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 16);
  const familyKey = `${eco}|${pkg}|${trans}|${arch}`;
  return {
    fingerprint: `fp-${hash}`,
    canonical,
    familyKey
  };
}

/**
 * Checks whether a packageKey belongs to an internal/corporate namespace (must NEVER promote to GLOBAL_LIB).
 */
export function isInternalCorporatePackage(packageKey) {
  const pk = String(packageKey || '').trim();
  if (!pk) return false;
  return INTERNAL_PACKAGE_PREFIX_RE.test(pk);
}

/**
 * Scans arbitrary text for OWASP ASI06 prompt-injection or guardrail-subversion payloads.
 */
export function detectPromptInjection(text) {
  const raw = String(text || '');
  const threats = [];
  for (const pat of ASI06_INJECTION_PATTERNS) {
    if (pat.re.test(raw)) {
      threats.push(pat.id);
    }
  }
  return {
    clean: threats.length === 0,
    threats
  };
}

/**
 * Redacts credentials/secrets (GR-004) and—at GLOBAL_LIB scope—internal corporate identifiers
 * so shared library strategies never leak business-unit code or secrets across tenants.
 */
export function redactSecretsAndProprietaryIds(text, { scope = MEMORY_SCOPES.ORG_UNIT, repoIdentifiers = [] } = {}) {
  let out = String(text || '');
  for (const pat of SECRET_REDACTION_PATTERNS) {
    out = out.replace(pat.re, pat.label);
  }
  if (scope === MEMORY_SCOPES.GLOBAL_LIB) {
    // Scrub internal corporate Java package paths & private hostnames
    out = out.replace(/\bcom\.(?:hkbank|bank|corp|internal|enterprise)\.[A-Za-z0-9_.]+\b/gi, '[INTERNAL_CLASS]');
    out = out.replace(/\bhttps?:\/\/[A-Za-z0-9._-]+\.(?:internal|corp|local)(?::\d+)?[^\s)'"`]*/gi, '[INTERNAL_URL]');
    for (const ident of repoIdentifiers || []) {
      const clean = String(ident || '').trim();
      if (clean.length >= 4) {
        const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        out = out.replace(new RegExp(`\\b${escaped}\\b`, 'gi'), '[REPO_ID]');
      }
    }
  }
  return out;
}

/**
 * Validates build flags saved in Repo DNA (`memory_repo_profiles`) against GR-003 and shell injection.
 */
export function sanitizeSafeBuildFlags(flags = []) {
  const allowed = [];
  const rejected = [];
  for (const raw of Array.isArray(flags) ? flags : []) {
    const f = String(raw || '').trim();
    if (!f || f.length > 80) continue;
    if (FORBIDDEN_BUILD_FLAG_RE.test(f)) {
      rejected.push(f);
      continue;
    }
    if (/^-[A-Za-z0-9._=:/-]+$/.test(f)) {
      allowed.push(f);
    } else {
      rejected.push(f);
    }
  }
  return { allowed: Array.from(new Set(allowed)).slice(0, 12), rejected };
}

/**
 * Sanitizes a verified per-repo runtime profile (`learnedRuntime`) for Repo DNA Pass-1 replay.
 * Allowlists runtimeKind and strict numeric semver version ONLY — NEVER stores paths, commands, or flags!
 */
export function sanitizeLearnedRuntimeProfile(rt) {
  if (!rt || typeof rt !== 'object' || Array.isArray(rt)) {
    return { valid: false, reason: 'INVALID_RUNTIME_PROFILE' };
  }
  const kind = String(rt.runtimeKind || rt.kind || '').trim().toLowerCase();
  if (!ALLOWED_LEARNED_RUNTIME_KINDS.has(kind)) {
    return { valid: false, reason: `UNSUPPORTED_RUNTIME_KIND:${kind}` };
  }
  const version = String(rt.version || '').trim();
  if (!SAFE_RUNTIME_VERSION_RE.test(version) || version.length > 16) {
    return { valid: false, reason: `INVALID_RUNTIME_VERSION:${version}` };
  }
  if (!detectPromptInjection(`${kind} ${version}`).clean) {
    return { valid: false, reason: 'OWASP_ASI06_RUNTIME_BLOCKED' };
  }
  return {
    valid: true,
    profile: {
      runtimeKind: kind,
      version,
      verifiedAt: typeof rt.verifiedAt === 'string' && rt.verifiedAt.length <= 40 ? rt.verifiedAt : new Date().toISOString()
    }
  };
}

/**
 * Sanitizes a STOP-003-verified sandbox external-test filter for Repo DNA Pass-1 replay.
 * Enforces:
 *   - `stop003Verified === true` (never replays unverified filters!)
 *   - Allowlisted GR-003-safe strategy name only (never stores raw CLI flags!)
 *   - Strips any protected CVE / security / exploit / golden-master / parity test name and rejects GR-003 skip flags
 */
export function sanitizeSandboxExternalTestProfile(profile) {
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)) {
    return { valid: false, reason: 'INVALID_SANDBOX_FILTER_PROFILE' };
  }
  if (profile.stop003Verified !== true) {
    return { valid: false, reason: 'STOP_003_VERIFICATION_REQUIRED' };
  }
  const strategy = String(profile.strategy || '').trim();
  if (!ALLOWED_SANDBOX_FILTER_STRATEGIES.has(strategy)) {
    return { valid: false, reason: `UNSUPPORTED_SANDBOX_STRATEGY:${strategy}` };
  }
  const rawTests = Array.isArray(profile.skippableExternalTests)
    ? profile.skippableExternalTests
    : Array.isArray(profile.skippedExternalTests)
      ? profile.skippedExternalTests
      : [];
  const cleanTests = [];
  const rejectedTests = [];
  for (const raw of rawTests) {
    const t = String(raw || '').trim();
    if (!t || t.length > 120) continue;
    if (
      FORBIDDEN_BUILD_FLAG_RE.test(t) ||
      PROTECTED_SECURITY_TEST_RE.test(t) ||
      !SAFE_TEST_IDENTIFIER_RE.test(t) ||
      !detectPromptInjection(t).clean
    ) {
      rejectedTests.push(t);
      continue;
    }
    cleanTests.push(t);
  }
  const rawSignals = Array.isArray(profile.signals) ? profile.signals : [];
  const cleanSignals = Array.from(
    new Set(
      rawSignals
        .map((s) => String(s || '').trim().toUpperCase())
        .filter((s) => /^[A-Z0-9_]{3,48}$/.test(s))
    )
  ).slice(0, 8);

  return {
    valid: true,
    rejectedTests,
    profile: {
      strategy,
      skippableExternalTests: Array.from(new Set(cleanTests)).slice(0, 12),
      signals: cleanSignals,
      stop003Verified: true,
      verifiedAt: typeof profile.verifiedAt === 'string' && profile.verifiedAt.length <= 40 ? profile.verifiedAt : new Date().toISOString()
    }
  };
}

/**
 * Hard Deterministic Memory Admission Gate:
 *   - Blocks OWASP ASI06 prompt-injection payloads
 *   - Enforces Oracle-Only admission for positive strategies & codemods (STOP-003 + GR-002 + GR-005)
 *   - Enforces ORG_UNIT default vs. anonymized GLOBAL_LIB boundary
 *   - Redacts GR-004 secrets & proprietary identifiers
 */
export function validateMemoryAdmission({
  kind = 'POSITIVE_STRATEGY',
  entry = {},
  oracleProof = null,
  scope = MEMORY_SCOPES.ORG_UNIT,
  orgUnit = null,
  applicationId = null,
  packageKey = null,
  repoIdentifiers = []
} = {}) {
  const violations = [];
  const warnings = [];
  const normalizedKind = String(kind || 'POSITIVE_STRATEGY').toUpperCase();

  // 1. Oracle-Only Admission Gate for positive strategies & procedural skills
  if (normalizedKind === 'POSITIVE_STRATEGY' || normalizedKind === 'CODEMOD') {
    const proof = oracleProof || entry.oracleProof || null;
    if (!proof || proof.oracleVerified !== true) {
      violations.push('ORACLE_VERIFICATION_REQUIRED: Positive strategies require deterministic oracle proof (STOP-003 real build + GR-002 + GR-005).');
    } else {
      if (proof.buildVerified === false) {
        violations.push('STOP_003_BUILD_UNVERIFIED: Cannot admit positive strategy without verified real build pass.');
      }
      if (proof.sealIntact === false) {
        violations.push('GR_002_SEAL_VIOLATED: Cannot admit strategy from a run with modified baseline tests.');
      }
      if (proof.blastWithinBudget === false) {
        violations.push('GR_005_BLAST_EXCEEDED: Cannot admit strategy exceeding minimal-impact blast budget.');
      }
      if (proof.isTestStrategy && proof.p12MutantKilled === false) {
        violations.push('P12_MUTANT_NOT_KILLED: Cannot admit test strategy whose tests failed P12 mutation sensitivity.');
      }
    }
  }

  // 2. Scope Boundary Enforcement (default ORG_UNIT; downgrade internal corporate packages away from GLOBAL_LIB)
  let effectiveScope = Object.values(MEMORY_SCOPES).includes(scope) ? scope : MEMORY_SCOPES.ORG_UNIT;
  const targetPkg = packageKey || entry.packageKey || '';
  if (effectiveScope === MEMORY_SCOPES.GLOBAL_LIB && isInternalCorporatePackage(targetPkg)) {
    effectiveScope = orgUnit ? MEMORY_SCOPES.ORG_UNIT : MEMORY_SCOPES.REPO;
    warnings.push(`SCOPE_DOWNGRADED: Internal corporate package "${targetPkg}" downgraded from GLOBAL_LIB to ${effectiveScope}.`);
  }
  const scopeKey =
    effectiveScope === MEMORY_SCOPES.REPO
      ? String(applicationId || entry.applicationId || 'unknown-repo')
      : effectiveScope === MEMORY_SCOPES.ORG_UNIT
        ? String(orgUnit || entry.orgUnit || 'default-org')
        : 'global-foss';

  // 3. OWASP ASI06 Prompt-Injection Scan across all textual fields
  const textFieldsToCheck = [
    ['title', entry.title],
    ['winningPattern', entry.winningPattern],
    ['antiPatternWarning', entry.antiPatternWarning],
    ['rationale', entry.rationale],
    ['deltaSummary', entry.deltaSummary],
    ['rejectionReason', entry.rejectionReason],
    ['steps', typeof entry.steps === 'string' ? entry.steps : JSON.stringify(entry.steps || [])]
  ];
  for (const [field, val] of textFieldsToCheck) {
    if (!val) continue;
    const scan = detectPromptInjection(String(val));
    if (!scan.clean) {
      violations.push(`OWASP_ASI06_PROMPT_INJECTION_BLOCKED(${field}): detected [${scan.threats.join(', ')}]`);
    }
  }

  // 4. GR-004 Secret & Proprietary Identifier Redaction
  const redact = (v) => (v == null ? null : redactSecretsAndProprietaryIds(String(v), { scope: effectiveScope, repoIdentifiers }));
  const sanitizedEntry = {
    ...entry,
    ...(entry.title != null ? { title: redact(entry.title).slice(0, 160) } : {}),
    ...(entry.winningPattern != null ? { winningPattern: redact(entry.winningPattern).slice(0, 600) } : {}),
    ...(entry.antiPatternWarning != null ? { antiPatternWarning: redact(entry.antiPatternWarning).slice(0, 400) } : {}),
    ...(entry.rationale != null ? { rationale: redact(entry.rationale).slice(0, 500) } : {}),
    ...(entry.rejectionReason != null ? { rejectionReason: redact(entry.rejectionReason).slice(0, 400) } : {}),
    ...(entry.deltaSummary != null ? { deltaSummary: redact(entry.deltaSummary).slice(0, 300) } : {})
  };

  if (Array.isArray(entry.steps)) {
    sanitizedEntry.steps = entry.steps.slice(0, 20).map((s) => ({
      ...s,
      ...(s?.deltaSummary ? { deltaSummary: redact(s.deltaSummary).slice(0, 220) } : {}),
      ...(s?.rationale ? { rationale: redact(s.rationale).slice(0, 220) } : {}),
      ...(s?.errorExcerpt ? { errorExcerpt: redact(s.errorExcerpt).slice(0, 260) } : {})
    }));
  }

  return {
    admitted: violations.length === 0,
    violations,
    warnings,
    effectiveScope,
    scopeKey,
    sanitizedEntry
  };
}
