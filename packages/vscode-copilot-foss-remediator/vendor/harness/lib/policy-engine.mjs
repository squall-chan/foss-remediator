import fs from 'node:fs';
import path from 'node:path';
import {
  PHASES,
  TRACKS,
  appendAuditLog,
  getStateDir,
  getStatePath,
  loadState,
  normalizeRelPath,
  saveState,
  sha256File
} from './state-machine.mjs';
import { evaluateEolHorizon } from './sca-normalizer.mjs';
import { measureBlastRadius } from './blast-radius.mjs';

const MANIFEST_BASENAMES = new Set([
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'libs.versions.toml',
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'requirements.txt',
  'pyproject.toml',
  'poetry.lock',
  'go.mod',
  'go.sum',
  'cargo.toml',
  'gemfile',
  'composer.json',
  'directory.packages.props'
]);

const WRITE_TOOLS = new Set([
  'edit',
  'write',
  'patch',
  'apply_patch',
  'edit_file',
  'write_file',
  'replace_file_content',
  'multi_replace_file_content',
  'write_to_file',
  'create_file',
  'multiedit'
]);

const FORBIDDEN_CMD_PATTERNS = [
  { pattern: /-DskipTests\b/i, reason: 'Skipping tests via -DskipTests is prohibited by banking verification policy' },
  { pattern: /-DskipITs\b/i, reason: 'Skipping integration tests via -DskipITs is prohibited by banking verification policy' },
  { pattern: /-Dmaven\.test\.skip(?:\s*=\s*true|\b(?!\s*=\s*false))/i, reason: 'Skipping test compilation via -Dmaven.test.skip is prohibited' },
  { pattern: /-DfailIfNoTests\s*=\s*false/i, reason: 'Masking empty test runs via -DfailIfNoTests=false is prohibited' },
  { pattern: /\b(?:gradle|gradlew(?:\.bat)?)\b[^|;&]*\s-x\s+(?:test|check)\b/i, reason: 'Skipping Gradle tests via -x test/-x check is prohibited' },
  { pattern: /--passWithNoTests\b/i, reason: 'Bypassing test execution via --passWithNoTests is prohibited' },
  { pattern: /\bgo\s+test\b[^|;&]*\s-skip(?:=|\s)/i, reason: 'Skipping Go tests via go test -skip is prohibited' },
  { pattern: /--no-verify\b/i, reason: 'Bypassing git hooks via --no-verify is prohibited' },
  { pattern: /\bgit\s+commit\b[^|;&]*\s-(?:[a-z]*n[a-z]*)\b/i, reason: 'Bypassing git commit hooks via -n is prohibited' },
  { pattern: /\bgit\s+push\b[^|;&]*(?:--force(?:-with-lease)?\b|\s-f\b)/i, reason: 'Force pushing is prohibited' },
  { pattern: /\brm\s+-rf\b.*\.foss-remediator/i, reason: 'Deleting immutable .foss-remediator audit state is prohibited' }
];

const SECRET_FILE_PATTERNS = [
  /(^|\/)\.env(\.|$)/i,
  /\.(jks|p12|pfx|pem|key|keystore)$/i,
  /credentials/i,
  /application-prod\.(properties|ya?ml)$/i,
  /secrets?\.(json|ya?ml|properties|env)$/i
];

const SHELL_SECRET_PATTERNS = [
  /(?:^|[\s"'/])\.env(?:\.[a-z0-9._-]+)?(?=$|[\s"'|;&>])/i,
  /(?:^|[\s"'/])[^\s"'/]*\.(?:jks|p12|pfx|pem|key|keystore)(?=$|[\s"'|;&>])/i,
  /(?:^|[\s"'/])[^\s"'/]*credentials[^\s"'/]*(?=$|[\s"'|;&>])/i,
  /(?:^|[\s"'/])application-prod\.(?:properties|ya?ml)(?=$|[\s"'|;&>])/i,
  /(?:^|[\s"'/])secrets?\.(?:json|ya?ml|properties|env)(?=$|[\s"'|;&>])/i
];

function collectEditedText(args = {}) {
  const chunks = [];
  for (const key of ['newString', 'content', 'Content', 'Replacement', 'replacement', 'ReplacementContent', 'CodeContent', 'patchText', 'patch', 'diff']) {
    if (typeof args[key] === 'string' && args[key].length > 0) chunks.push(args[key]);
  }
  const editsList = args.edits || args.Edits || args.ReplacementChunks;
  if (Array.isArray(editsList)) {
    for (const e of editsList) {
      if (typeof e?.newString === 'string') chunks.push(e.newString);
      if (typeof e?.Replacement === 'string') chunks.push(e.Replacement);
      if (typeof e?.replacement === 'string') chunks.push(e.replacement);
      if (typeof e?.ReplacementContent === 'string') chunks.push(e.ReplacementContent);
    }
  }
  return chunks.join('\n');
}

function estimateEditedNetLines(args = {}) {
  let total = 0;
  const countLines = (s) => (typeof s === 'string' && s.length > 0 ? s.split(/\r?\n/).length : 0);
  const directPairs = [
    [args.oldString, args.newString],
    [args.Target, args.Replacement],
    [args.target, args.replacement],
    [args.TargetContent, args.ReplacementContent]
  ];
  for (const [oldS, newS] of directPairs) {
    if (typeof newS === 'string' || typeof oldS === 'string') {
      total += Math.max(countLines(oldS), countLines(newS));
    }
  }
  if (typeof args.content === 'string' || typeof args.Content === 'string' || typeof args.CodeContent === 'string') {
    total += countLines(args.content || args.Content || args.CodeContent);
  }
  const editsList = args.edits || args.Edits || args.ReplacementChunks;
  if (Array.isArray(editsList)) {
    for (const e of editsList) {
      total += Math.max(
        countLines(e?.oldString || e?.Target || e?.target || e?.TargetContent),
        countLines(e?.newString || e?.Replacement || e?.replacement || e?.ReplacementContent)
      );
    }
  }
  const patchText = args.patchText || args.patch || args.diff;
  if (typeof patchText === 'string' && patchText.length > 0) {
    let added = 0;
    let removed = 0;
    for (const line of patchText.split(/\r?\n/)) {
      if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('***')) continue;
      if (line.startsWith('+')) added += 1;
      else if (line.startsWith('-')) removed += 1;
    }
    total += Math.max(added, removed);
  }
  return total;
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Extracts target version changes scoped specifically to packageKey across Maven, npm, pip, Gradle, and NuGet
 * so unrelated versions (e.g., <project><version>1.0.0-SNAPSHOT</version>) never trigger false positives,
 * and property/multiedit mutations cannot bypass GR-009.
 */
function extractScopedCandidateVersions(editedText, packageKey, fallbackTargetVersion) {
  const found = new Set();
  if (!editedText) {
    if (fallbackTargetVersion) found.add(fallbackTargetVersion);
    return Array.from(found);
  }

  const [group, artifact] = packageKey.includes(':') ? packageKey.split(':') : [null, packageKey];
  const shortTokens = new Set([artifact]);
  if (group === 'org.springframework.boot' || artifact?.startsWith('spring-boot')) {
    shortTokens.add('spring-boot');
  }

  // 1. Maven <dependency> block matching groupId + artifactId
  if (group && artifact) {
    const depBlockRe = new RegExp(
      `<dependency>[\\s\\S]*?<groupId>\\s*${escapeRegExp(group)}\\s*</groupId>[\\s\\S]*?<artifactId>\\s*${escapeRegExp(artifact)}\\s*</artifactId>[\\s\\S]*?<version>\\s*([^<$\\s]+)\\s*</version>[\\s\\S]*?</dependency>`,
      'gi'
    );
    for (const m of editedText.matchAll(depBlockRe)) found.add(m[1]);
  }

  // 2. Maven <properties> entry matching artifact/family token (e.g. <snakeyaml.version>2.2</snakeyaml.version> or <spring-boot.version>4.0.2</spring-boot.version>)
  for (const tok of shortTokens) {
    if (!tok) continue;
    const propRe = new RegExp(`<${escapeRegExp(tok)}(?:\\.version|-version)>\\s*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)\\s*</`, 'gi');
    for (const m of editedText.matchAll(propRe)) found.add(m[1]);
  }

  // 3. package.json ("pkg": "ver"), requirements.txt (pkg==ver), Gradle ('group:artifact:ver'), .csproj (Include="pkg" Version="ver")
  if (artifact) {
    const npmRe = new RegExp(`["']${escapeRegExp(artifact)}["']\\s*:\\s*["'][~^>=<\\s]*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)["']`, 'gi');
    for (const m of editedText.matchAll(npmRe)) found.add(m[1]);

    const pipRe = new RegExp(`(?:^|\\n)\\s*${escapeRegExp(artifact)}\\s*(?:==|>=|~=|<=)\\s*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)`, 'gi');
    for (const m of editedText.matchAll(pipRe)) found.add(m[1]);

    const csprojRe = new RegExp(`Include=["']${escapeRegExp(artifact)}["'][^>]*Version=["']([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)["']`, 'gi');
    for (const m of editedText.matchAll(csprojRe)) found.add(m[1]);
  }
  if (group && artifact) {
    const gradleRe = new RegExp(`${escapeRegExp(group)}:${escapeRegExp(artifact)}:([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)`, 'gi');
    for (const m of editedText.matchAll(gradleRe)) found.add(m[1]);
  }

  // 4. Single-fragment <version>X.Y.Z</version> edit (not a full <project> file)
  if (found.size === 0 && !/<project[\s>]/i.test(editedText)) {
    const singleVer = editedText.match(/<version>\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*<\/version>/);
    if (singleVer) found.add(singleVer[1]);
  }

  if (found.size === 0 && fallbackTargetVersion) {
    found.add(fallbackTargetVersion);
  }
  return Array.from(found);
}

function isManifestFile(relPath) {
  const base = path.basename(normalizeRelPath(relPath)).toLowerCase();
  return MANIFEST_BASENAMES.has(base) || base.endsWith('.csproj');
}

function isTestFile(relPath) {
  const norm = normalizeRelPath(relPath).toLowerCase();
  return (
    /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(norm) ||
    /(test|tests|spec)\.(java|kt|kts|ts|tsx|js|jsx|mjs|cjs|py|cs|go|rb|php|rs)$/i.test(norm) ||
    /(^|\/)test_[^/]+\.py$/i.test(norm) ||
    /(^|\/)[^/]+_test\.(go|rb|py|rs)$/i.test(norm) ||
    /(^|\/)[^/]+_spec\.rb$/i.test(norm)
  );
}

function isSecretPath(filePath) {
  const norm = normalizeRelPath(filePath);
  return SECRET_FILE_PATTERNS.some((re) => re.test(norm));
}

function extractTargetPaths(args = {}, cwd = process.cwd()) {
  const rawPaths = [];
  const pushIfStr = (v) => {
    if (typeof v === 'string' && v.trim()) rawPaths.push(v.trim());
  };
  pushIfStr(args.filePath);
  pushIfStr(args.path);
  pushIfStr(args.file);
  pushIfStr(args.targetPath);
  pushIfStr(args.TargetFile);
  pushIfStr(args.Path);
  if (Array.isArray(args.files)) {
    for (const f of args.files) {
      if (typeof f === 'string') pushIfStr(f);
      else if (f && typeof f === 'object') {
        pushIfStr(f.filePath || f.path || f.file || f.targetPath || f.TargetFile);
      }
    }
  }
  const editsList = args.edits || args.Edits;
  if (Array.isArray(editsList)) {
    for (const e of editsList) {
      if (e && typeof e === 'object') {
        pushIfStr(e.filePath || e.path || e.file || e.targetPath || e.TargetFile);
      }
    }
  }
  const patchText = args.patchText || args.patch || args.diff || args.input;
  if (typeof patchText === 'string' && patchText.length > 0) {
    for (const m of patchText.matchAll(/^\*\*\*\s+(?:Update|Add|Delete|Move to)\s+File:\s*(.+)$/gm)) {
      pushIfStr(m[1]);
    }
    for (const m of patchText.matchAll(/^\+\+\+\s+(?:b\/)?([^\t\r\n]+)$/gm)) {
      const p = m[1].trim();
      if (p && p !== '/dev/null') pushIfStr(p);
    }
    for (const m of patchText.matchAll(/^---\s+(?:a\/)?([^\t\r\n]+)$/gm)) {
      const p = m[1].trim();
      if (p && p !== '/dev/null') pushIfStr(p);
    }
  }
  const dedup = new Set();
  for (const candidate of rawPaths) {
    const abs = path.isAbsolute(candidate) ? path.resolve(candidate) : path.resolve(cwd, candidate);
    dedup.add(abs);
  }
  return Array.from(dedup);
}

function extractTargetPath(args = {}, cwd = process.cwd()) {
  const list = extractTargetPaths(args, cwd);
  return list[0] || null;
}

const _stateRootCache = new Map(); // dir -> { root, expiresAt }
const STATE_ROOT_TTL_MS = 2000;

/**
 * Walks upward from a file/directory path to find the nearest active .foss-remediator/state.json.
 * Caches directory -> stateRoot resolutions for 2s to eliminate repeated stat syscalls on every tool call!
 */
export function findTargetStateRoot(absPath) {
  if (!absPath) return null;
  let cur = path.resolve(absPath);
  try {
    const st = fs.statSync(cur);
    if (st.isFile()) cur = path.dirname(cur);
  } catch {
    cur = path.dirname(cur);
  }
  const startDir = cur;
  const now = Date.now();
  const cached = _stateRootCache.get(startDir);
  if (cached && cached.expiresAt > now) {
    if (!cached.root || fs.existsSync(getStatePath(cached.root))) {
      return cached.root;
    }
  }
  while (true) {
    if (fs.existsSync(getStatePath(cur))) {
      _stateRootCache.set(startDir, { root: cur, expiresAt: now + STATE_ROOT_TTL_MS });
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      _stateRootCache.set(startDir, { root: null, expiresAt: now + STATE_ROOT_TTL_MS });
      return null;
    }
    cur = parent;
  }
}

/**
 * Pure pre-execution guardrail evaluation (GR-001, GR-002, GR-003, GR-004, GR-007, GR-008, GR-009).
 */
export function evaluateBeforeTool({ tool, args = {}, cwd = process.cwd(), referenceDate = null, eolCatalog = null }) {
  const toolLower = String(tool || '').toLowerCase();

  // GR-003 & GR-004: Globally block destructive/test-skipping shell commands and secret references
  if (toolLower === 'bash' || toolLower === 'shell' || toolLower === 'run_command') {
    const cmd = String(args.command || args.CommandLine || '');
    const normalizedCmd = cmd.replace(/\\/g, '/');
    for (const rule of FORBIDDEN_CMD_PATTERNS) {
      if (rule.pattern.test(normalizedCmd)) {
        return { allow: false, ruleId: 'GR-003', reason: rule.reason };
      }
    }
    for (const re of SHELL_SECRET_PATTERNS) {
      if (re.test(normalizedCmd)) {
        return { allow: false, ruleId: 'GR-004', reason: `Command references restricted secret/keystore pattern (${re})` };
      }
    }
    return { allow: true };
  }

  // GR-004: Globally block secret / keystore / prod-config file access across ALL extracted paths (including apply_patch & multi-edit!)
  const absTargets = extractTargetPaths(args, cwd);
  for (const absT of absTargets) {
    if (isSecretPath(absT)) {
      return {
        allow: false,
        ruleId: 'GR-004',
        reason: `Access denied by banking secret guard: ${path.basename(absT)}`
      };
    }
  }

  // Only write/edit tools need active session phase/blast-radius checks
  if (!WRITE_TOOLS.has(toolLower)) {
    return { allow: true };
  }

  // Fail closed when a write/patch tool inside an active session has 0 inspectable file paths (prevents apply_patch bypass!)
  if (absTargets.length === 0) {
    const cwdRoot = findTargetStateRoot(cwd);
    if (cwdRoot && loadState(cwdRoot)?.activeCveId) {
      return {
        allow: false,
        ruleId: 'GR-005',
        reason: `Write tool '${toolLower}' invoked without an inspectable target file path inside active remediation session.`
      };
    }
    return { allow: true };
  }

  const editedNetLines = estimateEditedNetLines(args);
  const editedText = collectEditedText(args);

  for (const absTarget of absTargets) {
    // Resolve target remediation session (session-scoped fail-closed)
    const targetRoot = findTargetStateRoot(absTarget);
    if (!targetRoot) continue;

    const state = loadState(targetRoot);
    if (!state) continue;
    const relPath = normalizeRelPath(path.relative(targetRoot, absTarget));
    if (relPath.startsWith('.foss-remediator/')) {
      if (/^\.foss-remediator\/(?:state\.json(?:\.tmp)?|audit-log\.jsonl|checkpoints\/)/i.test(relPath)) {
        return {
          allow: false,
          ruleId: 'GR-006',
          reason: `Immutable harness control file '${relPath}' cannot be modified directly by agent write tools. Use foss_state / foss_audit tools.`
        };
      }
      continue;
    }

    const activeCve = state.activeCveId ? state.cves?.[state.activeCveId] : null;
    if (!activeCve) continue;

    // GR-002: Persistent Test-Integrity Lock — sealed baseline files cannot be edited across any CVE phase
    const sealedSet = new Set((state.sealedBaselineFiles || []).map(normalizeRelPath));
    if (sealedSet.has(relPath)) {
      return {
        allow: false,
        ruleId: 'GR-002',
        reason: `Test-Integrity Lock: cannot modify sealed baseline file '${relPath}'. Fix the code regression instead of weakening baseline assertions.`
      };
    }

    // GR-008: NO_FIX CVE cannot modify manifest or production code without explicit human approval
    if (
      activeCve.track === TRACKS.NO_FIX_REMEDIATION_PLAN &&
      !activeCve.humanApprovedPlan &&
      !isTestFile(relPath)
    ) {
      return {
        allow: false,
        ruleId: 'GR-008',
        reason: `${activeCve.cveId} is classified as NO_FIX_REMEDIATION_PLAN. Output REMEDIATION_PLAN_PROPOSAL.md and wait for Architect/AppSec humanApprovedPlan before modifying '${relPath}'.`
      };
    }

    // GR-007: Major upgrade requires impactAssessed + BASELINE_LOCKED before manifest/production edits
    if (
      activeCve.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE &&
      !isTestFile(relPath) &&
      (!activeCve.impactAssessed || ![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED].includes(activeCve.phase))
    ) {
      return {
        allow: false,
        ruleId: 'GR-007',
        reason: `${activeCve.cveId} is a MAJOR_UPGRADE_DEEP_DIVE. Complete Phase 1.5 coverage/impact analysis (COVERAGE_IMPACT_AND_TEST_PROPOSAL.md) and seal supplemented tests (BASELINE_LOCKED) before editing '${relPath}'.`
      };
    }

    // Track A zero-edit guarantee + GR-001: Block manifest and production source edits before BASELINE_LOCKED
    if (
      !isTestFile(relPath) &&
      (activeCve.track === TRACKS.OPENVEX_NOT_AFFECTED ||
        ![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED].includes(activeCve.phase))
    ) {
      return {
        allow: false,
        ruleId: 'GR-001',
        reason:
          activeCve.track === TRACKS.OPENVEX_NOT_AFFECTED
            ? `${activeCve.cveId} is Track A (OPENVEX_NOT_AFFECTED) — zero production/manifest edits are permitted.`
            : `Cannot edit '${relPath}' while ${activeCve.cveId} is in phase ${activeCve.phase}. Lock behavior with characterization tests first (BASELINE_LOCKED).`
      };
    }

    // GR-009: Imminent-EOL Target Block (< minEolMonths remaining support) scoped strictly to activeCve.packageKey
    if (isManifestFile(relPath) && activeCve.packageKey) {
      const candidateVersions = extractScopedCandidateVersions(editedText, activeCve.packageKey, activeCve.targetVersion);

      for (const candidateVersion of candidateVersions) {
        const eolCheck = evaluateEolHorizon(activeCve.packageKey, candidateVersion, {
          referenceDate,
          minEolMonths: state.policy?.minEolMonths ?? 3,
          eolCatalog
        });
        if (eolCheck.known && !eolCheck.safe) {
          return {
            allow: false,
            ruleId: 'GR-009',
            reason: `Imminent-EOL target blocked: ${activeCve.packageKey}@${candidateVersion} reaches EOL on ${eolCheck.eolDate} (${eolCheck.remainingDays}d remaining < ${(state.policy?.minEolMonths ?? 3) * 30}d policy). Select a version with >= 3+ months remaining OSS support.`
          };
        }
      }
    }

    // GR-005 Pre-check: Prevent exceeding non-test blast radius (<= 5 files AND <= 150 net changed lines!)
    if (!isTestFile(relPath) && [PHASES.BASELINE_LOCKED, PHASES.REMEDIATED].includes(activeCve.phase)) {
      const existing = new Set((activeCve.modifiedNonTestFiles || []).map(normalizeRelPath));
      const maxFiles = state.policy?.maxNonTestFiles ?? 5;
      if (!existing.has(relPath) && existing.size >= maxFiles) {
        return {
          allow: false,
          ruleId: 'GR-005',
          reason: `Blast-radius budget exceeded for ${activeCve.cveId}: already modified ${existing.size}/${maxFiles} non-test files. Avoid refactoring unrelated MVC files.`
        };
      }
      const maxNetLines = state.policy?.maxNetLines ?? 150;
      const priorNetLines = Number(activeCve.modifiedNonTestLines || 0);
      if (editedNetLines > 0 && priorNetLines + editedNetLines > maxNetLines) {
        return {
          allow: false,
          ruleId: 'GR-005',
          reason: `Blast-radius line budget exceeded for ${activeCve.cveId}: edit adds ~${editedNetLines} line(s) (projected ${priorNetLines + editedNetLines}/${maxNetLines} net lines). Keep patch minimal.`
        };
      }
    }
  }

  return { allow: true };
}

/**
 * Post-execution hook: updates blast-radius counters (GR-005 files + net lines) and writes immutable audit log (GR-006).
 */
export function evaluateAfterTool({ tool, args = {}, cwd = process.cwd(), agent = 'opencode', sessionID = null }) {
  const toolLower = String(tool || '').toLowerCase();
  const absTargets = extractTargetPaths(args, cwd);
  const absTarget = absTargets[0] || null;
  const targetRoot = absTarget ? findTargetStateRoot(absTarget) : findTargetStateRoot(cwd);

  const auditEntry = {
    sessionID,
    agent,
    tool: toolLower,
    target: absTarget ? normalizeRelPath(path.relative(targetRoot || cwd, absTarget)) : null,
    targets: absTargets.length > 1 ? absTargets.map((t) => normalizeRelPath(path.relative(targetRoot || cwd, t))) : undefined,
    decision: 'EXECUTED'
  };

  if (!targetRoot) {
    return { allow: true, auditEntry };
  }

  const state = loadState(targetRoot);
  if (!state) return { allow: true, auditEntry };

  const activeCve = state.activeCveId ? state.cves?.[state.activeCveId] : null;
  let result = { allow: true, auditEntry };

  if (WRITE_TOOLS.has(toolLower) && absTargets.length > 0 && activeCve) {
    const files = new Set((activeCve.modifiedNonTestFiles || []).map(normalizeRelPath));
    let nonTestTouched = false;
    let stateChanged = false;
    for (const t of absTargets) {
      const relPath = normalizeRelPath(path.relative(targetRoot, t));
      if (!relPath.startsWith('.foss-remediator/') && !isTestFile(relPath)) {
        nonTestTouched = true;
        if (!files.has(relPath)) {
          files.add(relPath);
          stateChanged = true;
        }
      }
    }
    if (nonTestTouched) {
      const deltaLines = estimateEditedNetLines(args);
      if (deltaLines > 0) {
        activeCve.modifiedNonTestLines = Number(activeCve.modifiedNonTestLines || 0) + deltaLines;
        stateChanged = true;
      }
      if (stateChanged) {
        activeCve.modifiedNonTestFiles = Array.from(files);
        saveState(targetRoot, state);
      }

      const maxFiles = state.policy?.maxNonTestFiles ?? 5;
      const maxNetLines = state.policy?.maxNetLines ?? 150;
      if (files.size > maxFiles || Number(activeCve.modifiedNonTestLines || 0) > maxNetLines) {
        auditEntry.decision = 'BLAST_RADIUS_EXCEEDED';
        result = {
          allow: false,
          ruleId: 'GR-005',
          warning: `Blast-radius budget exceeded (${files.size}/${maxFiles} non-test files, ${activeCve.modifiedNonTestLines || 0}/${maxNetLines} net lines). Trigger rollback or narrow patch.`,
          auditEntry
        };
      }
    }
  }

  appendAuditLog(targetRoot, { ...auditEntry, activeCveId: state.activeCveId, phase: activeCve?.phase || null });
  return result;
}

/**
 * Anthropic-style deterministic Stop-Hook / Completion Gate:
 * Verifies before an interactive agent finishes a session that:
 *  1. HUMAN_REVIEW_REPORT.md was generated (guaranteed Markdown reporting regardless of build outcome)
 *  2. Zero sealed baseline test files were tampered with or deleted (GR-002 SHA-256 verification)
 *  3. No CVE is left stranded in REMEDIATED without a bundle/report
 */
export function evaluateSessionCompletion(repoDir) {
  const absRoot = path.resolve(repoDir);
  const state = loadState(absRoot);
  if (!state) {
    return { readyToComplete: true, activeSession: false, issues: [] };
  }

  const issues = [];
  const evidenceRoot = path.join(getStateDir(absRoot), 'evidence');
  const reviewReportPath = path.join(evidenceRoot, 'HUMAN_REVIEW_REPORT.md');
  const cves = Object.values(state.cves || {});

  if (cves.length > 0 && !fs.existsSync(reviewReportPath)) {
    issues.push({
      ruleId: 'STOP-001',
      severity: 'BLOCK',
      message: 'Missing .foss-remediator/evidence/HUMAN_REVIEW_REPORT.md — Markdown reports must be generated regardless of build success or failure.'
    });
  }

  // Re-verify SHA-256 hashes of all sealed baseline test files (GR-002)
  for (const [rel, expectedHash] of Object.entries(state.sealedBaselineHashes || {})) {
    const absFile = path.resolve(absRoot, rel);
    if (!fs.existsSync(absFile)) {
      issues.push({
        ruleId: 'GR-002',
        severity: 'BLOCK',
        message: `Sealed baseline test file was deleted: ${rel}`
      });
    } else if (sha256File(absFile) !== expectedHash) {
      issues.push({
        ruleId: 'GR-002',
        severity: 'BLOCK',
        message: `Sealed baseline test file hash mismatch (modified after sealing): ${rel}`
      });
    }
  }

  for (const c of cves) {
    const deepDive = path.join(evidenceRoot, c.cveId, 'DEEP_DIVE.md');
    if (fs.existsSync(reviewReportPath) && !fs.existsSync(deepDive)) {
      issues.push({
        ruleId: 'STOP-002',
        severity: 'WARN',
        message: `Missing linked deep-dive report for ${c.cveId} (.foss-remediator/evidence/${c.cveId}/DEEP_DIVE.md).`
      });
    }
  }

  // STOP-003: Principle — NEVER just do static verification; remediated apps must have real build attempt evidence
  const hasCodeOrManifestRemediation = cves.some((c) =>
    (
      [TRACKS.DEAD_DEPENDENCY_REMOVAL, TRACKS.MINOR_OR_PATCH_UPGRADE, TRACKS.MAJOR_UPGRADE_DEEP_DIVE].includes(c.track) ||
      (c.track === TRACKS.NO_FIX_REMEDIATION_PLAN && Boolean(c.humanApprovedPlan))
    ) &&
    [PHASES.REMEDIATED, PHASES.VERIFIED, PHASES.EVIDENCE_READY].includes(c.phase)
  );
  const bv = state.buildVerification || null;
  if (hasCodeOrManifestRemediation && (!bv || !bv.attempted || bv.status === 'BUILD_NOT_EXECUTED_UNVERIFIED')) {
    issues.push({
      ruleId: 'STOP-003',
      severity: 'BLOCK',
      message:
        'Missing real native build verification evidence (static verification alone is NOT allowed). Run native build/tests (e.g., mvnw clean test / npm test && npm run build / pytest) and record build evidence before merging.'
    });
  }

  // GR-005: Check blast-radius limits (<= 5 non-test files & <= 150 net lines)
  try {
    if (hasCodeOrManifestRemediation && fs.existsSync(path.join(absRoot, '.git'))) {
      const br = measureBlastRadius(absRoot, {
        policy: state.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
        sealedBaselineFiles: state.sealedBaselineFiles || []
      });
      if (br && br.passed === false) {
        issues.push({
          ruleId: 'GR-005',
          severity: 'BLOCK',
          message: `Blast-radius limit exceeded: ${(br.violations || []).join('; ') || `${br.nonTestFiles?.length ?? 0} non-test files, ${br.netChangedLines ?? 0} net lines`}`
        });
      }
    }
  } catch {
    // non-fatal if git diff unavailable
  }

  const blockers = issues.filter((i) => i.severity === 'BLOCK');
  return {
    readyToComplete: blockers.length === 0,
    activeSession: true,
    cveCount: cves.length,
    reviewReportExists: fs.existsSync(reviewReportPath),
    buildVerified: Boolean(bv?.verified),
    buildAttempted: Boolean(bv?.attempted),
    issues
  };
}
