import fs from 'node:fs';
import path from 'node:path';
import {
  PHASES,
  TRACKS,
  appendAuditLog,
  getStatePath,
  loadState,
  normalizeRelPath,
  saveState
} from './state-machine.mjs';
import { evaluateEolHorizon } from './sca-normalizer.mjs';

const MANIFEST_BASENAMES = new Set([
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
  'directory.packages.props'
]);

const WRITE_TOOLS = new Set(['edit', 'write', 'patch', 'edit_file', 'write_file', 'multiedit']);

const FORBIDDEN_CMD_PATTERNS = [
  { pattern: /-DskipTests\b/i, reason: 'Skipping tests via -DskipTests is prohibited by banking verification policy' },
  { pattern: /-Dmaven\.test\.skip\s*=\s*true/i, reason: 'Skipping test compilation via -Dmaven.test.skip=true is prohibited' },
  { pattern: /--no-verify\b/i, reason: 'Bypassing git hooks via --no-verify is prohibited' },
  { pattern: /\bgit\s+push\b.*--force\b/i, reason: 'Force pushing is prohibited' },
  { pattern: /\brm\s+-rf\b.*\.foss-remediator/i, reason: 'Deleting immutable .foss-remediator audit state is prohibited' }
];

const SECRET_FILE_PATTERNS = [
  /(^|\/)\.env(\.|$)/i,
  /\.(jks|p12|pfx|pem|key|keystore)$/i,
  /credentials/i,
  /application-prod\.(properties|ya?ml)$/i,
  /secrets?\.(json|ya?ml|properties|env)$/i
];

function isManifestFile(relPath) {
  const base = path.basename(normalizeRelPath(relPath)).toLowerCase();
  return MANIFEST_BASENAMES.has(base) || base.endsWith('.csproj');
}

function isTestFile(relPath) {
  const norm = normalizeRelPath(relPath).toLowerCase();
  return (
    /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(norm) ||
    /(test|tests|spec)\.(java|ts|js|mjs|py|cs|go)$/i.test(norm)
  );
}

function isSecretPath(filePath) {
  const norm = normalizeRelPath(filePath);
  return SECRET_FILE_PATTERNS.some((re) => re.test(norm));
}

function extractTargetPath(args = {}, cwd = process.cwd()) {
  const candidate = args.filePath || args.path || args.file || args.targetPath || null;
  if (!candidate) return null;
  return path.isAbsolute(candidate) ? path.resolve(candidate) : path.resolve(cwd, candidate);
}

/**
 * Walks upward from a file/directory path to find the nearest active .foss-remediator/state.json.
 * Supports both central hub mode and repo-local installation cleanly.
 */
export function findTargetStateRoot(absPath) {
  if (!absPath) return null;
  let cur = path.resolve(absPath);
  if (fs.existsSync(cur) && fs.statSync(cur).isFile()) {
    cur = path.dirname(cur);
  } else if (!fs.existsSync(cur)) {
    cur = path.dirname(cur);
  }
  while (true) {
    if (fs.existsSync(getStatePath(cur))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

/**
 * Pure pre-execution guardrail evaluation (GR-001, GR-002, GR-003, GR-004, GR-007, GR-008, GR-009).
 */
export function evaluateBeforeTool({ tool, args = {}, cwd = process.cwd(), referenceDate = null, eolCatalog = null }) {
  const toolLower = String(tool || '').toLowerCase();

  // GR-003: Globally block destructive / test-skipping shell commands
  if (toolLower === 'bash' || toolLower === 'shell' || toolLower === 'run_command') {
    const cmd = String(args.command || args.CommandLine || '');
    for (const rule of FORBIDDEN_CMD_PATTERNS) {
      if (rule.pattern.test(cmd)) {
        return { allow: false, ruleId: 'GR-003', reason: rule.reason };
      }
    }
    for (const re of SECRET_FILE_PATTERNS) {
      if (re.test(cmd)) {
        return { allow: false, ruleId: 'GR-004', reason: `Command references restricted secret/keystore pattern (${re})` };
      }
    }
    return { allow: true };
  }

  // GR-004: Globally block secret / keystore / prod-config file access
  const absTarget = extractTargetPath(args, cwd);
  if (absTarget && isSecretPath(absTarget)) {
    return {
      allow: false,
      ruleId: 'GR-004',
      reason: `Access denied by banking secret guard: ${path.basename(absTarget)}`
    };
  }

  // Only write/edit tools need active session phase/blast-radius checks
  if (!WRITE_TOOLS.has(toolLower) || !absTarget) {
    return { allow: true };
  }

  // Resolve target remediation session (session-scoped fail-closed)
  const targetRoot = findTargetStateRoot(absTarget);
  if (!targetRoot) {
    return { allow: true };
  }

  const state = loadState(targetRoot);
  if (!state) return { allow: true };
  const relPath = normalizeRelPath(path.relative(targetRoot, absTarget));
  if (relPath.startsWith('.foss-remediator/')) {
    return { allow: true };
  }

  const activeCve = state.activeCveId ? state.cves?.[state.activeCveId] : null;
  if (!activeCve) return { allow: true };

  // GR-002: Test-Integrity Lock — sealed baseline files cannot be edited or weakened
  const sealedSet = new Set((state.sealedBaselineFiles || []).map(normalizeRelPath));
  if (
    sealedSet.has(relPath) &&
    [PHASES.BASELINE_LOCKED, PHASES.REMEDIATED, PHASES.VERIFIED].includes(activeCve.phase)
  ) {
    return {
      allow: false,
      ruleId: 'GR-002',
      reason: `Test-Integrity Lock: cannot modify sealed baseline file '${relPath}' during ${activeCve.phase}. Fix the code regression instead of weakening baseline assertions.`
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

  // GR-001: Block manifest edits before BASELINE_LOCKED
  if (
    isManifestFile(relPath) &&
    ![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED].includes(activeCve.phase)
  ) {
    return {
      allow: false,
      ruleId: 'GR-001',
      reason: `Cannot edit manifest '${relPath}' while ${activeCve.cveId} is in phase ${activeCve.phase}. Lock behavior with characterization tests first (BASELINE_LOCKED).`
    };
  }

  // GR-009: Imminent-EOL Target Block (< minEolMonths remaining support)
  if (isManifestFile(relPath) && activeCve.packageKey) {
    const newText = String(args.newString || args.content || args.Replacement || '');
    const candidateVersion =
      newText.match(/<version>\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*<\/version>/)?.[1] ||
      newText.match(/["']([0-9]+\.[0-9]+\.[0-9]+)["']/)?.[1] ||
      activeCve.targetVersion;

    if (candidateVersion) {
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

  // GR-005 Pre-check: Prevent exceeding non-test blast radius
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
  }

  return { allow: true };
}

/**
 * Post-execution hook: updates blast-radius counter (GR-005) and writes immutable audit log (GR-006).
 */
export function evaluateAfterTool({ tool, args = {}, cwd = process.cwd(), agent = 'opencode', sessionID = null }) {
  const toolLower = String(tool || '').toLowerCase();
  const absTarget = extractTargetPath(args, cwd);
  const targetRoot = absTarget ? findTargetStateRoot(absTarget) : findTargetStateRoot(cwd);

  const auditEntry = {
    sessionID,
    agent,
    tool: toolLower,
    target: absTarget ? normalizeRelPath(path.relative(targetRoot || cwd, absTarget)) : null,
    decision: 'EXECUTED'
  };

  if (!targetRoot) {
    return { allow: true, auditEntry };
  }

  const state = loadState(targetRoot);
  if (!state) return { allow: true, auditEntry };

  const activeCve = state.activeCveId ? state.cves?.[state.activeCveId] : null;
  let result = { allow: true, auditEntry };

  if (WRITE_TOOLS.has(toolLower) && absTarget && activeCve) {
    const relPath = normalizeRelPath(path.relative(targetRoot, absTarget));
    if (!relPath.startsWith('.foss-remediator/') && !isTestFile(relPath)) {
      const files = new Set((activeCve.modifiedNonTestFiles || []).map(normalizeRelPath));
      files.add(relPath);
      activeCve.modifiedNonTestFiles = Array.from(files);
      saveState(targetRoot, state);

      const maxFiles = state.policy?.maxNonTestFiles ?? 5;
      if (files.size > maxFiles) {
        auditEntry.decision = 'BLAST_RADIUS_EXCEEDED';
        result = {
          allow: false,
          ruleId: 'GR-005',
          warning: `Blast-radius budget exceeded (${files.size}/${maxFiles} non-test files). Trigger rollback or narrow patch.`,
          auditEntry
        };
      }
    }
  }

  appendAuditLog(targetRoot, { ...auditEntry, activeCveId: state.activeCveId, phase: activeCve?.phase || null });
  return result;
}
