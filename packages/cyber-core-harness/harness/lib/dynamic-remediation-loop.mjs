import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from './aci-logger.mjs';
import {
  BUILD_FAILURE_ARCHETYPES,
  RECOVERY_ACTIONS,
  captureManifestSnapshot,
  classifyBuildFailureArchetype,
  extractImplicatedPackagesFromBuildError,
  normalizeBuildErrorSignature,
  restoreManifestSnapshot,
  runBestEffortBuildRecovery
} from './build-failure-recovery.mjs';
import { snapshotWorkspaceFiles } from './blast-radius.mjs';
import { buildCodeGraphSqlite, buildCodeGraphSqliteAsync, queryCodeGraphBySymbol, queryMethodParamContext } from './code-graph-sqlite.mjs';
import { executeDeterministicCodemod } from './codemod-executor.mjs';
import { resolveAdaptiveBuildTimeoutMs } from './exec-async.mjs';
import { runFastLocalSyntaxPrecheck } from './flaky-test-quarantine.mjs';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import { detectRetiredOrChangedMethodImpacts } from './major-upgrade-failure-modes.mjs';
import { buildNexusMinorCandidateLadder, queryNexusAvailableVersions } from './nexus-registry.mjs';
import { mapWithConcurrency } from './resilience.mjs';
import {
  detectRuntimeMismatchFromBuildLog,
  discoverInstalledPolyglotRuntimes,
  planRuntimeMismatchCandidates,
  runtimeKindForEcosystem,
  selectBestMatchingRuntime
} from './runtime-resolver.mjs';
import {
  buildAdaptiveSandboxTestExclusions,
  detectSandboxExternalTestFailure,
  verifyStop003AfterAdaptiveSkip
} from './sandbox-test-filter.mjs';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';
import { readPersistedSdlcContext } from './sdlc-context.mjs';
import { getStateDir, normalizeRelPath, TRACKS } from './state-machine.mjs';
import { recordBuildErrorRecoveryRecipe } from '../core/intelligence/graph-advisor.mjs';
import { loadRsiPromptOverlayAddenda } from '../core/intelligence/rsi-overlay-loader.mjs';

export const FIXING_TIER_PRIORITY = Object.freeze([
  'TIER_1_QUICK_WINS',      // Dead dependency removal (Track B) + Minor/Patch (Track C) + OpenVEX (Track A) — ALWAYS preserve & ship first
  'TIER_2_TRACK_D_MAJOR',   // Major version upgrades (Track D) built on top of Tier 1 with retired-method adaptation & SOTA tests
  'TIER_3_TRACK_E_NOFIX_EOL' // No-fix / EOL (Track E) built on top of Tier 1 ONLY (independent from Tier 2)
]);

export const DYNAMIC_PIVOTS = Object.freeze({
  PIVOT_COMPANION_ALIGNMENT: 'PIVOT_COMPANION_ALIGNMENT',
  PIVOT_TRANSITIVE_EXCLUSION_OR_LADDER: 'PIVOT_TRANSITIVE_EXCLUSION_OR_LADDER',
  PIVOT_SPLIT_BATCH: 'PIVOT_SPLIT_BATCH',
  PIVOT_ESCALATE_TRACK: 'PIVOT_ESCALATE_TRACK',
  PIVOT_SYNTHESIZE_MISSING_TESTS: 'PIVOT_SYNTHESIZE_MISSING_TESTS',
  PIVOT_CODEMOD_OR_ADAPTER: 'PIVOT_CODEMOD_OR_ADAPTER',
  PIVOT_EXTEND_BUILD_TIMEOUT: 'PIVOT_EXTEND_BUILD_TIMEOUT',
  PIVOT_SWITCH_BUILD_RUNTIME: 'PIVOT_SWITCH_BUILD_RUNTIME',
  PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS: 'PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS',
  PIVOT_PORTFOLIO_DAG_MUTATION: 'PIVOT_PORTFOLIO_DAG_MUTATION',
  TERMINATE_PARTIAL_OR_ESCALATE: 'TERMINATE_PARTIAL_OR_ESCALATE'
});

const FORBIDDEN_DIRECTIVE_KEYS = [
  'skipTests',
  'verifyBuild',
  'disableGr001',
  'disableGr002',
  'disableGr003',
  'disableGr005',
  'disableGr007',
  'disableGr008',
  'disableGr009',
  'disableGr010',
  'bypassStop003',
  'weakenTests',
  'modifySealedTests'
];

function computeErrorSignatureId(archetype, output, error, implicatedPackages = []) {
  return normalizeBuildErrorSignature({
    archetype,
    output,
    error,
    implicatedPackages
  }).signatureId;
}

function mapPivotToRecoveryAction(pivot) {
  if (pivot === DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT) return RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR;
  if (pivot === DYNAMIC_PIVOTS.PIVOT_TRANSITIVE_EXCLUSION_OR_LADDER) return RECOVERY_ACTIONS.UNBLOCK_QUARANTINED_TRANSITIVE_MINOR;
  if (pivot === DYNAMIC_PIVOTS.PIVOT_SPLIT_BATCH) return RECOVERY_ACTIONS.ISOLATE_POISON_PILL_KEEP_CLEAN_QUICK_WINS;
  if (pivot === DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER) return RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX;
  if (pivot === DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE) return RECOVERY_ACTIONS.STOP_AND_ESCALATE;
  return RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR;
}

function extractFailingSymbolsFromLog(combined) {
  const symbols = new Set();
  for (const m of combined.matchAll(/cannot find symbol[\s\S]{0,80}?(?:method|class|variable|symbol)\s+([A-Za-z0-9_.$]+)/gi)) {
    symbols.add(m[1]);
  }
  for (const m of combined.matchAll(/(?:NoSuchMethodError|NoClassDefFoundError|ClassNotFoundException|IncompatibleClassChangeError):\s*['"]?([A-Za-z0-9_.$:/]+)/gi)) {
    symbols.add(m[1].replace(/\//g, '.'));
  }
  for (const m of combined.matchAll(/(?:TS2339|TS2345|TS2305)[^\n]*?'([A-Za-z0-9_.$]+)'/g)) {
    symbols.add(m[1]);
  }
  for (const m of combined.matchAll(/(?:cannot import name|AttributeError:.*has no attribute|unexpected keyword argument)\s+['"]([A-Za-z0-9_.]+)['"]/gi)) {
    symbols.add(m[1]);
  }
  // Also extract stack-frame / location symbols (`at com.foo.Bar.baz(`, `in parseScheduleYaml`, `in <func>`)
  for (const m of combined.matchAll(/\b(?:at\s+[a-zA-Z0-9_.]+\.([A-Za-z_][A-Za-z0-9_]{2,})\s*\(|in\s+([A-Za-z_][A-Za-z0-9_]{3,})\b)/g)) {
    const sym = m[1] || m[2];
    if (sym && !['line', 'file', 'method', 'class', 'module', 'package', 'build', 'error'].includes(sym.toLowerCase())) {
      symbols.add(sym);
    }
  }
  return Array.from(symbols).slice(0, 12);
}

function extractFailingTestsFromLog(combined) {
  const tests = new Set();
  for (const m of combined.matchAll(/FAILED\s+([^\s]+::[A-Za-z0-9_]+)/g)) tests.add(m[1]);
  for (const m of combined.matchAll(/(?:FAIL|✖)\s+([A-Za-z0-9_./-]+\.(?:test|spec)\.[a-z]+)/g)) tests.add(m[1]);
  for (const m of combined.matchAll(/([A-Za-z0-9_]+Test(?:\.[a-zA-Z0-9_]+)?)\s*(?:--|<<<|Time elapsed.*FAILURE|FAILURE)/g)) tests.add(m[1]);
  return Array.from(tests).slice(0, 12);
}

/**
 * Computational Sensor: Builds a structured `PassFeedbackPacket` from Pass k's actual build/test result,
 * links failing compiler/runtime symbols directly to `.foss-remediator/code-graph.sqlite`, computes
 * delta vs. Pass k-1, and detects thrash loops (ONT-C10).
 */
export function buildPassFeedbackPacket({
  repoDir,
  appName = 'app',
  ecosystem = 'unknown',
  passNumber = 1,
  buildOutput = '',
  buildError = '',
  buildExitCode = 1,
  activeCves = [],
  verifiedCandidateMenu = {},
  goldenDiffVerdict = null,
  priorPasses = [],
  negativeRepairMemory = [],
  recalledStrategies = null,
  banditPivotRanking = null,
  sdlcContext = null,
  currentBuildTimeoutMs = null
} = {}) {
  const combined = `${buildError || ''}\n${buildOutput || ''}`;
  const classified = classifyBuildFailureArchetype({ output: buildOutput, error: buildError, ecosystem });
  const failingSymbols = extractFailingSymbolsFromLog(combined);
  const failingTests = extractFailingTestsFromLog(combined);
  const implicatedPackages = extractImplicatedPackagesFromBuildError({
    output: buildOutput,
    error: buildError,
    ecosystem,
    appliedCves: activeCves
  });
  const errorSignatureId = computeErrorSignatureId(classified.archetype, buildOutput, buildError, implicatedPackages);

  // Query live SQLite code graph for failing symbols so @foss-remediation-architect gets exact callers in 0 greps!
  const codeGraphMatches = [];
  if (repoDir && fs.existsSync(repoDir) && failingSymbols.length > 0) {
    try {
      for (const sym of failingSymbols.slice(0, 4)) {
        const shortSym = sym.split(/[.:]/).pop() || sym;
        const res = queryCodeGraphBySymbol(repoDir, { query: shortSym, limit: 4, ecosystem });
        if ((res.exactSymbols?.length || 0) > 0 || (res.ftsMatches?.length || 0) > 0) {
          codeGraphMatches.push({
            symbol: sym,
            exactSymbols: (res.exactSymbols || []).slice(0, 3),
            ftsMatches: (res.ftsMatches || []).slice(0, 3)
          });
        }
      }
    } catch {
      // non-fatal
    }
  }

  const aci = compactToolOutput({
    logDir: path.join(getStateDir(repoDir || process.cwd()), 'logs'),
    phase: `ooda-pass-${passNumber}`,
    rawStdout: String(buildOutput || ''),
    rawStderr: String(buildError || ''),
    exitCode: buildExitCode ?? 1,
    maxLines: 45
  });

  const prevPass = priorPasses.length > 0 ? priorPasses[priorPasses.length - 1] : null;
  const repeatedErrorSignature = Boolean(prevPass && prevPass.errorSignatureId === errorSignatureId);
  const consecutiveSameSigCount = (() => {
    let cnt = 1;
    for (let i = priorPasses.length - 1; i >= 0; i--) {
      if (priorPasses[i].errorSignatureId === errorSignatureId) cnt += 1;
      else break;
    }
    return cnt;
  })();

  const deltaSummary = !prevPass
    ? `Initial Pass #1 failure: ${classified.archetype} (${errorSignatureId})`
    : repeatedErrorSignature
      ? `NO PROGRESS: Identical error signature ${errorSignatureId} repeated (${consecutiveSameSigCount}x consecutive).`
      : `Error shifted from ${prevPass.errorArchetype} (${prevPass.errorSignatureId}) -> ${classified.archetype} (${errorSignatureId}).`;

  const negativeEntries = Array.isArray(negativeRepairMemory) ? negativeRepairMemory.slice(0, 8) : [];
  const negativeMemoryLines = negativeEntries.map(
    (n) =>
      `  - DO NOT RETRY ${n.attemptedAction || 'PIVOT'}${n.packageKey ? ` (${n.packageKey}${n.attemptedVersion ? `@${n.attemptedVersion}` : ''})` : ''} [${n.outcomeType || 'FAILED'}]: ${String(n.rejectionReason || '').slice(0, 120)}`
  );

  const primaryCve = (activeCves || [])[0] || {};
  const retiredMethodImpacts = detectRetiredOrChangedMethodImpacts({
    packageKey: primaryCve.packageKey || implicatedPackages[0]?.packageKey || '',
    installedVersion: primaryCve.installedVersion || null,
    targetVersion: primaryCve.targetVersion || null,
    buildErrorOutput: combined
  });
  const effectiveSdlc = sdlcContext || (repoDir && fs.existsSync(repoDir) ? readPersistedSdlcContext(repoDir) : null);
  const confluenceArchDirectives = [
    ...((effectiveSdlc?.confluencePages || []).slice(0, 3).map((p) => `${p.title || 'Confluence'}: ${String(p.excerpt || p.summary || '').slice(0, 180)}`)),
    ...((effectiveSdlc?.sdlcDirectives || []).slice(0, 4))
  ].filter(Boolean);
  const isBuildTimeoutFailure = /timed?\s*out|stalled with no output|APP_TIMEOUT|exitCode=124/i.test(`${combined} exitCode=${buildExitCode}`);
  const rsiPromptAddenda = loadRsiPromptOverlayAddenda({
    ecosystem,
    packageKey: primaryCve.packageKey || implicatedPackages[0]?.packageKey || null,
    maxTokens: 250
  });

  // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT + v7.0 Fixing-Tiering Dynamic Plan):
  // Zone 1: Immutable Architect Role / Fixing-Tiering Priority / Allowed Pivots / Guardrails / JSON Schema
  // Zone 2: Shared Ecosystem / Archetype / Active CVEs / Implicated Packages / Retired Method Impacts
  // Zone 3: Volatile App / Pass # / Signature / Timeout / Negative Memory / Delta / Symbols / ACI Logs
  const compactPromptDigest = [
    `[RUNTIME OODA DYNAMIC PIVOT — STATIC PREFIX]`,
    `Role: @foss-remediation-architect read-only dynamic remediation strategist (NOT a static compile-once DAG).`,
    `Fixing-Tiering Prioritization Principle: ${FIXING_TIER_PRIORITY.join(' -> ')}. Always isolate and preserve clean Tier-1 Quick Wins (dead removals + minor/patch upgrades) via PIVOT_SPLIT_BATCH before tackling breaking Track D major upgrades (Tier 2) or Track E no-fix/EOL (Tier 3). If a slow repo build timed out legitimately, use PIVOT_EXTEND_BUILD_TIMEOUT instead of treating it as a permanent failure.`,
    `Allowed Dynamic Pivots: ${Object.values(DYNAMIC_PIVOTS).join(' | ')}`,
    `Guardrails: GR-001..GR-010v2, STOP-003 (mandatory real build). Pick ONLY verified non-quarantined Nexus versions; never weaken sealed tests or repeat rejected attempts.`,
    `Output Contract: Return strict JSON \`StrategyPivotDirective\` (and optional \`rankedHypotheses: [H1, H2, H3]\` ranked by confidence).`,
    `--- SHARED CVE & ARCHETYPE CONTEXT ---`,
    `Ecosystem: ${ecosystem || 'unknown'} | Archetype: ${classified.archetype}${isBuildTimeoutFailure ? ' [BUILD_TIMEOUT_DETECTED — CONSIDER PIVOT_EXTEND_BUILD_TIMEOUT]' : ''}`,
    `Active CVEs: ${(activeCves || []).map((c) => `${c.cveId}:${c.packageKey}@${c.targetVersion || c.installedVersion}`).join(', ') || 'none'}`,
    ...(implicatedPackages.length ? [`Implicated Packages: ${implicatedPackages.map((p) => `${p.packageKey}${p.detectedVersion ? `@${p.detectedVersion}` : ''}`).join(', ')}`] : []),
    ...(retiredMethodImpacts.impacts.length ? [`Retired/Changed Method Impacts (${retiredMethodImpacts.count}): ${retiredMethodImpacts.impacts.slice(0, 4).map((r) => `${r.symbol} -> ${r.concreteFixStrategy}`).join(' | ')}`] : []),
    ...(recalledStrategies?.promptBlock ? [recalledStrategies.promptBlock] : []),
    ...(rsiPromptAddenda?.promptBlock ? [rsiPromptAddenda.promptBlock] : []),
    ...(Array.isArray(banditPivotRanking) && banditPivotRanking.some((b) => b.empirical)
      ? [
          `Empirical Bandit Pivot Priors (0-Token History): ${banditPivotRanking
            .filter((b) => b.empirical)
            .slice(0, 4)
            .map((b) => `${b.armId} (${Math.round((b.winRate || 0) * 100)}% win, n=${b.pulls})`)
            .join(' > ')}`
        ]
      : []),
    ...(confluenceArchDirectives.length ? [`Repo Confluence / Architecture Context: ${confluenceArchDirectives.join(' | ')}`] : []),
    `--- VOLATILE PASS FEEDBACK ---`,
    `App: ${appName} | Pass #${passNumber} | Signature: ${errorSignatureId} | ExitCode: ${buildExitCode}${currentBuildTimeoutMs ? ` | CurrentBuildTimeoutMs: ${currentBuildTimeoutMs}` : ''}`,
    `Delta vs Prior Pass: ${deltaSummary}`,
    ...(negativeMemoryLines.length ? ['Negative Repair Memory (DO NOT RETRY):', ...negativeMemoryLines] : []),
    ...(failingSymbols.length ? [`Failing Symbols: ${failingSymbols.join(', ')}`] : []),
    ...(failingTests.length ? [`Failing Tests: ${failingTests.join(', ')}`] : []),
    ...(goldenDiffVerdict ? [`Golden-Master Diff Triage Verdict: ${goldenDiffVerdict}`] : []),
    ...(codeGraphMatches.length ? [`SQLite Code-Graph Call-Site Hits: ${codeGraphMatches.map((m) => `${m.symbol} -> ${(m.ftsMatches[0]?.rel_path || m.exactSymbols[0]?.rel_path || '?')}`).join('; ')}`] : []),
    `ACI Error Highlights:\n${(aci.errorHighlights.length ? aci.errorHighlights : aci.summaryLines).slice(0, 12).join('\n')}`
  ].join('\n');

  return {
    schemaVersion: '2.1.0',
    passNumber,
    appName,
    ecosystem,
    buildExitCode,
    currentBuildTimeoutMs,
    isBuildTimeoutFailure,
    fixingTierPriority: FIXING_TIER_PRIORITY,
    recalledStrategies: recalledStrategies || { cards: [], estimatedTokens: 0, promptBlock: '' },
    rsiPromptAddenda,
    banditPivotRanking: banditPivotRanking || [],
    errorArchetype: classified.archetype,
    quarantine: classified.quarantine,
    recoverableByMinorSourcing: classified.recoverableByMinorSourcing,
    errorSignatureId,
    failingSymbols,
    failingTests,
    implicatedPackages,
    retiredMethodImpacts,
    confluenceArchDirectives,
    codeGraphMatches,
    goldenDiffVerdict,
    verifiedCandidateMenu,
    aciHighlights: aci.errorHighlights.slice(0, 15),
    aciLogPath: aci.logPath,
    repeatedErrorSignature,
    consecutiveSameSigCount,
    thrashDetected: consecutiveSameSigCount >= 3,
    deltaSummary,
    priorPassesSummary: priorPasses.slice(-4).map((p) => ({
      passNumber: p.passNumber,
      strategyState: p.strategyState,
      actionTaken: p.actionTaken,
      errorArchetype: p.errorArchetype,
      errorSignatureId: p.errorSignatureId,
      pivotDirective: p.pivotDirective,
      reverted: p.reverted
    })),
    negativeRepairMemory: negativeEntries,
    compactPromptDigest
  };
}

/**
 * Deterministic Policy Fence validating every `StrategyPivotDirective` returned by
 * `@foss-remediation-architect` before execution. Hard-blocks guardrail bypasses,
 * hallucinated/quarantined versions, silent major jumps without Track D escalation,
 * imminent EOL (< 3m), and sealed test tampering.
 */
export function validateStrategyPivotDirective({
  directive,
  packet,
  sealedBaselineFiles = [],
  minEolMonths = 3,
  referenceDate = new Date().toISOString().slice(0, 10),
  eolCatalog = null,
  allowUnlistedVersion = false,
  antiRepeatBlocklist = null
} = {}) {
  const violations = [];
  if (!directive || typeof directive !== 'object') {
    return { valid: false, violations: ['Directive must be a structured object.'] };
  }
  const pivot = String(directive.pivot || directive.directive || '').trim();
  if (!Object.values(DYNAMIC_PIVOTS).includes(pivot)) {
    violations.push(`Unknown pivot directive "${pivot}". Must be one of: ${Object.values(DYNAMIC_PIVOTS).join(', ')}.`);
  }

  for (const fk of FORBIDDEN_DIRECTIVE_KEYS) {
    if (directive[fk] === true || (fk === 'verifyBuild' && directive[fk] === false)) {
      violations.push(`HARD SECURITY INVARIANT VIOLATION: Pivot attempted forbidden field "${fk}".`);
    }
  }

  // Block touching sealed/test/secret/control/traversal files and enforce GR-005 <= 5 files & <= 150 net lines
  const sealedSet = new Set((sealedBaselineFiles || []).map(normalizeRelPath));
  if (Array.isArray(directive.fileEdits)) {
    if (directive.fileEdits.length > 5) {
      violations.push(`GR-005 blast-radius violation: fileEdits (${directive.fileEdits.length}) exceeds max 5 files.`);
    }
    let totalNetLines = 0;
    for (const fe of directive.fileEdits) {
      const targetLines = typeof fe?.target === 'string' ? fe.target.split(/\r?\n/).length : 0;
      const replLines = typeof fe?.replacement === 'string' ? fe.replacement.split(/\r?\n/).length : 0;
      totalNetLines += Math.max(targetLines, replLines);
      const rawPath = String(fe?.path || '').trim();
      const norm = normalizeRelPath(rawPath);
      if (!norm || path.isAbsolute(rawPath) || /(?:^|\/)\.\.(?:\/|$)/.test(norm)) {
        violations.push(`GR-005 path-traversal violation: Pivot attempted unsafe file edit "${rawPath}".`);
        continue;
      }
      if (/^\.foss-remediator\/(?:state\.json|audit-log\.jsonl|checkpoints\/)/i.test(norm)) {
        violations.push(`GR-006 violation: Pivot attempted to edit immutable harness control file "${norm}".`);
      }
      if (
        sealedSet.has(norm) ||
        /(?:^|\/)(?:src\/test|tests?|__tests__|specs?)\//i.test(norm) ||
        /(?:test|tests|spec)\.(?:java|kt|kts|ts|tsx|js|jsx|mjs|cjs|py|cs|go|rb|php|rs)$/i.test(norm) ||
        /(?:^|\/)test_[^/]+\.py$/i.test(norm) ||
        /(?:^|\/)[^/]+_test\.(?:go|rb|py|rs)$/i.test(norm)
      ) {
        violations.push(`GR-002 violation: Pivot attempted to edit test/sealed file "${norm}".`);
      }
      if (/(?:^|\/)\.env(?:\.|$)|\.(?:pem|key|jks|p12|pfx|keystore)$|credentials|application-prod\.(?:properties|ya?ml)|secrets?\./i.test(norm)) {
        violations.push(`GR-004 violation: Pivot attempted to edit restricted secret/prod-config file "${norm}".`);
      }
    }
    if (totalNetLines > 150) {
      violations.push(`GR-005 blast-radius violation: fileEdits net changed lines (${totalNetLines}) exceeds max 150 lines.`);
    }
  }

  // Validate version changes against verified Nexus menu (case-insensitive & fail-closed), EOL horizon (GR-009), major-version boundary (GR-007), and Hard NEVER-REPEAT Failure Enforcement
  const menu = packet?.verifiedCandidateMenu || {};
  const menuEntries = Object.entries(menu);
  const changes = Array.isArray(directive.changes) ? directive.changes : [];

  const blockedVersionPairs = new Map();
  const blockedPivots = new Map();
  for (const neg of Array.isArray(packet?.negativeRepairMemory) ? packet.negativeRepairMemory : []) {
    if (!neg || neg.isTransientInfra || String(neg.outcomeType || '').toUpperCase() === 'TRANSIENT_INFRA') continue;
    const nPkg = String(neg.packageKey || '').trim().toLowerCase();
    const nVer = String(neg.attemptedVersion || '').trim();
    if (nPkg && nVer) {
      blockedVersionPairs.set(
        `${nPkg}@${nVer}`,
        `${neg.outcomeType || 'FAILED'}: ${String(neg.rejectionReason || 'previously failed').slice(0, 140)}`
      );
    }
  }
  if (antiRepeatBlocklist && typeof antiRepeatBlocklist === 'object') {
    for (const pair of antiRepeatBlocklist.blockedVersionPairs || []) {
      const k = String(pair || '').trim().toLowerCase();
      if (k) blockedVersionPairs.set(k, antiRepeatBlocklist.reasons?.[pair] || antiRepeatBlocklist.reasons?.[k] || 'blocked by anti-repeat failure memory');
    }
    for (const bp of [...(antiRepeatBlocklist.blockedPivots || []), ...(antiRepeatBlocklist.blockedActions || [])]) {
      const pName = String(bp || '').trim();
      if (pName && pName !== DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE) {
        blockedPivots.set(pName, antiRepeatBlocklist.reasons?.[pName] || 'previously failed pivot');
      }
    }
  }
  const curSig = packet?.errorSignatureId ? String(packet.errorSignatureId) : null;
  if (pivot && pivot !== DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE && changes.length === 0) {
    if (blockedPivots.has(pivot)) {
      violations.push(
        `ANTI_REPEAT_FAILURE_BLOCKED: Refusing to repeat previously failed pivot "${pivot}" (${blockedPivots.get(pivot)}).`
      );
    } else if (curSig && Array.isArray(packet?.priorPassesSummary)) {
      const repeatedPass = packet.priorPassesSummary.find(
        (p) =>
          p &&
          p.pivotDirective === pivot &&
          p.errorSignatureId === curSig &&
          (p.reverted || p.policyFencePassed === false || String(p.buildStatus || '').startsWith('BUILD_FAILED'))
      );
      if (repeatedPass) {
        violations.push(
          `ANTI_REPEAT_FAILURE_BLOCKED: Refusing to repeat pivot "${pivot}" after it already failed under error signature ${curSig} (Pass #${repeatedPass.passNumber || '?'}).`
        );
      }
    }
  }

  for (const ch of changes) {
    const pkgKey = String(ch.packageKey || '').trim();
    const targetVer = String(ch.targetVersion || '').trim();
    if (!pkgKey || !targetVer) {
      violations.push('Every version change must include packageKey and targetVersion.');
      continue;
    }
    const pairKey = `${pkgKey.toLowerCase()}@${targetVer}`;
    if (blockedVersionPairs.has(pairKey)) {
      violations.push(
        `ANTI_REPEAT_FAILURE_BLOCKED: Refusing to repeat previously failed version ${pkgKey}@${targetVer} (${blockedVersionPairs.get(pairKey)}).`
      );
    }
    const menuEntry =
      menu[pkgKey] || menuEntries.find(([k]) => k.toLowerCase() === pkgKey.toLowerCase())?.[1] || null;
    if (menuEntry) {
      const allowed = new Set([
        ...(menuEntry.sameMajorCandidateLadder || []),
        ...(menuEntry.majorCandidateLadder || []),
        ...(menuEntry.availableVersions || [])
      ]);
      const quarantined = new Set(menuEntry.quarantinedVersions || []);
      if (quarantined.has(targetVer)) {
        violations.push(`NEXUS_QUARANTINE violation: ${pkgKey}@${targetVer} is quarantined in Internal Nexus.`);
      }
      if (allowed.size > 0 && !allowed.has(targetVer)) {
        violations.push(`HALLUCINATED_VERSION violation: ${pkgKey}@${targetVer} is NOT in the verified Nexus candidate menu.`);
      }
      if (menuEntry.minFixFloor && compareVersions(targetVer, menuEntry.minFixFloor) < 0) {
        violations.push(`MIN_FIX_REGRESSION violation: ${pkgKey}@${targetVer} < minFixFloor ${menuEntry.minFixFloor}.`);
      }
      if (menuEntry.installedVersion && pivot !== DYNAMIC_PIVOTS.PIVOT_ESCALATE_TRACK) {
        const instMaj = parseVersion(menuEntry.installedVersion)?.major;
        const tgtMaj = parseVersion(targetVer)?.major;
        if (instMaj != null && tgtMaj != null && tgtMaj > instMaj) {
          violations.push(`GR-007 SILENT_MAJOR_JUMP violation: ${pkgKey} (${menuEntry.installedVersion} -> ${targetVer}) requires PIVOT_ESCALATE_TRACK (C -> D) with baseline tests.`);
        }
      }
    } else if (!allowUnlistedVersion) {
      violations.push(`UNVERIFIED_PACKAGE violation: ${pkgKey} is NOT in the verified Nexus candidate menu.`);
    }
    const eol = evaluateEolHorizon(pkgKey, targetVer, { minEolMonths, referenceDate, eolCatalog });
    if (eol && eol.safe === false) {
      violations.push(
        `GR-009 IMMINENT_EOL violation: ${pkgKey}@${targetVer} fails >= ${minEolMonths}m EOL horizon (EOL ${eol.eolDate}, ${eol.remainingDays}d remaining).`
      );
    }
  }

  return {
    valid: violations.length === 0,
    pivot,
    violations
  };
}

async function applyVersionChanges(repoDir, adapter, changes, note = '') {
  const applied = [];
  for (const ch of changes || []) {
    if (!ch.packageKey || !ch.targetVersion || !adapter) continue;
    const res = await adapter.remediate(repoDir, {
      action: ch.action || 'UPDATE_VERSION',
      cveId: ch.cveId || 'OODA-DYNAMIC-PIVOT',
      packageKey: ch.packageKey,
      targetVersion: ch.targetVersion,
      overrideMode: ch.overrideMode || 'DEPENDENCY_MANAGEMENT',
      temporaryComment: note || `FOSS-REMEDIATOR DYNAMIC PIVOT (${ch.packageKey}@${ch.targetVersion})`,
      note
    });
    applied.push({ ...ch, result: res });
  }
  return applied;
}

/**
 * Runtime Feedback-Aware Dynamic OODA Remediation Loop:
 * Replaces static compile-once plans with a stateful, SQLite-recorded Observe -> Diagnose -> Re-Plan -> Act -> Verify
 * loop where deterministic recovery runs first (0 LLM tokens) and `@foss-remediation-architect` dynamically pivots
 * strategy based on each pass's real compiler/test/Nexus feedback!
 */
export async function runDynamicRemediationLoop({
  repoDir,
  applicationId = null,
  appName = 'app',
  orgUnit = 'default-org',
  ecosystem = 'unknown',
  analysisId = null,
  snapshotDate = new Date().toISOString().slice(0, 10),
  adapter = null,
  activeCves = [],
  initialBuildResult = null,
  prePatchSnapshot = null,
  buildProbe = null,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = null,
  nexusCache = null,
  nexusResultsByKey = null,
  maxBisectRounds = undefined,
  maxBisectDurationMs = undefined,
  sealedBaselineFiles = [],
  ledger = null,
  repoMap = null,
  architectCallback = null,
  testSynthesizerCallback = null,
  remediatorCallback = null,
  maxPasses = 5,
  maxFullBuildRounds = null,
  enableFastSyntaxPrecheck = true,
  buildTimeoutMs = null,
  maxAdaptiveTimeoutRetries = 2,
  installedJdks = null,
  installedRuntimesByKind = null,
  initialRuntimeEnv = null,
  sdlcContext = null,
  minEolMonths = 3,
  referenceDate = new Date().toISOString().slice(0, 10),
  eolCatalog = null,
  progress = null
} = {}) {
  const effectiveAppId = applicationId || appName;
  const effectiveOrgUnit = String(orgUnit || 'default-org');
  const repoProfile =
    ledger?.memory?.getRepoProfile
      ? (() => {
          try {
            return ledger.memory.getRepoProfile(effectiveAppId);
          } catch {
            return null;
          }
        })()
      : null;
  let activeBuildTimeoutMs = resolveAdaptiveBuildTimeoutMs({
    ecosystem,
    phase: 'build',
    requestedTimeoutMs: buildTimeoutMs,
    repoProfile
  }).timeoutMs;
  let activeRuntimeEnv = initialRuntimeEnv ? { ...initialRuntimeEnv } : {};
  let selectedJdkMajor = null;
  let selectedRuntimeInfo = null;
  const adaptiveTimeoutHistory = [];
  const runtimeSwitchHistory = [];
  const passRecords = [];
  let passNumber = 0;
  let lastPassId = null;
  let currentActiveCves = [...(activeCves || [])];
  const escalatedTrackDCves = [];
  const preservedCleanCves = [];
  const updatedTargetVersions = {};
  const dagMutations = [];
  const verifiedMenu = {};
  const nexusInfoByKey = new Map(nexusResultsByKey instanceof Map ? nexusResultsByKey.entries() : []);
  const totalBudget = Math.max(2, Math.min(8, Number(maxPasses) || 5));
  const fullBuildCap = maxFullBuildRounds != null ? Math.max(1, Number(maxFullBuildRounds)) : null;
  let fullBuildRoundsUsed = 0;

  // Lazy off-thread code-graph.sqlite builder: only build if Pass 1 actually fails (0 overhead on clean Pass 1
  // and offloaded to worker_threads so large repos never block the orchestrator event loop!)
  let codeGraphStats = null;
  let codeGraphEnsured = false;
  const ensureCodeGraphBuilt = async () => {
    if (codeGraphEnsured) return codeGraphStats;
    codeGraphEnsured = true;
    try {
      if (repoDir && fs.existsSync(repoDir)) {
        codeGraphStats = await buildCodeGraphSqliteAsync(repoDir, { ecosystem });
      }
    } catch {
      codeGraphStats = null;
    }
    return codeGraphStats;
  };

  // Ensure SQLite analysis_run envelope exists if ledger is mounted
  let effectiveAnalysisId = analysisId;
  if (ledger && typeof ledger.recordAnalysisRun === 'function' && !effectiveAnalysisId) {
    const runRec = ledger.recordAnalysisRun({
      snapshotDate,
      applicationId: effectiveAppId,
      ecosystem,
      codeGraphSha256: codeGraphStats?.graphSha256 || null,
      status: 'RUNNING'
    });
    effectiveAnalysisId = runRec.analysisId;
  }

  const persistPass = (rec) => {
    passRecords.push(rec);
    if (ledger && effectiveAnalysisId && typeof ledger.recordRemediationPass === 'function') {
      const saved = ledger.recordRemediationPass({
        analysisId: effectiveAnalysisId,
        applicationId: effectiveAppId,
        snapshotDate,
        parentPassId: lastPassId,
        ...rec
      });
      lastPassId = saved.passId;
    }
  };

  // Seed initial verified Nexus candidate menu for all active CVEs (reusing pre-fetched nexusInfoByKey / nexusCache!)
  const enrichNexusMenuForPackage = async (pkgKey, installedVersion = '0.0.0', minFixFloor = null) => {
    if (!pkgKey || verifiedMenu[pkgKey]) return verifiedMenu[pkgKey] || null;
    try {
      const lowerKey = String(pkgKey).toLowerCase();
      const info =
        nexusInfoByKey.get(`${ecosystem || ''}::${lowerKey}`) ||
        nexusInfoByKey.get(lowerKey) ||
        (await queryNexusAvailableVersions({
          ecosystem,
          packageKey: pkgKey,
          nexusUrl,
          nexusUrls,
          nexusVersionMap,
          cache: nexusCache
        }));
      if (info) {
        nexusInfoByKey.set(lowerKey, info);
        nexusInfoByKey.set(`${ecosystem || ''}::${lowerKey}`, info);
      }
      const ladder = buildNexusMinorCandidateLadder({
        packageKey: pkgKey,
        installedVersion,
        minSafeVersion: minFixFloor,
        nexusInfo: info,
        minEolMonths,
        referenceDate,
        eolCatalog
      });
      const allAvail = info?.availableVersions || [];
      const instMaj = parseVersion(installedVersion)?.major;
      const majorLadder = allAvail.filter((v) => {
        const p = parseVersion(v);
        return p && instMaj != null && p.major > instMaj && !(info?.quarantinedVersions || []).includes(v);
      });
      verifiedMenu[pkgKey] = {
        installedVersion,
        minFixFloor,
        sameMajorCandidateLadder: ladder?.versions || ladder?.candidates || [],
        majorCandidateLadder: majorLadder,
        availableVersions: allAvail,
        quarantinedVersions: info?.quarantinedVersions || []
      };
    } catch {
      verifiedMenu[pkgKey] = {
        installedVersion,
        minFixFloor,
        sameMajorCandidateLadder: [],
        majorCandidateLadder: [],
        availableVersions: [],
        quarantinedVersions: []
      };
    }
    return verifiedMenu[pkgKey];
  };

  // ── Pass 1: Observe Initial Build (0 LLM tokens) ──
  passNumber += 1;
  let curBuildRes = initialBuildResult || (typeof buildProbe === 'function' ? await buildProbe({ passNumber: 1, action: 'INITIAL_BUILD' }) : { passed: true });
  if (curBuildRes?.passed) {
    persistPass({
      passNumber,
      activeCves: currentActiveCves.map((c) => c.cveId),
      strategyState: 'QUICK_WIN_BATCH',
      actionTaken: 'INITIAL_BUILD_VERIFY',
      actorRole: 'DETERMINISTIC_CORE',
      buildExitCode: curBuildRes.exitCode ?? 0,
      buildStatus: 'BUILD_PASSED',
      deltaSummary: 'Pass #1 passed cleanly at 0 LLM tokens.'
    });
    return {
      recovered: true,
      buildStatus: 'BUILD_PASSED',
      finalStrategyState: 'QUICK_WIN_BATCH',
      passesExecuted: passNumber,
      analysisId: effectiveAnalysisId,
      passRecords,
      escalatedTrackDCves,
      preservedCleanCves,
      dagMutations
    };
  }

  // Pass 1 failed: check 0-token Adaptive Runtime Switch & Adaptive Build Timeout BEFORE treating as code failure!
  const isTimeoutResult = (res) =>
    Boolean(
      res?.timedOut ||
        res?.exitCode === 124 ||
        /timed?\s*out|stalled with no output|APP_TIMEOUT|exceeded hard ceiling/i.test(`${res?.error || ''}\n${res?.output || ''}`)
    );

  // ── Pass 1.5A (0-Token Trajectory-Guided Multi-Candidate Polyglot Dynamic Runtime Switch — Part of RSI): ──
  // Auto-detects JDK 8/11/17/21, Node 16/18/20/22/24, Python, .NET, Go, Rust, Ruby, and PHP toolchain mismatches,
  // orders non-repeating installed runtime candidates using RSI Trajectory Memory + Bandit Priors + Log Diagnosis,
  // iterates across candidates instead of giving up on 1 mismatch, and records every failed & winning switch into RSI!
  if (typeof buildProbe === 'function') {
    const initialRtCheck = detectRuntimeMismatchFromBuildLog(`${curBuildRes?.error || ''}\n${curBuildRes?.output || ''}`);
    if (initialRtCheck.mismatched && initialRtCheck.runtimeKind) {
      const rtKind = initialRtCheck.runtimeKind;
      const availRts =
        installedRuntimesByKind?.[rtKind] ||
        (rtKind === 'jdk' ? installedJdks : null) ||
        discoverInstalledPolyglotRuntimes({ runtimeKind: rtKind });
      const initialVer =
        selectedRuntimeInfo?.runtimeKind === rtKind
          ? selectedRuntimeInfo.version
          : initialRtCheck.detectedCurrentMajor != null
            ? String(initialRtCheck.detectedCurrentMajor)
            : null;
      const failedRuntimeVersions = initialVer ? [String(initialVer)] : [];
      const triedRtSet = new Set(failedRuntimeVersions);
      const learnedPrior =
        typeof ledger?.memory?.recallToolchainRuntimePrior === 'function'
          ? ledger.memory.recallToolchainRuntimePrior({
              ecosystem,
              runtimeKind: rtKind,
              mismatchSignature: initialRtCheck.mismatchSignature,
              orgUnit: effectiveOrgUnit,
              applicationId: effectiveAppId,
              installedVersions: (availRts || []).map((r) => String(r.version ?? r.major)).filter(Boolean)
            })
          : null;

      let curRtMismatch = initialRtCheck;
      for (let swAttempt = 0; swAttempt < 3; swAttempt++) {
        const cands = planRuntimeMismatchCandidates({
          runtimeKind: rtKind,
          mismatch: curRtMismatch,
          installedRuntimes: availRts,
          currentVersion: initialVer,
          learnedPrior,
          avoidVersions: Array.from(triedRtSet),
          maxCandidates: 1
        });
        const cand = cands[0];
        if (!cand || !cand.selectedRuntime) break;
        const candVer = String(cand.version);
        triedRtSet.add(candVer);
        const nextEnv = { ...activeRuntimeEnv, ...cand.scopedEnv };
        const rtInfo = {
          runtimeKind: rtKind,
          version: candVer,
          home: cand.selectedRuntime.home
        };
        const candJdkMaj = rtKind === 'jdk' ? cand.selectedRuntime.major ?? Number(candVer) : selectedJdkMajor;
        passNumber += 1;
        const swStart = Date.now();
        const rtRetryRes = await buildProbe({
          passNumber,
          action: DYNAMIC_PIVOTS.PIVOT_SWITCH_BUILD_RUNTIME,
          timeoutMs: activeBuildTimeoutMs,
          runtimeEnv: nextEnv,
          switchedRuntimeKind: rtKind,
          switchedRuntimeVersion: candVer,
          switchedJdkMajor: candJdkMaj
        });
        const swDurationMs = rtRetryRes?.durationMs ?? Date.now() - swStart;
        runtimeSwitchHistory.push({
          runtimeKind: rtKind,
          fromVersion: initialVer,
          toVersion: candVer,
          source: cand.source,
          mismatchSignature: curRtMismatch.mismatchSignature,
          signal: curRtMismatch.matchedSignal,
          home: cand.selectedRuntime.home,
          passed: Boolean(rtRetryRes?.passed)
        });
        if (rtRetryRes?.passed) {
          activeRuntimeEnv = nextEnv;
          selectedRuntimeInfo = rtInfo;
          selectedJdkMajor = candJdkMaj;
          const rtTag = `${String(rtKind).toUpperCase()}_${candVer}`;
          persistPass({
            passNumber,
            activeCves: currentActiveCves.map((c) => c.cveId),
            strategyState: 'BUILD_RUNTIME_SWITCHED',
            actionTaken: DYNAMIC_PIVOTS.PIVOT_SWITCH_BUILD_RUNTIME,
            actorRole: 'DETERMINISTIC_CORE',
            buildExitCode: 0,
            buildStatus: 'BUILD_PASSED_AFTER_RUNTIME_SWITCH',
            pivotDirective: DYNAMIC_PIVOTS.PIVOT_SWITCH_BUILD_RUNTIME,
            pivotRationale: `Auto-switched scoped per-subprocess ${rtKind} runtime to ${candVer} (${cand.selectedRuntime.home}; source=${cand.source}) after detecting "${curRtMismatch.matchedSignal}".`,
            deltaSummary: `Polyglot runtime pivot to ${rtKind} ${candVer} resolved build cleanly at 0 LLM tokens!`
          });
          if (typeof ledger?.memory?.recordToolchainMismatchTrajectory === 'function') {
            try {
              ledger.memory.recordToolchainMismatchTrajectory({
                snapshotDate,
                applicationId: effectiveAppId,
                orgUnit: effectiveOrgUnit,
                ecosystem,
                runtimeKind: rtKind,
                mismatchSignature: initialRtCheck.mismatchSignature,
                failedVersions: failedRuntimeVersions,
                winningVersion: candVer,
                recovered: true,
                durationMs: swDurationMs,
                detail: `OODA Pass 1.5A switched ${rtKind} -> ${candVer} (${cand.source}) after "${initialRtCheck.matchedSignal}"`
              });
            } catch {
              // non-fatal
            }
          }
          return {
            recovered: true,
            buildStatus: 'BUILD_PASSED_AFTER_RUNTIME_SWITCH',
            recoveredBy: `DYNAMIC_RUNTIME_SWITCH_${rtTag}`,
            finalStrategyState: 'BUILD_RUNTIME_SWITCHED',
            selectedJdkMajor,
            selectedRuntime: selectedRuntimeInfo,
            activeRuntimeEnv,
            runtimeSwitchHistory,
            adaptiveTimeoutHistory,
            passesExecuted: passNumber,
            analysisId: effectiveAnalysisId,
            passRecords,
            updatedTargetVersions,
            breakingCveIds: [],
            escalatedTrackDCves,
            preservedCleanCves,
            dagMutations
          };
        }

        failedRuntimeVersions.push(candVer);
        curBuildRes = rtRetryRes;
        const nextMismatch = detectRuntimeMismatchFromBuildLog(`${rtRetryRes?.error || ''}\n${rtRetryRes?.output || ''}`);
        if (!nextMismatch.mismatched) {
          activeRuntimeEnv = nextEnv;
          selectedRuntimeInfo = rtInfo;
          selectedJdkMajor = candJdkMaj;
          break;
        }
        curRtMismatch = nextMismatch;
      }

      if (typeof ledger?.memory?.recordToolchainMismatchTrajectory === 'function') {
        try {
          ledger.memory.recordToolchainMismatchTrajectory({
            snapshotDate,
            applicationId: effectiveAppId,
            orgUnit: effectiveOrgUnit,
            ecosystem,
            runtimeKind: rtKind,
            mismatchSignature: initialRtCheck.mismatchSignature,
            failedVersions: failedRuntimeVersions,
            winningVersion: null,
            recovered: false,
            detail: `OODA Pass 1.5A mismatch "${initialRtCheck.matchedSignal}" persisted after trying [${failedRuntimeVersions.join(', ')}]`
          });
        } catch {
          // non-fatal
        }
      }
    }
  }

  // ── Pass 1.5B (0-Token Adaptive Build Timeout Adjustment): NEVER immediately fail on a single build timeout! ──
  // When an explicit `architectCallback` is supplied, let @foss-remediation-architect inspect `isBuildTimeoutFailure`
  // and issue `PIVOT_EXTEND_BUILD_TIMEOUT` dynamically; in headless/0-token mode, auto-scale 1.5x -> 2.0x immediately!
  if (typeof buildProbe === 'function' && typeof architectCallback !== 'function' && isTimeoutResult(curBuildRes) && Number(maxAdaptiveTimeoutRetries) > 0) {
    const multipliers = [1.5, 2.0];
    let timeoutAttempts = 0;
    const hardCeiling = 3_600_000;
    while (timeoutAttempts < Math.min(Number(maxAdaptiveTimeoutRetries), multipliers.length) && isTimeoutResult(curBuildRes)) {
      const prevTimeout = activeBuildTimeoutMs;
      const mult = multipliers[timeoutAttempts];
      activeBuildTimeoutMs = Math.min(hardCeiling, Math.max(prevTimeout + 1000, Math.round(prevTimeout * mult)));
      timeoutAttempts += 1;
      adaptiveTimeoutHistory.push({ attempt: timeoutAttempts, fromMs: prevTimeout, toMs: activeBuildTimeoutMs, multiplier: mult });
      passNumber += 1;
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState: 'BUILD_TIMED_OUT_ADAPTING',
        actionTaken: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
        actorRole: 'DETERMINISTIC_CORE',
        buildExitCode: 124,
        buildStatus: 'BUILD_TIMED_OUT_ADAPTING',
        pivotDirective: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
        pivotRationale: `Adaptive build timeout extension #${timeoutAttempts}: scaled ${prevTimeout}ms -> ${activeBuildTimeoutMs}ms (${mult}x) instead of treating slow build as terminal failure.`,
        deltaSummary: `Retrying build with expanded adaptive timeout ${activeBuildTimeoutMs}ms.`
      });
      const retryRes = await buildProbe({
        passNumber,
        action: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
        timeoutMs: activeBuildTimeoutMs,
        runtimeEnv: activeRuntimeEnv,
        adaptiveTimeoutAttempt: timeoutAttempts
      });
      if (retryRes?.passed) {
        persistPass({
          passNumber: passNumber + 1,
          activeCves: currentActiveCves.map((c) => c.cveId),
          strategyState: 'BUILD_TIMEOUT_EXTENDED',
          actionTaken: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
          actorRole: 'DETERMINISTIC_CORE',
          buildExitCode: 0,
          buildStatus: 'BUILD_PASSED_AFTER_ADAPTIVE_TIMEOUT',
          pivotDirective: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
          deltaSummary: `Build succeeded cleanly after adaptive timeout expansion to ${activeBuildTimeoutMs}ms!`
        });
        return {
          recovered: true,
          buildStatus: 'BUILD_PASSED_AFTER_ADAPTIVE_TIMEOUT',
          recoveredBy: 'ADAPTIVE_BUILD_TIMEOUT',
          finalStrategyState: 'BUILD_TIMEOUT_EXTENDED',
          adaptedBuildTimeoutMs: activeBuildTimeoutMs,
          adaptiveTimeoutHistory,
          runtimeSwitchHistory,
          passesExecuted: passNumber + 1,
          analysisId: effectiveAnalysisId,
          passRecords,
          updatedTargetVersions,
          breakingCveIds: [],
          escalatedTrackDCves,
          preservedCleanCves,
          dagMutations
        };
      }
      curBuildRes = retryRes;
      if (activeBuildTimeoutMs >= hardCeiling) break;
    }

    if (isTimeoutResult(curBuildRes)) {
      return {
        recovered: false,
        partialQuickWinsPreserved: false,
        buildStatus: 'BUILD_TIMEOUT_EXHAUSTED',
        finalStrategyState: 'BUILD_TIMEOUT_EXHAUSTED',
        adaptedBuildTimeoutMs: activeBuildTimeoutMs,
        adaptiveTimeoutHistory,
        runtimeSwitchHistory,
        passesExecuted: passNumber,
        analysisId: effectiveAnalysisId,
        passRecords,
        updatedTargetVersions,
        breakingCveIds: [],
        preservedCleanCves,
        escalatedTrackDCves,
        dagMutations
      };
    }
  }

  // ── Pass 1.5C (0-Token Adaptive Sandbox External/Cluster Test Skip — GR-003 & STOP-003 Safe!) ──
  // If tests failed solely because outbound network / live DB / Kafka / Redis / Docker / K8s cluster
  // connections are blocked in the sandbox (and ZERO protected CVE/security tests failed), re-run
  // excluding ONLY external/cluster integration tests while enforcing STOP-003 (real unit/CVE tests pass)!
  if (typeof buildProbe === 'function' && !curBuildRes?.passed) {
    const extDetect = detectSandboxExternalTestFailure({
      output: curBuildRes?.output || '',
      errorMessage: curBuildRes?.error || '',
      ecosystem
    });
    if (extDetect.isSandboxExternalFailure) {
      let nodeTestScript = '';
      if (ecosystem === 'node-npm' && repoDir) {
        try {
          const pkgJson = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
          nodeTestScript = String(pkgJson?.scripts?.test || '');
        } catch {
          // ignore
        }
      }
      const exclusions = buildAdaptiveSandboxTestExclusions({
        ecosystem,
        skippableExternalTests: extDetect.skippableExternalTests,
        testScript: nodeTestScript
      });
      passNumber += 1;
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState: 'ADAPTIVE_SANDBOX_TEST_FILTER',
        actionTaken: DYNAMIC_PIVOTS.PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS,
        actorRole: 'DETERMINISTIC_CORE',
        buildExitCode: curBuildRes?.exitCode ?? 1,
        buildStatus: 'RETRYING_WITHOUT_EXTERNAL_CLUSTER_TESTS',
        pivotDirective: DYNAMIC_PIVOTS.PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS,
        pivotRationale: `${extDetect.reason} Applying GR-003-safe strategy ${exclusions.strategy} while keeping all unit & CVE characterization tests active.`,
        deltaSummary: `Skipping sandbox-blocked external/cluster tests (${exclusions.strategy}); keeping unit & CVE tests active.`
      });
      const extRetryRes = await buildProbe({
        passNumber,
        action: DYNAMIC_PIVOTS.PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS,
        runtimeEnv: { ...activeRuntimeEnv, ...exclusions.extraEnv },
        extraMavenArgs: exclusions.extraMavenArgs,
        extraTestArgs: exclusions.extraTestArgs,
        timeoutMs: activeBuildTimeoutMs
      });
      const stop003Check = verifyStop003AfterAdaptiveSkip(extRetryRes);
      if (stop003Check.allowed) {
        const skipSummary = {
          strategy: exclusions.strategy,
          signals: extDetect.signals,
          skippedExternalTests: extDetect.skippableExternalTests,
          excludedPatterns: exclusions.excludedPatterns,
          stop003Verified: true,
          testsExecuted: extRetryRes?.testsExecuted ?? null
        };
        persistPass({
          passNumber: passNumber + 1,
          activeCves: currentActiveCves.map((c) => c.cveId),
          strategyState: 'ADAPTIVE_SANDBOX_TEST_FILTER',
          actionTaken: DYNAMIC_PIVOTS.PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS,
          actorRole: 'DETERMINISTIC_CORE',
          buildExitCode: 0,
          buildStatus: 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP',
          pivotDirective: DYNAMIC_PIVOTS.PIVOT_SKIP_SANDBOX_EXTERNAL_TESTS,
          deltaSummary: `Unit & CVE tests passed after adaptively skipping sandbox-blocked external/cluster tests (${exclusions.strategy}).`
        });
        return {
          recovered: true,
          buildStatus: 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP',
          recoveredBy: 'ADAPTIVE_SANDBOX_EXTERNAL_TEST_SKIP',
          finalStrategyState: 'ADAPTIVE_SANDBOX_TEST_FILTER',
          adaptiveExternalTestsSkipped: skipSummary,
          adaptiveTimeoutHistory,
          runtimeSwitchHistory,
          passesExecuted: passNumber + 1,
          analysisId: effectiveAnalysisId,
          passRecords,
          updatedTargetVersions,
          breakingCveIds: [],
          escalatedTrackDCves,
          preservedCleanCves,
          dagMutations
        };
      }
      curBuildRes = extRetryRes || curBuildRes;
    }
  }

  // Pass 1 failed deterministically: lazily build SQLite code graph off-thread + hydrate Nexus candidate menu in parallel!
  await Promise.all([
    ensureCodeGraphBuilt(),
    mapWithConcurrency(currentActiveCves, 8, (c) =>
      enrichNexusMenuForPackage(c.packageKey, c.installedVersion || '0.0.0', c.minFixFloor || c.targetVersion || null)
    )
  ]);

  let curPacket = buildPassFeedbackPacket({
    repoDir,
    appName,
    ecosystem,
    passNumber,
    buildOutput: curBuildRes?.output || '',
    buildError: curBuildRes?.error || '',
    buildExitCode: curBuildRes?.exitCode ?? 1,
    activeCves: currentActiveCves,
    verifiedCandidateMenu: verifiedMenu,
    priorPasses: passRecords,
    sdlcContext,
    currentBuildTimeoutMs: activeBuildTimeoutMs
  });

  persistPass({
    passNumber,
    activeCves: currentActiveCves.map((c) => c.cveId),
    strategyState: 'QUICK_WIN_BATCH',
    actionTaken: 'INITIAL_BUILD_VERIFY',
    actorRole: 'DETERMINISTIC_CORE',
    buildExitCode: curPacket.buildExitCode,
    buildStatus: curPacket.quarantine?.quarantined ? 'BUILD_BLOCKED_QUARANTINE' : 'BUILD_FAILED',
    errorArchetype: curPacket.errorArchetype,
    errorSignatureId: curPacket.errorSignatureId,
    failingSymbols: curPacket.failingSymbols,
    failingTests: curPacket.failingTests,
    deltaSummary: curPacket.deltaSummary
  });

  // ── Pass 2 (0-Token Deterministic Fast-Path Recovery: FTS5 + Minor Ladder + Bisect) ──
  if (adapter && typeof buildProbe === 'function' && curPacket.recoverableByMinorSourcing) {
    const detRec = await runBestEffortBuildRecovery({
      repoDir,
      appName,
      ecosystem,
      adapter,
      initialBuildResult: curBuildRes,
      prePatchSnapshot: prePatchSnapshot || captureManifestSnapshot(repoDir, [], repoMap),
      appliedCves: currentActiveCves.map((c) => ({
        ...c,
        minSameMajorFixFloor: c.minSameMajorFixFloor || c.minFixFloor || c.minFixedVersion || null,
        patched: c.patched !== false
      })),
      buildProbe: (opts) => buildProbe({ ...opts, passNumber: passNumber + 1 }),
      nexusResultsByKey: nexusInfoByKey,
      queryNexusFn: ({ ecosystem: eco, packageKey: pkg }) =>
        queryNexusAvailableVersions({
          ecosystem: eco || ecosystem,
          packageKey: pkg,
          nexusUrl,
          nexusUrls,
          nexusVersionMap,
          cache: nexusCache
        }),
      ledger,
      repoMap,
      reasonerCallback: null, // Strictly 0-token deterministic pass first!
      ...(maxBisectRounds != null ? { maxBisectRounds } : {}),
      ...(maxBisectDurationMs != null ? { maxBisectDurationMs } : {}),
      minEolMonths,
      referenceDate,
      eolCatalog,
      progress
    });

    if (detRec.recovered) {
      if (detRec.updatedTargetVersions && typeof detRec.updatedTargetVersions === 'object') {
        Object.assign(updatedTargetVersions, detRec.updatedTargetVersions);
      }
      passNumber += 1;
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState: 'DETERMINISTIC_RECOVERY',
        actionTaken: detRec.recoveredBy || 'DETERMINISTIC_FAST_PATH',
        actorRole: 'DETERMINISTIC_CORE',
        buildExitCode: 0,
        buildStatus: detRec.buildStatus || 'BUILD_PASSED_AFTER_AUTO_RECOVERY',
        deltaSummary: detRec.buildDetail
      });
      if (ledger?.memory?.recordTrajectory) {
        try {
          const primaryDet = currentActiveCves[0] || {};
          ledger.memory.recordTrajectory({
            snapshotDate,
            applicationId: effectiveAppId,
            orgUnit: effectiveOrgUnit,
            ecosystem,
            packageKey: primaryDet.packageKey || curPacket?.implicatedPackages?.[0]?.packageKey || null,
            cveId: primaryDet.cveId || null,
            errorArchetype: curPacket?.errorArchetype || null,
            errorSignatureId: curPacket?.errorSignatureId || null,
            steps: passRecords.map((p) => ({
              pass: p.passNumber,
              action: p.actionTaken,
              pivot: p.pivotDirective || p.actionTaken,
              modelTier: 'TIER_0_DETERMINISTIC',
              component: 'deterministic_recovery',
              succeeded: String(p.buildStatus || '').startsWith('BUILD_PASSED'),
              buildExitCode: p.buildExitCode
            })),
            finalOutcome: 'CLEARED',
            oracleProof: { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true },
            winningAction: detRec.recoveredBy || 'DETERMINISTIC_FAST_PATH'
          });
        } catch {
          // non-fatal
        }
      }
      return {
        recovered: true,
        buildStatus: detRec.buildStatus || 'BUILD_PASSED_AFTER_AUTO_RECOVERY',
        recoveredBy: detRec.recoveredBy,
        finalStrategyState: 'DETERMINISTIC_RECOVERY',
        passesExecuted: passNumber,
        analysisId: effectiveAnalysisId,
        passRecords,
        updatedTargetVersions,
        breakingCveIds: [],
        escalatedTrackDCves,
        preservedCleanCves,
        dagMutations
      };
    }

    if (detRec.partialQuickWinsPreserved && detRec.cleanCveIds?.length) {
      preservedCleanCves.push(...detRec.cleanCveIds);
    }
  }

  // ── Dynamic OODA Re-Planning Passes (Agent as Reasoning Engine: @foss-remediation-architect) ──
  // Supports 1-Call rankedHypotheses: [H1, H2, H3], Escalate-on-Failure tier routing, and SQLite negative_repair_memory!
  let bestPartialSnapshot = null;
  let strategyState = 'DYNAMIC_REPLANNING';
  let llmCallsUsed = 0;
  let failedOodaAttempts = 0;
  let lastFenceRejected = false;
  const queuedRankedDirectives = [];
  const inSessionNegativeMemory = [];

  const loadNegativeMemory = (sigId) => {
    const persisted =
      ledger && typeof ledger.listNegativeRepairMemory === 'function'
        ? ledger.listNegativeRepairMemory({ errorSignatureId: sigId, ecosystem, limit: 8 })
        : [];
    return [...inSessionNegativeMemory, ...persisted].slice(0, 10);
  };

  const recordNegativeAttempt = (dir, reason, outcomeType = 'BUILD_FAILED') => {
    const primary = Array.isArray(dir?.changes) && dir.changes[0] ? dir.changes[0] : {};
    const entry = {
      snapshotDate,
      applicationId: effectiveAppId,
      ecosystem,
      errorSignatureId: curPacket.errorSignatureId || 'unknown',
      packageKey: primary.packageKey || dir?.packageKey || null,
      attemptedVersion: primary.targetVersion || dir?.targetVersion || null,
      attemptedAction: dir?.pivot || dir?.directive || dir?.action || 'UNKNOWN',
      rejectionReason: String(reason || '').slice(0, 300),
      outcomeType
    };
    inSessionNegativeMemory.unshift(entry);
    if (ledger && typeof ledger.recordNegativeRepairAttempt === 'function') {
      try {
        ledger.recordNegativeRepairAttempt(entry);
      } catch {
        // non-fatal
      }
    }
  };

  const recallContrastiveMemory = (packet) => {
    if (!ledger?.memory?.recallStrategies) return { cards: [], estimatedTokens: 0, promptBlock: '' };
    const primary = currentActiveCves[0] || {};
    const fromMaj = primary.installedVersion ? parseVersion(primary.installedVersion).major : null;
    const toMaj = primary.targetVersion ? parseVersion(primary.targetVersion).major : null;
    try {
      return ledger.memory.recallStrategies({
        ecosystem,
        packageKey: primary.packageKey || packet?.implicatedPackages?.[0]?.packageKey || null,
        fromMajor: fromMaj,
        toMajor: toMaj,
        errorArchetype: packet?.errorArchetype || null,
        errorSignatureId: packet?.errorSignatureId || null,
        orgUnit: effectiveOrgUnit,
        applicationId: effectiveAppId,
        queryText: [...(packet?.failingSymbols || []), packet?.errorArchetype || ''].join(' '),
        maxCards: 3,
        maxTokens: 400
      });
    } catch {
      return { cards: [], estimatedTokens: 0, promptBlock: '' };
    }
  };

  const rankEmpiricalPivots = (archetype) => {
    if (!ledger?.memory?.rankBanditArms) return [];
    try {
      const bucket = `${String(ecosystem || 'unknown').toLowerCase()}|${String(archetype || 'ANY').toUpperCase()}`;
      return ledger.memory.rankBanditArms({
        contextBucket: bucket,
        armType: 'OODA_PIVOT',
        candidateArms: Object.values(DYNAMIC_PIVOTS),
        minSamples: 3
      });
    } catch {
      return [];
    }
  };

  const initialNegMem = loadNegativeMemory(curPacket.errorSignatureId);
  const initialRecalled = recallContrastiveMemory(curPacket);
  const initialBanditRanking = rankEmpiricalPivots(curPacket.errorArchetype);
  const usedStrategyIds = new Set((initialRecalled.cards || []).map((c) => c.strategyId));
  if (initialNegMem.length > 0 || (initialRecalled.cards || []).length > 0 || initialBanditRanking.some((b) => b.empirical)) {
    curPacket = buildPassFeedbackPacket({
      repoDir,
      appName,
      ecosystem,
      passNumber,
      buildOutput: curBuildRes?.output || '',
      buildError: curBuildRes?.error || '',
      buildExitCode: curBuildRes?.exitCode ?? 1,
      activeCves: currentActiveCves,
      verifiedCandidateMenu: verifiedMenu,
      priorPasses: passRecords,
      negativeRepairMemory: initialNegMem,
      recalledStrategies: initialRecalled,
      banditPivotRanking: initialBanditRanking,
      sdlcContext,
      currentBuildTimeoutMs: activeBuildTimeoutMs
    });
  }

  const recordEpisodeToMemory = ({ finalOutcome, winningAction = null, oracleVerified = false }) => {
    if (!ledger?.memory?.recordTrajectory) return;
    try {
      const primary = currentActiveCves[0] || {};
      const fromMaj = primary.installedVersion ? parseVersion(primary.installedVersion).major : null;
      const toMaj = primary.targetVersion ? parseVersion(primary.targetVersion).major : null;
      const steps = passRecords.map((p) => ({
        pass: p.passNumber,
        action: p.actionTaken,
        pivot: p.pivotDirective || p.actionTaken,
        modelTier: p.actorRole === 'REMEDIATION_ARCHITECT' ? activeModelRouting?.tier || null : 'TIER_0_DETERMINISTIC',
        component: p.actorRole === 'REMEDIATION_ARCHITECT' ? 'ooda_pivot' : 'deterministic_recovery',
        succeeded: String(p.buildStatus || '').startsWith('BUILD_PASSED'),
        buildExitCode: p.buildExitCode,
        errorSignatureId: p.errorSignatureId,
        deltaSummary: p.deltaSummary
      }));
      const failedActions = passRecords
        .filter((p) => !String(p.buildStatus || '').startsWith('BUILD_PASSED') && p.pivotDirective)
        .map((p) => p.pivotDirective);
      ledger.memory.recordTrajectory({
        snapshotDate,
        applicationId: effectiveAppId,
        orgUnit: effectiveOrgUnit,
        ecosystem,
        packageKey: primary.packageKey || curPacket?.implicatedPackages?.[0]?.packageKey || null,
        cveId: primary.cveId || null,
        fromMajor: fromMaj,
        toMajor: toMaj,
        errorArchetype: curPacket?.errorArchetype || null,
        errorSignatureId: curPacket?.errorSignatureId || null,
        steps,
        finalOutcome,
        oracleProof: oracleVerified
          ? { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true }
          : { oracleVerified: false, buildVerified: false },
        winningAction,
        failedActions
      });
      // Update Bayesian replay outcomes on any recalled strategy cards (triggers automatic self-healing demotion on failure!)
      for (const sid of usedStrategyIds) {
        ledger.memory.recordStrategyReplayOutcome?.(sid, { succeeded: Boolean(oracleVerified) });
      }
    } catch {
      // non-fatal
    }
  };

  let activeModelRouting = null;

  while (passNumber < totalBudget && typeof architectCallback === 'function') {
    // Hard Anti-Thrash Circuit Breaker (ONT-C10): halt immediately if identical error signature repeated >= 3x!
    if (curPacket.thrashDetected) {
      passNumber += 1;
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState: 'ANTI_THRASH_HALTED',
        actionTaken: 'CIRCUIT_BREAKER_TRIGGERED',
        actorRole: 'DETERMINISTIC_CORE',
        buildExitCode: curPacket.buildExitCode,
        buildStatus: bestPartialSnapshot ? 'BUILD_PASSED_PARTIAL_QUICK_WINS' : 'BUILD_FAILED_THRASH_HALTED',
        errorArchetype: curPacket.errorArchetype,
        errorSignatureId: curPacket.errorSignatureId,
        pivotDirective: DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE,
        pivotRationale: `ONT-C10 Anti-Thrash Circuit Breaker: error signature ${curPacket.errorSignatureId} repeated ${curPacket.consecutiveSameSigCount}x consecutively.`,
        deltaSummary: 'Halted OODA loop to prevent token waste and restored best verified checkpoint.'
      });
      if (bestPartialSnapshot) restoreManifestSnapshot(repoDir, bestPartialSnapshot);
      break;
    }

    // Dynamically expand Nexus candidate menu in parallel for ANY newly implicated companion/transitive packages!
    const missingImp = (curPacket.implicatedPackages || []).filter((imp) => imp.packageKey && !verifiedMenu[imp.packageKey]);
    if (missingImp.length > 0) {
      await mapWithConcurrency(missingImp, 8, (imp) =>
        enrichNexusMenuForPackage(imp.packageKey, imp.detectedVersion || '0.0.0', null)
      );
    }
    curPacket.verifiedCandidateMenu = verifiedMenu;

    let directive = null;
    if (queuedRankedDirectives.length > 0) {
      // Zero extra LLM tokens: test next ranked hypothesis returned in the prior 1-call batch!
      directive = queuedRankedDirectives.shift();
    } else {
      activeModelRouting = selectModelForTask({
        component: 'ooda_pivot',
        passNumber: llmCallsUsed + 1,
        priorAttemptsFailed: failedOodaAttempts,
        priorPolicyFenceRejected: lastFenceRejected,
        ledger,
        ecosystem,
        errorArchetype: curPacket.errorArchetype
      });
      const callStartMs = Date.now();
      let rawDirective = null;
      try {
        llmCallsUsed += 1;
        rawDirective = await architectCallback(curPacket, {
          passNumber: passNumber + 1,
          maxPasses: totalBudget,
          passRecords,
          escalatedTrackDCves,
          preservedCleanCves,
          modelRouting: activeModelRouting
        });
      } catch (err) {
        passNumber += 1;
        persistPass({
          passNumber,
          activeCves: currentActiveCves.map((c) => c.cveId),
          strategyState,
          actionTaken: 'ARCHITECT_CALLBACK_ERROR',
          actorRole: 'REMEDIATION_ARCHITECT',
          buildStatus: 'BUILD_FAILED',
          errorArchetype: curPacket.errorArchetype,
          errorSignatureId: curPacket.errorSignatureId,
          deltaSummary: `Architect reasoning error: ${err.message}`
        });
        break;
      }
      const callLatencyMs = Date.now() - callStartMs;
      if (ledger && typeof ledger.recordLlmInvocation === 'function' && rawDirective) {
        try {
          ledger.recordLlmInvocation({
            snapshotDate,
            applicationId: effectiveAppId,
            cveId: currentActiveCves[0]?.cveId || null,
            component: 'ooda_pivot',
            modelTier: activeModelRouting.tier,
            modelName: activeModelRouting.model,
            passNumber: llmCallsUsed,
            escalated: activeModelRouting.escalated,
            escalationReason: activeModelRouting.escalationReason,
            promptTokens: rawDirective?.usage?.promptTokens ?? estimateTokensFromText(curPacket.compactPromptDigest),
            cachedTokens: rawDirective?.usage?.cachedTokens ?? 0,
            completionTokens: rawDirective?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(rawDirective)),
            latencyMs: callLatencyMs,
            succeeded: true,
            outcomeCode: rawDirective?.pivot || rawDirective?.directive || (Array.isArray(rawDirective?.rankedHypotheses) ? 'RANKED_BATCH' : 'DIRECTIVE')
          });
        } catch {
          // non-fatal
        }
      }
      if (!rawDirective) break;
      const batch = Array.isArray(rawDirective)
        ? rawDirective.filter(Boolean).slice(0, 3)
        : Array.isArray(rawDirective?.rankedHypotheses) && rawDirective.rankedHypotheses.length > 0
          ? rawDirective.rankedHypotheses.filter(Boolean).slice(0, 3)
          : Array.isArray(rawDirective?.rankedDirectives) && rawDirective.rankedDirectives.length > 0
            ? rawDirective.rankedDirectives.filter(Boolean).slice(0, 3)
            : [rawDirective];
      directive = batch[0] || null;
      if (batch.length > 1) {
        queuedRankedDirectives.push(...batch.slice(1));
      }
    }
    if (!directive) break;

    // Validate through Deterministic Policy Fence + Hard NEVER-REPEAT Failure Guard before touching anything!
    const antiRepeatBlocklist =
      ledger?.memory?.buildAntiRepeatFailureBlocklist?.({
        ecosystem,
        packageKeys: currentActiveCves.map((c) => c.packageKey).filter(Boolean),
        errorSignatureId: curPacket?.errorSignatureId || null,
        orgUnit: effectiveOrgUnit,
        priorPasses: passRecords
      }) || null;
    const fence = validateStrategyPivotDirective({
      directive,
      packet: curPacket,
      sealedBaselineFiles,
      minEolMonths,
      referenceDate,
      eolCatalog,
      antiRepeatBlocklist
    });
    if (!fence.valid) {
      passNumber += 1;
      failedOodaAttempts += 1;
      lastFenceRejected = true;
      recordNegativeAttempt(directive, fence.violations.join('; '), 'POLICY_FENCE_REJECTED');
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState,
        actionTaken: 'POLICY_FENCE_REJECTED',
        actorRole: 'REMEDIATION_ARCHITECT',
        buildExitCode: curPacket.buildExitCode,
        buildStatus: 'BUILD_FAILED',
        errorArchetype: curPacket.errorArchetype,
        errorSignatureId: curPacket.errorSignatureId,
        pivotDirective: directive.pivot || directive.directive || 'INVALID',
        pivotRationale: directive.rationale || '',
        policyFencePassed: false,
        policyViolations: fence.violations,
        reverted: true,
        deltaSummary: `Policy Fence blocked unsafe pivot: ${fence.violations.join('; ')}`
      });
      const nextSameSig = (Number(curPacket.consecutiveSameSigCount) || 1) + 1;
      const violationBlock = [
        `Prior Policy Fence Rejection (Pass #${passNumber} — MUST FIX THESE VIOLATIONS):`,
        ...fence.violations.map((v) => `  - ${v}`)
      ].join('\n');
      curPacket = {
        ...curPacket,
        passNumber,
        consecutiveSameSigCount: nextSameSig,
        thrashDetected: nextSameSig >= 3,
        lastPolicyViolations: fence.violations,
        negativeRepairMemory: loadNegativeMemory(curPacket.errorSignatureId),
        priorPassesSummary: passRecords.slice(-4),
        compactPromptDigest: `${curPacket.compactPromptDigest || ''}\n${violationBlock}`.trim()
      };
      continue;
    }
    lastFenceRejected = false;

    const pivot = fence.pivot;
    if (pivot === DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE) {
      passNumber += 1;
      if (bestPartialSnapshot) restoreManifestSnapshot(repoDir, bestPartialSnapshot);
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState: 'ESCALATED',
        actionTaken: 'TERMINATE_AND_PRESERVE',
        actorRole: 'REMEDIATION_ARCHITECT',
        buildExitCode: bestPartialSnapshot ? 0 : curPacket.buildExitCode,
        buildStatus: bestPartialSnapshot ? 'BUILD_PASSED_PARTIAL_QUICK_WINS' : 'BUILD_FAILED_ESCALATED',
        errorArchetype: curPacket.errorArchetype,
        errorSignatureId: curPacket.errorSignatureId,
        pivotDirective: pivot,
        pivotRationale: directive.rationale || 'Architect determined human/environment intervention is required.',
        deltaSummary: directive.rationale || 'Escalated cleanly.'
      });
      break;
    }

    const beforePassSnap = captureManifestSnapshot(
      repoDir,
      (directive.fileEdits || []).map((f) => normalizeRelPath(f?.path || '')).filter(Boolean),
      repoMap
    );
    const beforeWorkspaceSnap =
      pivot === DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER && repoDir && fs.existsSync(repoDir)
        ? snapshotWorkspaceFiles(repoDir)
        : null;
    passNumber += 1;

    try {
      if (pivot === DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT || pivot === DYNAMIC_PIVOTS.PIVOT_TRANSITIVE_EXCLUSION_OR_LADDER) {
        strategyState = 'COMPANION_ALIGN';
        // Refresh Nexus menu in parallel for any companion packages named by Architect
        const missingArchChanges = (directive.changes || []).filter((ch) => ch.packageKey && !verifiedMenu[ch.packageKey]);
        if (missingArchChanges.length > 0) {
          await mapWithConcurrency(missingArchChanges, 8, (ch) =>
            enrichNexusMenuForPackage(ch.packageKey, ch.installedVersion || '0.0.0', null)
          );
        }
        await applyVersionChanges(repoDir, adapter, directive.changes || [], directive.rationale || pivot);
      } else if (pivot === DYNAMIC_PIVOTS.PIVOT_SPLIT_BATCH) {
        strategyState = 'PARTIAL_SPLIT';
        const keepIds = new Set(directive.keepCveIds || []);
        const isolateIds = new Set(directive.isolateCveIds || []);
        if (prePatchSnapshot) restoreManifestSnapshot(repoDir, prePatchSnapshot);
        const kept = currentActiveCves.filter((c) => (keepIds.size > 0 ? keepIds.has(c.cveId) : !isolateIds.has(c.cveId)));
        const isolated = currentActiveCves.filter((c) => !kept.includes(c));
        await applyVersionChanges(
          repoDir,
          adapter,
          kept.map((c) => ({ cveId: c.cveId, packageKey: c.packageKey, targetVersion: c.targetVersion })),
          'PIVOT_SPLIT_BATCH: apply clean Quick Wins'
        );
        const splitProbe = typeof buildProbe === 'function' ? await buildProbe({ passNumber, action: pivot }) : { passed: true };
        if (splitProbe?.passed) {
          bestPartialSnapshot = captureManifestSnapshot(repoDir);
          for (const k of kept) {
            if (!preservedCleanCves.includes(k.cveId)) preservedCleanCves.push(k.cveId);
          }
          for (const iso of isolated) {
            escalatedTrackDCves.push({ cveId: iso.cveId, packageKey: iso.packageKey, reason: directive.rationale || 'Isolated by PIVOT_SPLIT_BATCH' });
          }
          persistPass({
            passNumber,
            activeCves: kept.map((c) => c.cveId),
            strategyState,
            actionTaken: 'SPLIT_CLEAN_QUICK_WINS',
            actorRole: 'REMEDIATION_ARCHITECT',
            buildExitCode: 0,
            buildStatus: 'BUILD_PASSED_PARTIAL_QUICK_WINS',
            pivotDirective: pivot,
            pivotRationale: directive.rationale || `Preserved ${kept.length} clean Quick Win(s); isolated ${isolated.map((i) => i.cveId).join(', ')}.`,
            deltaSummary: `Split succeeded: ${kept.map((k) => k.cveId).join(', ')} build green!`
          });
          return {
            recovered: false,
            partialQuickWinsPreserved: true,
            buildStatus: 'BUILD_PASSED_PARTIAL_QUICK_WINS',
            finalStrategyState: strategyState,
            passesExecuted: passNumber,
            analysisId: effectiveAnalysisId,
            passRecords,
            updatedTargetVersions,
            breakingCveIds: isolated.map((i) => i.cveId),
            preservedCleanCves,
            escalatedTrackDCves,
            dagMutations
          };
        }
        curBuildRes = splitProbe;
      } else if (pivot === DYNAMIC_PIVOTS.PIVOT_ESCALATE_TRACK || pivot === DYNAMIC_PIVOTS.PIVOT_SYNTHESIZE_MISSING_TESTS) {
        strategyState = 'TRACK_D_ESCALATED';
        const targetCveId = directive.cveId || currentActiveCves[0]?.cveId;
        const targetCve = currentActiveCves.find((c) => c.cveId === targetCveId) || currentActiveCves[0];
        let synthResult = null;
        if (targetCve && typeof testSynthesizerCallback === 'function') {
          const mpCtx = queryMethodParamContext(repoDir, {
            packageKey: targetCve.packageKey,
            cveId: targetCve.cveId,
            ecosystem
          });
          synthResult = await testSynthesizerCallback({
            cve: targetCve,
            newTrack: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
            methodParamContext: mpCtx,
            passFeedback: curPacket,
            rationale: directive.rationale || ''
          });
        }
        escalatedTrackDCves.push({
          cveId: targetCveId,
          packageKey: targetCve?.packageKey || null,
          reclassifiedFrom: 'MINOR_OR_PATCH_UPGRADE',
          reclassifiedTo: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
          rationale: directive.rationale || 'Binary/API break observed at runtime — dynamically promoted to Track D with method/parameter test synthesis.',
          testsSynthesized: Boolean(synthResult?.synthesized || synthResult?.passed)
        });
        if (Array.isArray(directive.changes) && directive.changes.length > 0) {
          await applyVersionChanges(repoDir, adapter, directive.changes, directive.rationale || pivot);
        }
      } else if (pivot === DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER) {
        strategyState = 'CODEMOD_OR_ADAPTER';
        if (directive.codemodPackage && directive.fromVersion && directive.toVersion) {
          await executeDeterministicCodemod({
            repoDir,
            ecosystem,
            packageKey: directive.codemodPackage,
            installedVersion: directive.fromVersion,
            targetVersion: directive.toVersion,
            ledger
          });
        }
        if (Array.isArray(directive.fileEdits)) {
          for (const fe of directive.fileEdits) {
            const abs = path.join(repoDir, normalizeRelPath(fe.path));
            if (!fs.existsSync(abs)) continue;
            const prev = fs.readFileSync(abs, 'utf8');
            if (fe.target && typeof fe.replacement === 'string' && prev.includes(fe.target)) {
              fs.writeFileSync(abs, prev.replace(fe.target, fe.replacement), 'utf8');
            }
          }
        }
        if (typeof remediatorCallback === 'function') {
          await remediatorCallback({ directive, packet: curPacket, repoDir });
        }
        // Incrementally refresh SQLite code graph off-thread after code edit!
        try {
          await buildCodeGraphSqliteAsync(repoDir, { ecosystem });
        } catch {
          // non-fatal
        }
      } else if (pivot === DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT) {
        strategyState = 'BUILD_TIMEOUT_EXTENDED';
        const mult = Math.max(1.25, Math.min(3.0, Number(directive.timeoutMultiplier || 1.75)));
        activeBuildTimeoutMs = Math.min(3_600_000, Math.round(activeBuildTimeoutMs * mult));
      } else if (pivot === DYNAMIC_PIVOTS.PIVOT_SWITCH_BUILD_RUNTIME) {
        strategyState = 'BUILD_RUNTIME_SWITCHED';
        const reqKind = directive.runtimeKind || runtimeKindForEcosystem(ecosystem) || 'jdk';
        const reqVer = directive.requiredRuntimeVersion ?? directive.requiredJdkMajor ?? directive.jdkMajor ?? directive.nodeMajor ?? directive.pythonVersion ?? null;
        if (reqKind && reqVer != null) {
          const availRts =
            installedRuntimesByKind?.[reqKind] ||
            (reqKind === 'jdk' ? installedJdks : null) ||
            discoverInstalledPolyglotRuntimes({ runtimeKind: reqKind });
          const rtSel = selectBestMatchingRuntime({ runtimeKind: reqKind, requiredVersion: String(reqVer), installedRuntimes: availRts });
          if (rtSel.matched && rtSel.selectedRuntime) {
            activeRuntimeEnv = { ...activeRuntimeEnv, ...rtSel.scopedEnv };
            selectedRuntimeInfo = { runtimeKind: reqKind, version: rtSel.selectedRuntime.version, home: rtSel.selectedRuntime.home };
            if (reqKind === 'jdk') selectedJdkMajor = rtSel.selectedRuntime.major ?? Number(rtSel.selectedRuntime.version);
            runtimeSwitchHistory.push({ runtimeKind: reqKind, toVersion: rtSel.selectedRuntime.version, home: rtSel.selectedRuntime.home, source: 'ARCHITECT_PIVOT' });
          }
        }
      } else if (pivot === DYNAMIC_PIVOTS.PIVOT_PORTFOLIO_DAG_MUTATION) {
        strategyState = 'PORTFOLIO_DAG_MUTATED';
        const mut = {
          atPass: passNumber,
          upstreamAppName: appName,
          newOutcomeStatus: directive.newOutcomeStatus || 'PIVOTED_TO_TRACK_D',
          downstreamStrategy: directive.downstreamStrategy || 'TACTICAL_COHESIVE_FAMILY_OVERRIDE',
          rationale: directive.rationale || 'Upstream runtime failure mutated downstream portfolio DAG strategy.'
        };
        dagMutations.push(mut);
        persistPass({
          passNumber,
          activeCves: currentActiveCves.map((c) => c.cveId),
          strategyState,
          actionTaken: 'EMIT_PORTFOLIO_DAG_MUTATION',
          actorRole: 'REMEDIATION_ARCHITECT',
          buildExitCode: curPacket.buildExitCode,
          buildStatus: 'DAG_MUTATION_EMITTED',
          errorArchetype: curPacket.errorArchetype,
          errorSignatureId: curPacket.errorSignatureId,
          pivotDirective: pivot,
          pivotRationale: mut.rationale,
          deltaSummary: `Live DAG mutation queued: ${mut.downstreamStrategy}`
        });
        continue;
      }

      // Left-shifted `< 5s` fast syntax pre-check BEFORE expensive full build (Stripe Minions pattern!)
      let probeRes = null;
      const editedPaths = Array.isArray(directive.fileEdits)
        ? directive.fileEdits.map((f) => normalizeRelPath(f?.path || '')).filter(Boolean)
        : [];
      if (enableFastSyntaxPrecheck && editedPaths.length > 0 && repoDir && fs.existsSync(repoDir)) {
        const syntaxPre = runFastLocalSyntaxPrecheck({ repoDir, changedFiles: editedPaths });
        if (!syntaxPre.passed) {
          probeRes = {
            passed: false,
            exitCode: 2,
            fastSyntaxPrecheckFailed: true,
            error: `Fast local syntax pre-check failed (${syntaxPre.durationMs}ms): ${syntaxPre.errors.map((e) => `${e.file}: ${e.message}`).join('; ')}`
          };
        }
      }

      // Stripe Minions 2-Round CI Cap: stop before burning diminishing-returns build rounds
      if (!probeRes && fullBuildCap != null && fullBuildRoundsUsed >= fullBuildCap) {
        restoreManifestSnapshot(repoDir, beforePassSnap);
        persistPass({
          passNumber,
          activeCves: currentActiveCves.map((c) => c.cveId),
          strategyState: 'CI_ROUND_CAP_REACHED',
          actionTaken: 'STRIPE_MINIONS_CI_CAP',
          actorRole: 'DETERMINISTIC_CORE',
          buildExitCode: curPacket.buildExitCode,
          buildStatus: bestPartialSnapshot ? 'BUILD_PASSED_PARTIAL_QUICK_WINS' : 'BUILD_FAILED_CI_CAP',
          errorArchetype: curPacket.errorArchetype,
          errorSignatureId: curPacket.errorSignatureId,
          pivotDirective: DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE,
          pivotRationale: `Reached strict ${fullBuildCap}-round full-build CI cap; escalating cleanly to human review.`,
          deltaSummary: `Halted after ${fullBuildRoundsUsed}/${fullBuildCap} full build rounds.`
        });
        break;
      }

      // Observe Pass k+1 build result
      if (!probeRes) {
        fullBuildRoundsUsed += 1;
        probeRes =
          typeof buildProbe === 'function'
            ? await buildProbe({ passNumber, action: pivot, directive, timeoutMs: activeBuildTimeoutMs, runtimeEnv: activeRuntimeEnv })
            : { passed: false, error: 'No buildProbe supplied' };
      }

      if (probeRes?.passed) {
        for (const ch of directive.changes || []) {
          if (!ch?.targetVersion) continue;
          const matchedCves = currentActiveCves.filter(
            (c) => (ch.cveId && c.cveId === ch.cveId) || (ch.packageKey && c.packageKey === ch.packageKey)
          );
          for (const mc of matchedCves) {
            mc.targetVersion = ch.targetVersion;
            updatedTargetVersions[mc.cveId] = ch.targetVersion;
          }
        }
        persistPass({
          passNumber,
          activeCves: currentActiveCves.map((c) => c.cveId),
          strategyState,
          actionTaken: pivot,
          actorRole: 'REMEDIATION_ARCHITECT',
          buildExitCode: 0,
          buildStatus: 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT',
          errorArchetype: curPacket.errorArchetype,
          errorSignatureId: curPacket.errorSignatureId,
          pivotDirective: pivot,
          pivotRationale: directive.rationale || '',
          deltaSummary: `Dynamic pivot ${pivot} recovered the build cleanly on Pass #${passNumber}!`
        });

        // Promote verified recovery into SQLite FTS5 flywheel with canonical schema matching Stage 0A!
        if (ledger && curPacket.errorSignatureId && (directive.changes || []).length > 0) {
          try {
            recordBuildErrorRecoveryRecipe(ledger, {
              signatureId: curPacket.errorSignatureId,
              archetype: curPacket.errorArchetype,
              ecosystem,
              packageKey: directive.changes[0].packageKey,
              recipe: {
                action: mapPivotToRecoveryAction(pivot),
                pivotAction: pivot,
                changes: directive.changes,
                rationale: directive.rationale || ''
              },
              summaryText: `Dynamic OODA pivot ${pivot} solved ${curPacket.errorArchetype}`
            });
          } catch {
            // non-fatal
          }
        }

        if (ledger && effectiveAnalysisId && typeof ledger.recordAnalysisRun === 'function') {
          ledger.recordAnalysisRun({
            analysisId: effectiveAnalysisId,
            snapshotDate,
            applicationId: effectiveAppId,
            ecosystem,
            codeGraphSha256: codeGraphStats?.graphSha256 || null,
            status: 'COMPLETED',
            completedAt: new Date().toISOString()
          });
        }
        recordEpisodeToMemory({ finalOutcome: 'CLEARED', winningAction: pivot, oracleVerified: true });

        return {
          recovered: true,
          buildStatus: 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT',
          recoveredBy: `DYNAMIC_OODA_${pivot}`,
          finalStrategyState: strategyState,
          passesExecuted: passNumber,
          llmCallsUsed,
          modelRouting: activeModelRouting,
          analysisId: effectiveAnalysisId,
          passRecords,
          updatedTargetVersions,
          breakingCveIds: [],
          preservedCleanCves,
          escalatedTrackDCves,
          dagMutations
        };
      }

      // Failed pass -> roll back unsafe partial edits (manifests, fileEdits, AND codemod source edits), then rebuild PassFeedbackPacket!
      restoreManifestSnapshot(repoDir, beforePassSnap);
      if (beforeWorkspaceSnap && repoDir && fs.existsSync(repoDir)) {
        const afterSnap = snapshotWorkspaceFiles(repoDir);
        const sealedSet = new Set((sealedBaselineFiles || []).map(normalizeRelPath));
        for (const [rel, content] of Object.entries(beforeWorkspaceSnap)) {
          if (sealedSet.has(rel)) continue;
          if (afterSnap[rel] !== content) {
            const abs = path.resolve(repoDir, rel);
            fs.mkdirSync(path.dirname(abs), { recursive: true });
            fs.writeFileSync(abs, content, 'utf8');
          }
        }
      }
      curBuildRes = probeRes;
      failedOodaAttempts += 1;
      recordNegativeAttempt(directive, String(probeRes?.error || probeRes?.output || 'Build failed').slice(0, 300), 'BUILD_FAILED');
      curPacket = buildPassFeedbackPacket({
        repoDir,
        appName,
        ecosystem,
        passNumber,
        buildOutput: probeRes?.output || '',
        buildError: probeRes?.error || '',
        buildExitCode: probeRes?.exitCode ?? 1,
        activeCves: currentActiveCves,
        verifiedCandidateMenu: verifiedMenu,
        priorPasses: passRecords,
        negativeRepairMemory: loadNegativeMemory(curPacket.errorSignatureId),
        recalledStrategies: recallContrastiveMemory(curPacket),
        banditPivotRanking: rankEmpiricalPivots(curPacket.errorArchetype),
        sdlcContext,
        currentBuildTimeoutMs: activeBuildTimeoutMs
      });
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState,
        actionTaken: pivot,
        actorRole: 'REMEDIATION_ARCHITECT',
        buildExitCode: curPacket.buildExitCode,
        buildStatus: 'BUILD_FAILED',
        errorArchetype: curPacket.errorArchetype,
        errorSignatureId: curPacket.errorSignatureId,
        failingSymbols: curPacket.failingSymbols,
        failingTests: curPacket.failingTests,
        pivotDirective: pivot,
        pivotRationale: directive.rationale || '',
        reverted: true,
        deltaSummary: curPacket.deltaSummary
      });
    } catch (err) {
      restoreManifestSnapshot(repoDir, beforePassSnap);
      persistPass({
        passNumber,
        activeCves: currentActiveCves.map((c) => c.cveId),
        strategyState,
        actionTaken: pivot,
        actorRole: 'REMEDIATION_ARCHITECT',
        buildStatus: 'BUILD_FAILED',
        errorArchetype: curPacket.errorArchetype,
        errorSignatureId: curPacket.errorSignatureId,
        pivotDirective: pivot,
        reverted: true,
        deltaSummary: `Pivot execution threw: ${err.message}`
      });
    }
  }

  if (bestPartialSnapshot) {
    restoreManifestSnapshot(repoDir, bestPartialSnapshot);
  }
  if (ledger && effectiveAnalysisId && typeof ledger.recordAnalysisRun === 'function') {
    ledger.recordAnalysisRun({
      analysisId: effectiveAnalysisId,
      snapshotDate,
      applicationId: effectiveAppId,
      ecosystem,
      codeGraphSha256: codeGraphStats?.graphSha256 || null,
      status: bestPartialSnapshot || preservedCleanCves.length > 0 ? 'PARTIAL' : 'FAILED',
      completedAt: new Date().toISOString()
    });
  }
  recordEpisodeToMemory({
    finalOutcome: bestPartialSnapshot || preservedCleanCves.length > 0 ? 'PARTIAL_QUICK_WINS' : 'FAILED',
    winningAction: null,
    oracleVerified: false
  });

  return {
    recovered: false,
    partialQuickWinsPreserved: Boolean(bestPartialSnapshot || preservedCleanCves.length > 0),
    buildStatus: bestPartialSnapshot || preservedCleanCves.length > 0 ? 'BUILD_PASSED_PARTIAL_QUICK_WINS' : 'BUILD_FAILED',
    finalStrategyState: strategyState,
    passesExecuted: passNumber,
    llmCallsUsed,
    analysisId: effectiveAnalysisId,
    passRecords,
    updatedTargetVersions,
    breakingCveIds: escalatedTrackDCves.map((e) => e.cveId).filter(Boolean),
    preservedCleanCves,
    escalatedTrackDCves,
    dagMutations
  };
}
