import fs from 'node:fs';
import path from 'node:path';
import { detectAdapter } from './adapter-loader.mjs';
import { measureBlastRadius } from './blast-radius.mjs';
import { inspectCallSiteCoverage } from './coverage-parser.mjs';
import { classifyDeterministicHardBlockDiff, diffGoldenMaster } from './golden-master.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { buildRepoMap } from './repo-map.mjs';
import {
  PHASES,
  TRACKS,
  appendAuditLog,
  getStateDir,
  loadState,
  normalizeRelPath,
  saveState,
  sha256File
} from './state-machine.mjs';
import {
  auditTestSuiteQuality,
  evaluateTestConfidence,
  generateTestPlan,
  runCallSiteMutationCheck
} from './test-generator.mjs';

function readJsonSafe(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function isHighRiskBehaviorTrack(cve) {
  if (!cve) return false;
  if ([TRACKS.MAJOR_UPGRADE_DEEP_DIVE, TRACKS.NO_FIX_REMEDIATION_PLAN].includes(cve.track)) return true;
  const sev = String(cve.severity || '').toUpperCase();
  return Boolean(cve.kev) || sev === 'CRITICAL';
}

function findGoldenMasterPairs(repoDir, cveIds = []) {
  const gmDir = path.join(getStateDir(repoDir), 'golden-master');
  const pairs = [];
  if (!fs.existsSync(gmDir)) return pairs;

  const rootBase = path.join(gmDir, 'baseline.json');
  const rootCand = path.join(gmDir, 'candidate.json');
  if (fs.existsSync(rootBase) || fs.existsSync(rootCand)) {
    pairs.push({
      scope: 'repo',
      cveId: null,
      baselinePath: fs.existsSync(rootBase) ? rootBase : null,
      candidatePath: fs.existsSync(rootCand) ? rootCand : null
    });
  }

  for (const cid of cveIds) {
    const slug = String(cid).toLowerCase();
    const b1 = path.join(gmDir, `${cid}-baseline.json`);
    const c1 = path.join(gmDir, `${cid}-candidate.json`);
    const b2 = path.join(gmDir, `${slug}-baseline.json`);
    const c2 = path.join(gmDir, `${slug}-candidate.json`);
    const bPath = fs.existsSync(b1) ? b1 : fs.existsSync(b2) ? b2 : null;
    const cPath = fs.existsSync(c1) ? c1 : fs.existsSync(c2) ? c2 : null;
    if (bPath || cPath) {
      pairs.push({ scope: cid, cveId: cid, baselinePath: bPath, candidatePath: cPath });
    }
  }
  return pairs;
}

/**
 * Deterministic Hard CI Behavioral-Parity Merge Gate (`CI-GATE-01` .. `CI-GATE-08`):
 * Guarantees before-and-after application behavior matches under all SOTA testing &
 * verification oracles — otherwise returns `passed: false` (CLI exit code 2) to block
 * PR merge at the CI stage, with rich structured evidence and developer-friendly Markdown!
 */
export async function evaluateCiBehavioralGate({
  repoDir,
  cveIds = null,
  minConfidence = 80,
  runBuildCheck = false,
  runExploitProof = true,
  runMutationCheck = false,
  requireGoldenMasterForMajor = false,
  requireExploitProofForHighRisk = true,
  requireMutationKillForHighRisk = true,
  requireCriticalFailureModeCoverage = true,
  forbidStaticTemplates = true,
  requireStructuredComments = false,
  coveragePath = null,
  adapter = null,
  buildProbe = null,
  exploitProbe = null,
  mutationProbe = null,
  ledger = null
} = {}) {
  const absRoot = path.resolve(repoDir || process.cwd());
  const stateDir = getStateDir(absRoot);
  const evidenceRoot = path.join(stateDir, 'evidence');
  fs.mkdirSync(evidenceRoot, { recursive: true });

  const state = loadState(absRoot);
  const det = adapter ? { adapter, ecosystem: state?.ecosystem || 'unknown', profile: null } : await detectAdapter(absRoot);
  const repoMap = buildRepoMap(absRoot, { ecosystem: det.ecosystem, profile: det.profile });

  const allCves = Object.values(state?.cves || {});
  const targetCves = Array.isArray(cveIds) && cveIds.length > 0
    ? allCves.filter((c) => cveIds.map((x) => String(x).toUpperCase()).includes(String(c.cveId).toUpperCase()))
    : allCves;

  const remediatedCves = targetCves.filter((c) =>
    [TRACKS.DEAD_DEPENDENCY_REMOVAL, TRACKS.MINOR_OR_PATCH_UPGRADE, TRACKS.MAJOR_UPGRADE_DEEP_DIVE, TRACKS.NO_FIX_REMEDIATION_PLAN].includes(c.track) &&
    ![PHASES.IDLE, PHASES.TRIAGED, PHASES.PROPOSAL_READY].includes(c.phase)
  );
  const majorOrReplacementCves = remediatedCves.filter((c) =>
    [TRACKS.MAJOR_UPGRADE_DEEP_DIVE, TRACKS.NO_FIX_REMEDIATION_PLAN].includes(c.track)
  );
  const highRiskCves = remediatedCves.filter(isHighRiskBehaviorTrack);

  const checks = [];
  const blockers = [];
  const warnings = [];
  const perCveEvidence = [];

  const pushCheck = (chk) => {
    checks.push(chk);
    if (chk.status === 'BLOCK') blockers.push(chk);
    else if (chk.status === 'WARN') warnings.push(chk);
  };

  // =========================================================================
  // CI-GATE-01: Sealed Baseline Test Integrity (GR-002)
  // =========================================================================
  const sealedFiles = (state?.sealedBaselineFiles || []).map(normalizeRelPath);
  const sealedHashes = state?.sealedBaselineHashes || {};
  const tamperedSealed = [];
  for (const [rawRel, expectedHash] of Object.entries(sealedHashes)) {
    const rel = normalizeRelPath(rawRel);
    const abs = path.resolve(absRoot, rel);
    if (!fs.existsSync(abs)) {
      tamperedSealed.push({ file: rel, reason: 'DELETED_AFTER_SEALING' });
    } else if (sha256File(abs) !== expectedHash) {
      tamperedSealed.push({ file: rel, reason: 'SHA256_HASH_MISMATCH' });
    }
  }
  const missingSealForMajor = majorOrReplacementCves.length > 0 && sealedFiles.length === 0;
  pushCheck({
    gateId: 'CI-GATE-01',
    name: 'Baseline Seal & SHA-256 Integrity (GR-002 / P6)',
    status: tamperedSealed.length > 0 || missingSealForMajor ? 'BLOCK' : 'PASS',
    summary:
      tamperedSealed.length > 0
        ? `${tamperedSealed.length} sealed baseline test file(s) were modified or deleted after sealing.`
        : missingSealForMajor
          ? `Major/replacement upgrade(s) (${majorOrReplacementCves.map((c) => c.cveId).join(', ')}) have 0 sealed baseline test files.`
          : sealedFiles.length > 0
            ? `${sealedFiles.length} sealed baseline test file(s) verified intact via SHA-256 (0 tampering).`
            : 'No sealed baseline test files required for current disposition.',
    evidence: {
      sealedFiles,
      sealedCount: sealedFiles.length,
      tamperedSealed
    },
    developerAction:
      tamperedSealed.length > 0
        ? `Restore tampered baseline test(s) (${tamperedSealed.map((t) => t.file).join(', ')}) and fix the regression in production/adapter code instead of weakening assertions.`
        : missingSealForMajor
          ? 'Author repo-specific baseline characterization tests before upgrading and seal via `foss_test_gen(action: "verify-and-seal")`.'
          : null
  });

  // =========================================================================
  // CI-GATE-02: Post-Upgrade Native Build & Sealed Test Suite Pass (STOP-003)
  // =========================================================================
  let buildEvidence = state?.buildVerification || null;
  if (runBuildCheck || typeof buildProbe === 'function') {
    const t0 = Date.now();
    const runRes =
      typeof buildProbe === 'function'
        ? await buildProbe({ mode: 'post-upgrade' })
        : await det.adapter.verify(absRoot);
    const passed = Boolean(runRes?.passed ?? (runRes?.compiled && runRes?.testsPassed));
    buildEvidence = {
      attempted: true,
      verified: passed,
      status: passed ? 'BUILD_PASSED' : 'BUILD_FAILED',
      exitCode: runRes?.exitCode ?? (passed ? 0 : 1),
      durationMs: Date.now() - t0,
      command: runRes?.command || null,
      excerpt: String(runRes?.error || runRes?.output || '').slice(-400) || null
    };
  }
  const buildRequired = remediatedCves.length > 0;
  const buildOk = !buildRequired || (Boolean(buildEvidence?.attempted) && Boolean(buildEvidence?.verified) && Number(buildEvidence?.exitCode ?? 1) === 0);
  pushCheck({
    gateId: 'CI-GATE-02',
    name: 'Post-Upgrade Native Build & Sealed Tests Green (STOP-003)',
    status: buildOk ? 'PASS' : 'BLOCK',
    summary: !buildRequired
      ? 'No code/manifest remediation applied (OpenVEX / Proposal only).'
      : buildOk
        ? `Native build & test suite verified GREEN (status=${buildEvidence.status}, exitCode=${buildEvidence.exitCode ?? 0}${buildEvidence.durationMs ? `, ${buildEvidence.durationMs}ms` : ''}).`
        : `Post-upgrade native build/test verification FAILED or NOT EXECUTED (status=${buildEvidence?.status || 'NONE'}, verified=${Boolean(buildEvidence?.verified)}, exitCode=${buildEvidence?.exitCode ?? 'N/A'}).`,
    evidence: buildEvidence || { attempted: false, verified: false, status: 'NOT_EXECUTED' },
    developerAction: buildOk
      ? null
      : 'Run the native build/test suite (e.g. `mvnw test`, `npm test`, `pytest`, `dotnet test`) and resolve every compile/test failure until exit code 0 is recorded.'
  });

  // =========================================================================
  // Per-CVE SOTA Analysis: CI-GATE-04 (GR-010v2), CI-GATE-05 (Confidence + Failure Modes),
  // CI-GATE-06 (P12 Mutation Kill), CI-GATE-08 (Native Line/Branch Coverage)
  // =========================================================================
  const qualityViolationsAll = [];
  const confidenceFailures = [];
  const criticalFailureModeGaps = [];
  const mutationFailures = [];
  const mutationSummaries = [];
  const coverageSummaries = [];
  let anyExploitProofTestFound = false;

  for (const cve of remediatedCves) {
    const cveDir = path.join(evidenceRoot, cve.cveId);
    let plan = readJsonSafe(path.join(cveDir, 'test-plan.json'));
    const bundle = readJsonSafe(path.join(cveDir, 'bundle.json'));
    if (!plan) {
      plan = generateTestPlan({
        repoDir: absRoot,
        repoMap,
        ecosystem: det.ecosystem,
        track: cve.track,
        finding: {
          cveId: cve.cveId,
          packageKey: cve.packageKey,
          installedVersion: cve.installedVersion,
          targetVersion: cve.targetVersion,
          severity: cve.severity,
          kev: cve.kev,
          importPrefixes: cve.importPrefixes || [],
          vulnerableSymbols: cve.vulnerableSymbols || []
        },
        reachability: { status: cve.reachability || 'POTENTIALLY_REACHABLE' }
      });
    }

    const strictTrace = Boolean(plan?.methodParamContext?.callSiteGraph?.length > 0);
    const conf = evaluateTestConfidence({
      repoDir: absRoot,
      repoMap,
      plan,
      threshold: minConfidence,
      strictMethodTraceability: strictTrace,
      forbidStaticTemplates,
      requireStructuredComments,
      coveragePath
    });

    const expDim = (conf.dimensionResults || []).find((d) => d.dimension === 'EXPLOIT_OR_REMOVAL_PROOF');
    if (expDim?.satisfied) anyExploitProofTestFound = true;

    if (!conf.qualityAudit.passed) {
      for (const v of conf.qualityAudit.violations || []) {
        qualityViolationsAll.push({ cveId: cve.cveId, ...v });
      }
    }

    const isMajorOrHigh = isHighRiskBehaviorTrack(cve);
    if (isMajorOrHigh && conf.confidenceScore < minConfidence) {
      confidenceFailures.push({
        cveId: cve.cveId,
        packageKey: cve.packageKey,
        confidenceScore: conf.confidenceScore,
        threshold: minConfidence,
        missingDimensions: conf.missingDimensions,
        developerTakeaway: conf.behavioralParityMatrix?.developerTakeaway || null
      });
    }

    const uncoveredCritFm = (conf.behavioralParityMatrix?.failureModeChecks || []).filter(
      (fm) => fm.severity === 'CRITICAL' && !fm.covered
    );
    if (
      requireCriticalFailureModeCoverage &&
      [TRACKS.MAJOR_UPGRADE_DEEP_DIVE, TRACKS.NO_FIX_REMEDIATION_PLAN].includes(cve.track) &&
      uncoveredCritFm.length > 0
    ) {
      for (const fm of uncoveredCritFm) {
        criticalFailureModeGaps.push({
          cveId: cve.cveId,
          packageKey: cve.packageKey,
          code: fm.code,
          category: fm.category,
          guidance: fm.missingAssertionGuidance
        });
      }
    }

    // Mutation sensitivity check (P12 / ONT-C08)
    let mutResult =
      bundle?.testSynthesis?.mutationCheck ||
      bundle?.mutationCheck ||
      cve.mutationCheck ||
      plan?.mutationCheck ||
      null;
    const needsMutation = Boolean(
      plan?.testingPrinciplesBrief?.requiresMutationCheck ||
      [TRACKS.MAJOR_UPGRADE_DEEP_DIVE, TRACKS.NO_FIX_REMEDIATION_PLAN].includes(cve.track) ||
      (isMajorOrHigh && (plan?.baselineCoverageRatio ?? 0) === 0)
    );

    if ((runMutationCheck || typeof mutationProbe === 'function') && needsMutation && (plan?.methodParamContext?.callSiteGraph?.length || 0) > 0) {
      const effectiveProbe =
        typeof mutationProbe === 'function'
          ? mutationProbe
          : async () => {
              const r = await det.adapter.characterize(absRoot);
              return { passed: Boolean(r?.passed), compiled: r?.compiled !== false, output: r?.output, error: r?.error };
            };
      mutResult = await runCallSiteMutationCheck({
        repoDir: absRoot,
        methodParamContext: plan.methodParamContext,
        testProbe: effectiveProbe,
        maxMutants: 2,
        coverageEvidence: conf.behavioralParityMatrix?.nativeCoverage || null
      });
    }

    if (mutResult) {
      mutationSummaries.push({ cveId: cve.cveId, packageKey: cve.packageKey, ...mutResult });
    }
    if (requireMutationKillForHighRisk && needsMutation && (plan?.methodParamContext?.callSiteGraph?.length || 0) > 0) {
      if (!mutResult || !mutResult.passed || (mutResult.status !== 'PASSED' && mutResult.status !== 'COVERAGE_FALLBACK_VERIFIED')) {
        mutationFailures.push({
          cveId: cve.cveId,
          packageKey: cve.packageKey,
          status: mutResult?.status || 'NOT_EXECUTED',
          mutantsInjected: mutResult?.mutantsInjected ?? 0,
          mutantsKilled: mutResult?.mutantsKilled ?? 0,
          stillbornCount: mutResult?.stillbornCount ?? 0,
          reason: mutResult?.reason || 'P12 call-site mutation sensitivity check was not executed or killed 0 mutants.'
        });
      }
    }

    // Native coverage summary
    const nativeCov = conf.behavioralParityMatrix?.nativeCoverage || null;
    if (nativeCov?.available) {
      coverageSummaries.push({ cveId: cve.cveId, packageKey: cve.packageKey, ...nativeCov });
    }

    perCveEvidence.push({
      cveId: cve.cveId,
      packageKey: cve.packageKey,
      installedVersion: cve.installedVersion || null,
      targetVersion: cve.targetVersion || null,
      track: cve.track,
      severity: cve.severity || null,
      confidenceScore: conf.confidenceScore,
      confidenceReady: conf.ready,
      scopingMode: conf.scopingMode,
      scopedTestFiles: conf.scopedTestFiles,
      ignoredUnrelatedTestFilesCount: (conf.ignoredUnrelatedTestFiles || []).length,
      dimensionResults: conf.dimensionResults,
      qualityAudit: conf.qualityAudit,
      behavioralParityMatrix: conf.behavioralParityMatrix,
      mutationCheck: mutResult
    });
  }

  // =========================================================================
  // CI-GATE-03: Dual-Mode Security Exploit / Removal Proof (P10)
  // =========================================================================
  let exploitExec = state?.exploitVerification || null;
  const hasRemovalTrack = remediatedCves.some((c) => c.track === TRACKS.DEAD_DEPENDENCY_REMOVAL);
  const exploitRequired = requireExploitProofForHighRisk && (highRiskCves.length > 0 || hasRemovalTrack);

  if (runExploitProof && (typeof exploitProbe === 'function' || (runBuildCheck && anyExploitProofTestFound))) {
    const t0 = Date.now();
    const envFlags = {
      FOSS_VERIFY_EXPLOITS: 'true',
      ...(hasRemovalTrack ? { FOSS_VERIFY_REMOVED: 'true' } : {})
    };
    const res =
      typeof exploitProbe === 'function'
        ? await exploitProbe({ env: envFlags, cveIds: remediatedCves.map((c) => c.cveId) })
        : await det.adapter.verify(absRoot, { env: { ...process.env, ...envFlags }, verifyExploits: true });
    const passed = Boolean(res?.passed ?? (res?.compiled && res?.testsPassed));
    exploitExec = {
      attempted: true,
      passed,
      exitCode: res?.exitCode ?? (passed ? 0 : 1),
      durationMs: Date.now() - t0,
      envFlags,
      excerpt: String(res?.error || res?.output || '').slice(-320) || null
    };
  }

  const exploitOk = !exploitRequired || Boolean(exploitExec?.attempted && exploitExec?.passed);
  pushCheck({
    gateId: 'CI-GATE-03',
    name: 'Dual-Mode Security Exploit / Absence Proof (P10: FOSS_VERIFY_EXPLOITS=true)',
    status: exploitOk ? 'PASS' : 'BLOCK',
    summary: !exploitRequired
      ? 'Not required for current low-risk/VEX tracks.'
      : exploitOk
        ? `Post-upgrade exploit/removal proof PASSED with FOSS_VERIFY_EXPLOITS=true (exitCode=${exploitExec.exitCode ?? 0}).`
        : exploitExec?.attempted
          ? `Exploit/removal proof FAILED (exitCode=${exploitExec.exitCode ?? 1}) — vulnerability may not be neutralized!`
          : `Exploit/removal proof was NEVER executed with FOSS_VERIFY_EXPLOITS=true for ${highRiskCves.map((c) => c.cveId).join(', ') || 'remediated CVE(s)'}.`,
    evidence: exploitExec || { attempted: false, passed: false },
    developerAction: exploitOk
      ? null
      : 'Re-run test suite with `FOSS_VERIFY_EXPLOITS=true` (Maven: `-Dfoss.verify.exploits=true`) and confirm offline exploit payload is rejected cleanly.'
  });

  // =========================================================================
  // CI-GATE-04: Strict GR-010v2 Quality & Call-Site Method Traceability (P2 / P3)
  // =========================================================================
  pushCheck({
    gateId: 'CI-GATE-04',
    name: 'Strict GR-010v2 Anti-Static-Template, Mock-Isolation, Traceability & Structured Comments (P2/P3)',
    status: qualityViolationsAll.length === 0 ? 'PASS' : 'BLOCK',
    summary:
      qualityViolationsAll.length === 0
        ? `0 GR-010v2 violations across ${remediatedCves.length} remediated CVE(s) (0 static templates, real target library exercised, call-site methods traced).`
        : `${qualityViolationsAll.length} GR-010v2 violation(s) found: ${qualityViolationsAll.slice(0, 3).map((v) => `${v.cveId}:${v.code}`).join(', ')}.`,
    evidence: { violations: qualityViolationsAll },
    developerAction:
      qualityViolationsAll.length === 0
        ? null
        : 'Fix every GR-010v2 violation (replace any static template with LLM-synthesized repo-specific tests, add structured developer rationale comments [CVE, Call-Site, Return-Contract, Failure-Mode, Principles, Rationale], mock ONLY external collaborators, and exercise discovered call-site methods).'
  });

  // =========================================================================
  // CI-GATE-05: Call-Site-Scoped Confidence Score & Critical Failure-Mode Coverage
  // =========================================================================
  const confBlocked = confidenceFailures.length > 0 || criticalFailureModeGaps.length > 0;
  pushCheck({
    gateId: 'CI-GATE-05',
    name: `Call-Site-Scoped Test Confidence (>= ${minConfidence}%) & Failure-Mode Guards`,
    status: confBlocked ? 'BLOCK' : 'PASS',
    summary: !confBlocked
      ? `All ${remediatedCves.length} remediated CVE(s) meet >= ${minConfidence}% call-site-scoped confidence and cover all matched CRITICAL upgrade failure modes.`
      : [
          confidenceFailures.length ? `${confidenceFailures.length} CVE(s) below ${minConfidence}% confidence` : null,
          criticalFailureModeGaps.length ? `${criticalFailureModeGaps.length} uncovered CRITICAL major-upgrade failure mode(s): ${criticalFailureModeGaps.map((g) => g.code).join(', ')}` : null
        ]
          .filter(Boolean)
          .join('; ') + '.',
    evidence: { confidenceFailures, criticalFailureModeGaps },
    developerAction: confBlocked
      ? `Add missing assertions for ${[...confidenceFailures.flatMap((c) => c.missingDimensions), ...criticalFailureModeGaps.map((g) => `${g.code}: ${g.guidance}`)].slice(0, 4).join(' | ')}.`
      : null
  });

  // =========================================================================
  // CI-GATE-06: P12 Fail-Closed Call-Site Mutation Sensitivity Gate (ONT-C08)
  // =========================================================================
  pushCheck({
    gateId: 'CI-GATE-06',
    name: 'Call-Site Mutation Sensitivity Proof (P12 / ONT-C08, Fail-Closed)',
    status: mutationFailures.length === 0 ? 'PASS' : 'BLOCK',
    summary:
      mutationFailures.length === 0
        ? mutationSummaries.length > 0
          ? `Mutation sensitivity verified across ${mutationSummaries.length} CVE(s) (${mutationSummaries.reduce((a, m) => a + (m.mutantsKilled || 0), 0)} call-site mutant(s) killed).`
          : 'No high-risk call-site mutations required for current CVEs.'
        : `${mutationFailures.length} CVE(s) failed P12 mutation gate: ${mutationFailures.map((m) => `${m.cveId} (${m.status}: ${m.mutantsKilled}/${m.mutantsInjected} killed)`).join(', ')}.`,
    evidence: { mutationSummaries, mutationFailures },
    developerAction:
      mutationFailures.length === 0
        ? null
        : 'Strengthen assertions on the affected call-site return values/exceptions and run `cli.mjs ci-gate --target <repo> --run-mutation` until >= 1 viable call-site mutant is killed.'
  });

  // =========================================================================
  // CI-GATE-07: Before-vs-After Golden Master Behavioral Parity (P6 / P7)
  // =========================================================================
  const gmPairs = findGoldenMasterPairs(absRoot, remediatedCves.map((c) => c.cveId));
  const gmResults = [];
  const gmBlockReasons = [];

  for (const pair of gmPairs) {
    if (!pair.baselinePath || !pair.candidatePath) {
      gmResults.push({ ...pair, status: 'INCOMPLETE_PAIR', matched: false });
      gmBlockReasons.push(
        `Golden Master (${pair.scope}) is missing ${!pair.baselinePath ? 'baseline.json' : 'candidate.json'} — cannot confirm before == after parity.`
      );
      continue;
    }
    const diffRes = diffGoldenMaster(pair.baselinePath, pair.candidatePath);
    if (diffRes.matched) {
      gmResults.push({ ...pair, status: 'EXACT_PARITY', matched: true, diffCount: 0, hardBlockedDiffs: [], ambiguousDiffs: [] });
      continue;
    }
    const hardBlockedDiffs = [];
    const ambiguousDiffs = [];
    for (const d of diffRes.diffs) {
      const h = classifyDeterministicHardBlockDiff(d);
      if (h.hardBlocked) hardBlockedDiffs.push({ ...d, code: h.code, reason: h.reason });
      else ambiguousDiffs.push(d);
    }

    // Check if ambiguous wording diffs have an approved triage file
    const triagePath = pair.cveId
      ? path.join(evidenceRoot, pair.cveId, 'GOLDEN_DIFF_TRIAGE.json')
      : path.join(evidenceRoot, 'GOLDEN_DIFF_TRIAGE.json');
    const savedTriage = readJsonSafe(triagePath);
    const approvedAmbiguous =
      hardBlockedDiffs.length === 0 &&
      Boolean(savedTriage?.verified && savedTriage?.allowProceedWithReviewNote && savedTriage?.humanApproved === true);

    if (hardBlockedDiffs.length > 0) {
      gmBlockReasons.push(
        `Golden Master (${pair.scope}) HARD-BLOCKED on ${hardBlockedDiffs.length} behavioral regression(s): ${hardBlockedDiffs.slice(0, 3).map((d) => `${d.code} at ${d.path}`).join('; ')}.`
      );
      gmResults.push({ ...pair, status: 'HARD_BLOCKED_REGRESSION', matched: false, diffCount: diffRes.diffs.length, hardBlockedDiffs, ambiguousDiffs });
    } else if (!approvedAmbiguous) {
      gmBlockReasons.push(
        `Golden Master (${pair.scope}) detected ${ambiguousDiffs.length} unapproved behavioral diff(s) — triage and record humanApproved: true or restore exact parity.`
      );
      gmResults.push({ ...pair, status: 'UNAPPROVED_DIFF', matched: false, diffCount: diffRes.diffs.length, hardBlockedDiffs, ambiguousDiffs });
    } else {
      gmResults.push({ ...pair, status: 'APPROVED_BENIGN_DIFF', matched: false, diffCount: diffRes.diffs.length, hardBlockedDiffs, ambiguousDiffs });
    }
  }

  if (requireGoldenMasterForMajor && majorOrReplacementCves.length > 0 && gmPairs.length === 0) {
    gmBlockReasons.push(
      `requireGoldenMasterForMajor is enabled, but 0 Golden Master baseline/candidate snapshots exist for ${majorOrReplacementCves.map((c) => c.cveId).join(', ')}.`
    );
  }

  pushCheck({
    gateId: 'CI-GATE-07',
    name: 'Before-vs-After Golden Master Behavioral Parity (P6 / P7)',
    status: gmBlockReasons.length > 0 ? 'BLOCK' : gmPairs.length > 0 ? 'PASS' : majorOrReplacementCves.length > 0 ? 'WARN' : 'PASS',
    summary:
      gmBlockReasons.length > 0
        ? gmBlockReasons.join(' ')
        : gmPairs.length > 0
          ? `${gmPairs.length} Golden Master before-vs-after pair(s) verified with 0 regressions (${gmResults.map((r) => `${r.scope}:${r.status}`).join(', ')}).`
          : majorOrReplacementCves.length > 0
            ? 'No Golden Master snapshot captured (recommended for Track D/E; pass --require-golden-master to enforce as hard block).'
            : 'No Golden Master snapshots configured.',
    evidence: { pairsChecked: gmPairs.length, results: gmResults },
    developerAction:
      gmBlockReasons.length > 0
        ? 'Inspect the Golden Master diffs (numeric precision, schema fields, HTTP status) and fix the behavioral regression before re-running CI.'
        : null
  });

  // =========================================================================
  // CI-GATE-08: Native Line & Branch Execution Coverage on Affected Call Sites
  // =========================================================================
  const zeroExecCov = coverageSummaries.filter((c) => c.callSitesTotal > 0 && c.callSitesExecuted === 0);
  pushCheck({
    gateId: 'CI-GATE-08',
    name: 'Native Execution Coverage on Affected Call Sites (JaCoCo / LCOV / Coverage.py)',
    status: zeroExecCov.length > 0 ? 'BLOCK' : coverageSummaries.length > 0 ? 'PASS' : 'WARN',
    summary:
      zeroExecCov.length > 0
        ? `Native coverage report proved 0% execution of affected call-site lines for ${zeroExecCov.map((c) => `${c.cveId} (${c.reportPath})`).join(', ')}!`
        : coverageSummaries.length > 0
          ? `Native ${coverageSummaries[0].format} report (${coverageSummaries[0].reportPath}) proved ${coverageSummaries.reduce((a, c) => a + c.callSitesExecuted, 0)}/${coverageSummaries.reduce((a, c) => a + c.callSitesTotal, 0)} call-site line(s) executed.`
          : 'No native coverage report found (configure JaCoCo/c8/pytest-cov in CI for line & branch proof).',
    evidence: { coverageSummaries },
    developerAction:
      zeroExecCov.length > 0
        ? 'Your tests ran, but coverage shows 0 executions on the vulnerable call-site line(s). Add tests exercising the exact enclosing method shown in the Call-Site Coverage Table below.'
        : null
  });

  // =========================================================================
  // CI-GATE-09: GR-005 Minimal-Impact Diff Blast-Radius Cap (<=5 files, <=150 net lines)
  // =========================================================================
  let blastRadiusGate = null;
  if (fs.existsSync(path.join(absRoot, '.git'))) {
    try {
      blastRadiusGate = measureBlastRadius(absRoot, {
        policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
        sealedBaselineFiles: state?.sealedBaselineFiles || []
      });
    } catch {
      blastRadiusGate = null;
    }
  }
  if (blastRadiusGate) {
    const brOk = Boolean(blastRadiusGate.passed);
    pushCheck({
      gateId: 'CI-GATE-09',
      name: 'Minimal-Impact Diff Blast-Radius Cap (GR-005: <= 5 Non-Test Files & <= 150 Net Lines)',
      status: brOk ? 'PASS' : 'BLOCK',
      summary: brOk
        ? `Diff within minimal-impact budget (${blastRadiusGate.nonTestFiles.length}/${state?.policy?.maxNonTestFiles ?? 5} non-test files, ${blastRadiusGate.netChangedLines}/${state?.policy?.maxNetLines ?? 150} net lines).`
        : `GR-005 blast-radius exceeded: ${(blastRadiusGate.violations || []).join('; ') || `${blastRadiusGate.nonTestFiles.length} non-test files, ${blastRadiusGate.netChangedLines} net lines`}.`,
      evidence: blastRadiusGate,
      developerAction: brOk ? null : 'Narrow changes to the dependency manifest and affected local call sites (<= 5 non-test files, <= 150 net lines per CVE).'
    });
  }

  const passed = blockers.length === 0;
  const gateResult = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    repoDir: absRoot,
    ecosystem: det.ecosystem,
    verdict: passed ? 'PASS_READY_TO_MERGE' : 'BLOCK_CI_MERGE',
    passed,
    exitCode: passed ? 0 : 2,
    minConfidence,
    blockerCount: blockers.length,
    warningCount: warnings.length,
    checks,
    blockers,
    warnings,
    perCveEvidence,
    developerHeadline: passed
      ? `ALL ${checks.filter((c) => c.status === 'PASS').length}/${checks.length} CI behavioral-parity gates PASSED — before-and-after behavior is verified safe to merge.`
      : `CI MERGE BLOCKED (${blockers.length} hard blocker(s)): ${blockers.map((b) => `${b.gateId} (${b.summary})`).join(' | ')}`
  };

  const jsonPath = path.join(evidenceRoot, 'CI_BEHAVIORAL_PARITY_GATE.json');
  const mdPath = path.join(evidenceRoot, 'CI_BEHAVIORAL_PARITY_GATE.md');
  fs.writeFileSync(jsonPath, JSON.stringify(gateResult, null, 2) + '\n', 'utf8');
  fs.writeFileSync(mdPath, renderCiGateEvidenceMarkdown(gateResult), 'utf8');
  gateResult.jsonPath = jsonPath;
  gateResult.markdownPath = mdPath;

  // Persist structured CI gate summary back into .foss-remediator/state.json & audit log!
  if (state) {
    state.ciBehavioralGate = {
      generatedAt: gateResult.generatedAt,
      verdict: gateResult.verdict,
      passed: gateResult.passed,
      blockerCount: gateResult.blockerCount,
      warningCount: gateResult.warningCount,
      checks: checks.map((c) => ({ gateId: c.gateId, name: c.name, status: c.status, summary: c.summary })),
      jsonPath: normalizeRelPath(path.relative(absRoot, jsonPath)),
      markdownPath: normalizeRelPath(path.relative(absRoot, mdPath))
    };
    if (exploitExec) state.exploitVerification = exploitExec;
    saveState(absRoot, state);
    appendAuditLog(absRoot, {
      agent: 'ci-gate',
      tool: 'ci-behavioral-parity-gate',
      decision: passed ? 'PASS' : 'BLOCK',
      ruleId: blockers[0]?.gateId || 'CI-GATE-PASS',
      reason: gateResult.developerHeadline
    });
  }

  // Persist into mounted SQLite ledger if supplied
  if (ledger && typeof ledger.upsertAnalysisMetadata === 'function') {
    try {
      const appId = state?.appName || path.basename(absRoot);
      ledger.upsertAnalysisMetadata({
        entityType: 'application',
        entityId: appId,
        metaKey: 'ci_behavioral_parity_gate',
        text: gateResult.verdict,
        num: gateResult.passed ? 1 : 0,
        json: {
          verdict: gateResult.verdict,
          blockerCount: gateResult.blockerCount,
          checks: checks.map((c) => ({ gateId: c.gateId, status: c.status, summary: c.summary }))
        },
        source: 'CI_GATE'
      });
    } catch {
      // non-fatal
    }
  }

  return gateResult;
}

/**
 * Renders a crystal-clear, evidence-backed Markdown summary for developers & PR reviewers
 * mapping every CI check directly to exact files, lines, methods, failure modes, mutants,
 * Golden Master diffs, and native line/branch coverage hits.
 */
export function renderCiGateEvidenceMarkdown(gate) {
  const badge = gate.passed ? 'PASS (READY TO MERGE)' : 'BLOCKED (CI MERGE GATE FAILED)';
  const lines = [
    `# CI Behavioral-Parity & Test Confidence Gate — ${badge}`,
    '',
    `> **Developer Summary:** ${gate.developerHeadline}`,
    '',
    `- **Generated At:** ${gate.generatedAt}`,
    `- **Repository:** \`${gate.repoDir}\` (\`${gate.ecosystem}\`)`,
    `- **Verdict:** **${gate.verdict}** (CI Exit Code: \`${gate.exitCode}\` | Blockers: **${gate.blockerCount}** | Warnings: **${gate.warningCount}**)`,
    '',
    '## 1. CI Gate Scorecard (`CI-GATE-01` .. `CI-GATE-08`)',
    '',
    '| Gate | Check | Status | Grounded Evidence Summary |',
    '| :---: | :--- | :---: | :--- |',
    ...(gate.checks || []).map((c) =>
      mdTableRow([`\`${c.gateId}\``, c.name, `**${c.status}**`, c.summary])
    ),
    ''
  ];

  if ((gate.blockers || []).length > 0) {
    lines.push('## 2. Exact Blockers & How to Fix Them', '');
    for (const b of gate.blockers) {
      lines.push(`### \`${b.gateId}\` — ${b.name}`, `- **Why CI Blocked:** ${b.summary}`);
      if (b.developerAction) lines.push(`- **How to Fix:** ${b.developerAction}`);
      lines.push('');
    }
  }

  if ((gate.perCveEvidence || []).length > 0) {
    lines.push('## 3. Per-CVE Grounded Call-Site, Failure-Mode & Mutation Evidence', '');
    for (const item of gate.perCveEvidence) {
      const mat = item.behavioralParityMatrix || {};
      lines.push(
        `### \`${item.cveId}\` — \`${item.packageKey}\` (\`${item.installedVersion || '?'} -> ${item.targetVersion || 'REMOVE/REPLACE'}\` | \`${item.track}\`)`,
        '',
        `- **Test Confidence:** **${item.confidenceScore}%** (Scoping: \`${item.scopingMode}\` across **${(item.scopedTestFiles || []).length}** relevant test file(s); ignored **${item.ignoredUnrelatedTestFilesCount || 0}** unrelated test file(s))`,
        `- **GR-010v2 Quality Gate:** **${item.qualityAudit?.passed ? 'PASS' : 'BLOCK'}** — ${item.qualityAudit?.summary || ''}`,
        ...(mat.developerTakeaway ? [`- **Takeaway:** ${mat.developerTakeaway}`] : []),
        ''
      );

      if ((mat.callSiteChecks || []).length > 0) {
        lines.push(
          '#### Repo Call-Site Behavioral Coverage',
          '',
          '| File & Line | Enclosing Method | Library Call & Args | Return Consumers Verified | Error Contract | Native Line Hits | Covering Tests |',
          '| :--- | :--- | :--- | :---: | :---: | :---: | :--- |',
          ...mat.callSiteChecks.map((cs) =>
            mdTableRow([
              `\`${cs.file}:${cs.line || '?'}\``,
              `\`${cs.enclosingMethod}\``,
              `\`${cs.libraryMethod}(${cs.argsSummary})\``,
              cs.returnConsumersVerified ? `YES (${[...cs.returnKeys, ...cs.returnTypes].slice(0, 3).join(', ') || 'checked'})` : 'GAP',
              cs.errorContractVerified ? 'YES' : 'GAP',
              cs.nativeLineHits != null ? `${cs.nativeLineHits} hit(s)` : 'n/a',
              (cs.matchedTestFiles || []).map((f) => `\`${path.basename(f)}\``).join(', ') || 'NONE'
            ])
          ),
          ''
        );
      }

      if ((mat.failureModeChecks || []).length > 0) {
        lines.push(
          '#### Major-Version Upgrade Failure-Mode Coverage Matrix',
          '',
          '| Code | Category | Risk | Covered? | Grounded Evidence / Action Needed |',
          '| :--- | :--- | :---: | :---: | :--- |',
          ...mat.failureModeChecks.map((fm) =>
            mdTableRow([
              `\`${fm.code}\``,
              `\`${fm.category}\``,
              `**${fm.severity}**`,
              fm.covered ? '**YES**' : '**GAP**',
              fm.covered
                ? `${(fm.matchedTestFiles || []).map((f) => `\`${path.basename(f)}\``).join(', ')} (tokens: ${(fm.matchedEvidenceTokens || []).join(', ')})`
                : fm.missingAssertionGuidance || fm.concreteFailureMechanism
            ])
          ),
          ''
        );
      }

      if (mat.structuredCommentsCheck?.perFile?.length > 0) {
        lines.push(
          `#### Structured Developer Rationale Comments (${mat.structuredCommentsCheck.filesWithStructuredComments}/${mat.structuredCommentsCheck.filesEvaluated} files documented)`,
          '',
          '| Test File | Completeness | Documented Call-Site | Documented Failure-Mode | Developer Rationale |',
          '| :--- | :---: | :--- | :--- | :--- |',
          ...mat.structuredCommentsCheck.perFile.map((sc) =>
            mdTableRow([
              `\`${path.basename(sc.file || 'test')}\``,
              `${sc.scorePct}% (${sc.passed ? 'PASS' : `missing: ${(sc.missingTags || []).join(', ')}`})`,
              sc.extractedFields?.['Call-Site'] || '-',
              sc.extractedFields?.['Failure-Mode'] || '-',
              sc.extractedFields?.Rationale || '-'
            ])
          ),
          ''
        );
      }

      if (item.mutationCheck && (item.mutationCheck.mutantResults || []).length > 0) {
        lines.push(
          `#### P12 Call-Site Mutation Sensitivity Proof (\`${item.mutationCheck.status}\` — ${item.mutationCheck.mutantsKilled}/${item.mutationCheck.mutantsInjected} killed)`,
          '',
          '| Mutant | File:Line | Mutation Type | Original -> Mutated Line | Outcome |',
          '| :--- | :--- | :--- | :--- | :---: |',
          ...item.mutationCheck.mutantResults.map((m) =>
            mdTableRow([
              `\`${m.mutantId}\``,
              `\`${m.file}:${m.line}\``,
              `\`${m.mutationType}\``,
              `\`${String(m.origLine || '').slice(0, 50)}\` → \`${String(m.mutatedLine || '').slice(0, 50)}\``,
              m.stillborn ? 'STILLBORN_SKIP' : m.killed ? '**KILLED**' : '**SURVIVED**'
            ])
          ),
          ''
        );
      }
    }
  }

  return normalizeMarkdown(lines.join('\n'));
}
