/**
 * Deterministic Concise Build-Outcome & Failure-Root-Cause Explainer
 *
 * Distills noisy raw build/test logs (Maven, Gradle, npm/Vitest/Jest, Python/pytest,
 * .NET, Go, Rust, Ruby, PHP) + recovery metadata into a crystal-clear, concise,
 * developer-friendly explanation of WHY a build failed (or partially succeeded / was skipped)
 * for `/workspace/{repoSlug}` reports, `PR_DESCRIPTION.md`, and Excel summaries.
 *
 * 0 LLM tokens — pure deterministic classification & structured evidence extraction.
 */
import { detectNexusQuarantine } from './nexus-quarantine.mjs';
import { detectRuntimeMismatchFromBuildLog } from './runtime-resolver.mjs';
import { detectSandboxExternalTestFailure } from './sandbox-test-filter.mjs';

function cleanLine(raw, maxLen = 180) {
  return String(raw || '')
    .replace(/\x1b\[[0-9;]*m/g, '') // strip ANSI escape codes
    .replace(/^\[(?:ERROR|FATAL|WARNING|WARN|INFO)\]\s*/i, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function uniqueConcise(items = [], limit = 3) {
  const out = [];
  const seen = new Set();
  for (const raw of items) {
    const s = cleanLine(raw, 200);
    if (!s) continue;
    const key = s.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(s);
    if (out.length >= limit) break;
  }
  return out;
}

function extractCompileErrors(text) {
  const hits = [];
  // Java / javac: [ERROR] /path/Foo.java:[42,15] cannot find symbol / error: ...
  for (const m of text.matchAll(/(?:^|\n)\s*(?:\[ERROR\]\s*)?([^\s\r\n]+\.(?:java|kt|scala)):\[(\d+),\d+\]\s*([^\r\n]+)/g)) {
    const file = m[1].replace(/^.*[\\/]/, '');
    hits.push(`${file}:${m[2]} — ${cleanLine(m[3], 130)}`);
  }
  // Follow-up symbol line after "cannot find symbol"
  for (const m of text.matchAll(/cannot find symbol[\s\S]{0,140}?symbol:\s*([^\r\n]+)/gi)) {
    hits.push(`Missing symbol: ${cleanLine(m[1], 120)}`);
  }
  for (const m of text.matchAll(/no suitable (?:constructor|method) found for\s+([^\r\n]+)/gi)) {
    hits.push(`Incompatible signature: ${cleanLine(m[0], 140)}`);
  }
  // TypeScript: src/foo.ts(12,5): error TS2339: ...
  for (const m of text.matchAll(/(?:^|\n)\s*([^\s(\r\n]+\.tsx?)\((\d+),\d+\):\s*error\s+(TS\d+:\s*[^\r\n]+)/g)) {
    hits.push(`${m[1]}:${m[2]} — ${cleanLine(m[3], 130)}`);
  }
  // Python SyntaxError / ImportError / AttributeError
  for (const m of text.matchAll(/(?:SyntaxError|ImportError|ModuleNotFoundError|AttributeError|TypeError):\s*[^\r\n]+/g)) {
    hits.push(cleanLine(m[0], 150));
  }
  // Go / Rust / .NET compile errors
  for (const m of text.matchAll(/(?:^|\n)\s*([^\s:\r\n]+\.(?:go|rs|cs))(?::(\d+)|\((\d+),\d+\)):\s*(?:error[^:]*:\s*)?([^\r\n]+)/gi)) {
    const ln = m[2] || m[3] || '?';
    hits.push(`${m[1].replace(/^.*[\\/]/, '')}:${ln} — ${cleanLine(m[4], 130)}`);
  }
  return uniqueConcise(hits, 3);
}

function extractLinkageErrors(text) {
  const hits = [];
  for (const m of text.matchAll(/(?:NoSuchMethodError|NoClassDefFoundError|IncompatibleClassChangeError|AbstractMethodError|LinkageError|ClassNotFoundException):\s*[^\r\n]+/g)) {
    hits.push(cleanLine(m[0], 160));
  }
  return uniqueConcise(hits, 3);
}

function extractDependencyErrors(text) {
  const hits = [];
  for (const m of text.matchAll(/(?:Could not find artifact|Could not resolve dependencies for project|Failed to collect dependencies at|Non-resolvable parent POM)[^\r\n]+/gi)) {
    hits.push(cleanLine(m[0], 160));
  }
  for (const m of text.matchAll(/(?:npm ERR!\s*(?:ERESOLVE|401|404|ETARGET)[^\r\n]+|ERESOLVE\s+[^\r\n]+|ResolutionImpossible[^\r\n]+|Could not find a version that satisfies the requirement[^\r\n]+)/gi)) {
    hits.push(cleanLine(m[0], 160));
  }
  for (const m of text.matchAll(/(?:401 Unauthorized|403 Forbidden|PKIX path building failed|unable to find valid certification path)[^\r\n]*/gi)) {
    hits.push(cleanLine(m[0], 160));
  }
  return uniqueConcise(hits, 3);
}

function extractTestFailureDetails(text) {
  const tests = [];
  const assertions = [];

  // Maven Surefire / Failsafe failing test lines
  for (const m of text.matchAll(/\[ERROR\]\s+([A-Za-z0-9_.$]+(?:\.[A-Za-z0-9_$]+)?)(?::(\d+))?\s*(?:»|<<<\s*(?:FAILURE|ERROR)!?)\s*([^\r\n]*)/g)) {
    const loc = m[2] ? `${m[1]}:${m[2]}` : m[1];
    tests.push(m[3] ? `${loc} — ${cleanLine(m[3], 120)}` : loc);
  }
  for (const m of text.matchAll(/Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+)[^\r\n]*?(?:-\s*in\s+([A-Za-z0-9_.$]+))?/g)) {
    if (Number(m[2]) > 0 || Number(m[3]) > 0) {
      const target = m[4] ? ` in ${m[4]}` : '';
      tests.push(`Tests run: ${m[1]}, Failures: ${m[2]}, Errors: ${m[3]}${target}`);
    }
  }
  // Pytest
  for (const m of text.matchAll(/(?:^|\n)\s*FAILED\s+([^\s\r\n]+)(?:\s*-\s*([^\r\n]+))?/g)) {
    tests.push(m[2] ? `${m[1]} — ${cleanLine(m[2], 110)}` : m[1]);
  }
  // Jest / Vitest / Node test
  for (const m of text.matchAll(/(?:^|\n)\s*(?:FAIL|✖)\s+([^\r\n]+)/g)) {
    tests.push(cleanLine(m[1], 140));
  }
  // Go / .NET
  for (const m of text.matchAll(/---\s*FAIL:\s*([A-Za-z0-9_/]+[^\r\n]*)/g)) {
    tests.push(cleanLine(m[1], 130));
  }
  for (const m of text.matchAll(/(?:^|\n)\s*Failed\s+([A-Za-z0-9_.$]+)\s*(?:\[[^\]]*\])?/g)) {
    tests.push(cleanLine(m[1], 130));
  }
  // Assertion lines
  for (const m of text.matchAll(/(?:Assertion(?:Failed)?Error|ComparisonFailure|Expected:|AssertionError:)[^\r\n]+/gi)) {
    assertions.push(cleanLine(m[0], 150));
  }

  return uniqueConcise([...tests, ...assertions], 3);
}

function summarizeRecoveryHistory(buildRecovery) {
  if (!buildRecovery || typeof buildRecovery !== 'object') return null;
  const parts = [];
  if (buildRecovery.recoveredBy) {
    parts.push(`Recovered by ${buildRecovery.recoveredBy}`);
  }
  if (Array.isArray(buildRecovery.breakingCveIds) && buildRecovery.breakingCveIds.length > 0) {
    parts.push(
      `Isolated ${buildRecovery.breakingCveIds.length} breaking CVE(s) (${buildRecovery.breakingCveIds.slice(0, 4).join(', ')}) while preserving ${(buildRecovery.cleanCveIds || []).length} clean Quick Win(s)`
    );
  }
  if (buildRecovery.bisectTelemetry?.budgetExhausted) {
    parts.push(`Stage 0C bisect stopped at cap (${buildRecovery.bisectTelemetry.budgetReason || 'budget cap'})`);
  }
  if (Array.isArray(buildRecovery.trace) && buildRecovery.trace.length > 0 && parts.length === 0) {
    const stages = Array.from(new Set(buildRecovery.trace.map((t) => t.stage).filter(Boolean))).slice(0, 4);
    parts.push(`Attempted ${buildRecovery.trace.length} recovery step(s): ${stages.join(' -> ')}`);
  }
  if (Array.isArray(buildRecovery.adaptiveTimeoutHistory) && buildRecovery.adaptiveTimeoutHistory.length > 0) {
    const last = buildRecovery.adaptiveTimeoutHistory[buildRecovery.adaptiveTimeoutHistory.length - 1];
    parts.push(`Adaptive timeout expanded up to ${Math.round((last.toMs || 0) / 1000)}s`);
  }
  return parts.length > 0 ? parts.join('; ') : null;
}

/**
 * Produces a concise, plain-English, structured diagnosis of why a tier's build passed,
 * partially passed, was skipped, or failed — directly grounded in the actual build log & recovery metadata.
 */
export function explainBuildOutcomeConcise({
  tierName = 'TIER-1',
  buildStatus = 'BUILD_NOT_EXECUTED_UNVERIFIED',
  passed = false,
  exitCode = null,
  logText = '',
  buildDetail = '',
  buildRecovery = null,
  ecosystem = 'unknown',
  baselineBuildPassed = null,
  applicableCount = 0
} = {}) {
  const status = String(buildStatus || (passed ? 'BUILD_PASSED' : 'BUILD_FAILED')).toUpperCase();
  const combined = `${buildDetail || ''}\n${logText || ''}`;
  const recoverySummary = summarizeRecoveryHistory(buildRecovery);
  const baselineContext =
    baselineBuildPassed === false
      ? 'PRE_EXISTING_BASELINE_FAILURE'
      : baselineBuildPassed === true
        ? passed
          ? 'OK'
          : 'REGRESSION_AFTER_PATCH'
        : 'BASELINE_NOT_RUN';

  // 1. Clean or recovered passes
  if (status === 'NO_CHANGES_SKIPPED') {
    return {
      passed: true,
      status,
      category: 'NO_CHANGES_SKIPPED',
      headline: `No ${tierName} changes were required; build skipped cleanly.`,
      rootCauseDetails: [],
      baselineContext: 'OK',
      recoveryAttempted: null,
      recommendedNextAction: 'None required for this tier.'
    };
  }

  if (status === 'BUILD_PASSED_PARTIAL_QUICK_WINS') {
    const breakingIds = buildRecovery?.breakingCveIds || [];
    const breakingDetails = (buildRecovery?.breakingDetails || [])
      .slice(0, 3)
      .map((b) => `${b.cveId} (${b.packageKey}): ${cleanLine(b.error, 110)}`);
    return {
      passed: true,
      status,
      category: 'PARTIAL_QUICK_WINS_POISON_PILL_ISOLATED',
      headline: `Clean Quick Wins passed native build & tests after isolating ${breakingIds.length || 'breaking'} incompatible CVE(s) (${breakingIds.slice(0, 4).join(', ') || 'see log'}).`,
      rootCauseDetails: breakingDetails.length > 0 ? breakingDetails : uniqueConcise([buildDetail], 2),
      baselineContext: 'OK',
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Merge the verified clean Quick Wins first, then address the isolated breaking CVE(s) separately using the error details above.'
    };
  }

  if (status === 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP') {
    const info = buildRecovery?.adaptiveExternalTestsSkipped || {};
    const skipped = (info.skippedExternalTests || []).slice(0, 4).join(', ');
    return {
      passed: true,
      status,
      category: 'SANDBOX_EXTERNAL_TESTS_ADAPTIVELY_SKIPPED',
      headline: `Unit & CVE tests passed after adaptively excluding sandbox-blocked external/cluster tests (${info.strategy || 'external test filter'}${skipped ? `: ${skipped}` : ''}).`,
      rootCauseDetails: (info.signals || []).length > 0 ? [`Sandbox connectivity signals: ${info.signals.join(', ')}`] : [],
      baselineContext: 'OK',
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Re-run full integration/cluster tests inside CI with live downstream services enabled.'
    };
  }

  if (passed || /^BUILD_PASSED/i.test(status)) {
    const note =
      status === 'BUILD_PASSED_AFTER_RUNTIME_SWITCH'
        ? cleanLine(buildDetail, 180) || 'Build & tests passed after auto-switching scoped per-subprocess build runtime.'
        : status === 'BUILD_PASSED_AFTER_ADAPTIVE_TIMEOUT'
          ? cleanLine(buildDetail, 180) || 'Build & tests passed after adaptively extending build timeout.'
          : status === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK'
            ? 'Baseline Nexus 403 quarantine UNBLOCKED via Tier-1 Quick-Win patch — native build & regression tests PASSED (NOT pending).'
            : status === 'BUILD_PASSED_AFTER_AUTO_RECOVERY' || status === 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT'
              ? cleanLine(buildDetail, 180) || 'Build & tests passed after automated recovery.'
              : 'Native build and regression tests passed cleanly (STOP-003 verified).';
    return {
      passed: true,
      status,
      category: 'BUILD_PASSED',
      headline: note,
      rootCauseDetails: [],
      baselineContext: 'OK',
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Ready for developer review and CI merge.'
    };
  }

  // 2. Unexecuted / static-only tiers
  if (status === 'BUILD_NOT_EXECUTED_UNVERIFIED' || status === 'BUILD_LOG_RECORDED_UNVERIFIED') {
    const tierHint = /TIER-2/i.test(tierName)
      ? 'Tier 2 major-upgrade build was not executed automatically; apply breaking API fixes & LLM-synthesized SOTA parity tests, then run native build.'
      : /TIER-3/i.test(tierName)
        ? 'Tier 3 No-Fix/EOL build was not executed automatically because dependency removal/replacement requires human architectural sign-off (GR-008).'
        : cleanLine(buildDetail, 180) || 'Native build was not executed (verifyBuild=false); static checks alone cannot certify a PR (STOP-003).';
    return {
      passed: false,
      status,
      category: 'NOT_EXECUTED_STATIC_ONLY',
      headline: tierHint,
      rootCauseDetails: applicableCount > 0 ? [`${applicableCount} finding(s) in ${tierName} still require real build & test verification before merge.`] : [],
      baselineContext: baselineBuildPassed === false ? 'PRE_EXISTING_BASELINE_FAILURE' : 'BASELINE_NOT_RUN',
      recoveryAttempted: recoverySummary,
      recommendedNextAction: /TIER-3/i.test(tierName)
        ? 'Approve Track E Option 1–5 (GR-008), run seam tests, and execute native build.'
        : 'Apply the tier patch on a feature branch and run the repository native build & test suite.'
    };
  }

  // 3. Nexus 403 Firewall Quarantine
  const q = detectNexusQuarantine({ output: logText, errorMessage: buildDetail, ecosystem });
  if (status === 'BUILD_BLOCKED_QUARANTINE' || q.quarantined) {
    const arts = (q.quarantinedArtifacts || []).slice(0, 4);
    const artStr = arts.length > 0 ? arts.join(', ') : 'artifact blocked by Nexus Firewall';
    return {
      passed: false,
      status: 'BUILD_BLOCKED_QUARANTINE',
      category: 'NEXUS_403_QUARANTINE',
      headline: `Build blocked by ${q.vendor || 'Nexus Firewall'} HTTP 403 quarantine on ${artStr}.`,
      rootCauseDetails: uniqueConcise([
        arts.length > 0 ? `Quarantined artifact(s): ${arts.join(', ')}` : null,
        ...extractDependencyErrors(combined)
      ], 3),
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Upgrade/override to a non-quarantined internal Nexus version, or request a Sonatype IQ Firewall unblock/waiver.'
    };
  }

  // 4. Adaptive Build Timeout Exhausted
  if (
    status === 'BUILD_TIMEOUT_EXHAUSTED' ||
    exitCode === 124 ||
    /timed?\s*out|stalled with no output|APP_TIMEOUT|exceeded hard ceiling/i.test(combined)
  ) {
    return {
      passed: false,
      status: status === 'BUILD_FAILED' ? 'BUILD_TIMEOUT_EXHAUSTED' : status,
      category: 'BUILD_TIMEOUT',
      headline: `Build timed out before completing (even after adaptive timeout expansion); distinct from a code compilation error.`,
      rootCauseDetails: uniqueConcise([buildDetail, ...extractTestFailureDetails(combined)], 2),
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Check the tail of the build log for a hung integration test or slow dependency download, and re-run on a dedicated CI runner.'
    };
  }

  // 5. Polyglot Runtime Version Mismatch (JDK / Node / Python / .NET / Go / Rust / Ruby / PHP)
  const rt = detectRuntimeMismatchFromBuildLog(combined);
  if (rt.mismatched) {
    const rtLabel = `${String(rt.runtimeKind || 'runtime').toUpperCase()} ${rt.requiredVersion || rt.requiredMajor || ''}`.trim();
    return {
      passed: false,
      status,
      category: 'RUNTIME_VERSION_MISMATCH',
      headline: `Build runtime mismatch: repository requires ${rtLabel} (${cleanLine(rt.matchedSignal, 110)}), which was unavailable or incompatible in this runner.`,
      rootCauseDetails: uniqueConcise([rt.matchedSignal, rt.recommendedAction], 2),
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: rt.recommendedAction || `Install/select ${rtLabel} in CI and re-run build & tests.`
    };
  }

  // 6. Sandbox External / Cluster Integration Test Blocked
  const extTest = detectSandboxExternalTestFailure({ output: logText, errorMessage: buildDetail, ecosystem });
  if (extTest.isSandboxExternalFailure || extTest.blockedByProtectedSecurityTest) {
    const testsStr = (extTest.failingTests || []).slice(0, 3).join(', ');
    return {
      passed: false,
      status,
      category: 'SANDBOX_EXTERNAL_CLUSTER_BLOCKED',
      headline: extTest.blockedByProtectedSecurityTest
        ? `External/cluster connectivity error hit a protected security/CVE test (${(extTest.protectedFailingTests || []).join(', ')}); refused to skip.`
        : `Integration/cluster tests failed due to restricted outbound/external connectivity in sandbox (${(extTest.signals || []).join(', ')}${testsStr ? ` in ${testsStr}` : ''}).`,
      rootCauseDetails: uniqueConcise([
        testsStr ? `Blocked test(s): ${testsStr}` : null,
        (extTest.signals || []).length > 0 ? `Signals: ${extTest.signals.join(', ')}` : null
      ], 3),
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Run integration/cluster tests inside CI with live downstream services or mock external endpoints.'
    };
  }

  // 7. Missing Toolchain / OOM / Disk Environment Failure
  if (/OutOfMemoryError|Java heap space|ENOSPC|No space left on device|EACCES|command not found|not recognized as an internal|ENOENT.*spawn/i.test(combined)) {
    const envLines = combined
      .split(/\r?\n/)
      .filter((l) => /OutOfMemoryError|Java heap space|ENOSPC|No space left|EACCES|command not found|not recognized|ENOENT/i.test(l));
    return {
      passed: false,
      status,
      category: 'ENV_OR_MISSING_TOOLCHAIN',
      headline: `Build failed due to runner environment or toolchain constraint (${cleanLine(envLines[0] || buildDetail, 130)}).`,
      rootCauseDetails: uniqueConcise(envLines, 3),
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Verify runner toolchain binaries, heap (`MAVEN_OPTS`/`NODE_OPTIONS`), and available disk space, then re-run.'
    };
  }

  // 8. Companion Version Skew / Linkage Errors
  const linkageErrors = extractLinkageErrors(combined);
  if (linkageErrors.length > 0) {
    return {
      passed: false,
      status,
      category: 'COMPANION_VERSION_SKEW_OR_LINKAGE',
      headline: `Runtime/classpath linkage mismatch after dependency bump (${linkageErrors[0]}).`,
      rootCauseDetails: linkageErrors,
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Align sibling/companion artifacts (e.g. matching Jackson/Netty/Spring BOM versions) and re-run tests.'
    };
  }

  // 9. Compilation / Retired API Break
  const compileErrors = extractCompileErrors(combined);
  if (compileErrors.length > 0 || /COMPILATION ERROR|cannot find symbol|error TS\d+/i.test(combined)) {
    const topErr = compileErrors[0] || cleanLine(buildDetail, 140) || 'Compilation error in application source';
    const basePrefix = baselineBuildPassed === false ? 'Pre-existing baseline compile failure: ' : 'Compilation failed after dependency update: ';
    return {
      passed: false,
      status,
      category: 'COMPILATION_OR_RETIRED_API_BREAK',
      headline: `${basePrefix}${topErr}`,
      rootCauseDetails: compileErrors.length > 0 ? compileErrors : uniqueConcise([buildDetail], 2),
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction:
        baselineBuildPassed === false
          ? 'Fix the pre-existing compilation issue on `main` first, then re-apply the patch.'
          : 'Update affected call sites for the changed/retired library API signature and re-run native build.'
    };
  }

  // 10. Dependency Resolution / Auth / Peer Conflict
  const depErrors = extractDependencyErrors(combined);
  if (depErrors.length > 0) {
    return {
      passed: false,
      status,
      category: 'DEPENDENCY_RESOLUTION_OR_PEER_CONFLICT',
      headline: `Dependency resolution failed: ${depErrors[0]}`,
      rootCauseDetails: depErrors,
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction: 'Verify internal Nexus credentials/mirror availability for the target version or resolve the peer dependency constraint.'
    };
  }

  // 11. Unit / Regression Test Failure
  const testFailures = extractTestFailureDetails(combined);
  if (testFailures.length > 0 || /Tests run:.*(?:Failures|Errors):\s*[1-9]|AssertionError|FAILED\s+/i.test(combined)) {
    const topTest = testFailures[0] || cleanLine(buildDetail, 140) || 'One or more regression tests failed';
    const prefix = baselineBuildPassed === false ? 'Pre-existing baseline test failure: ' : 'Test suite failed after dependency patch: ';
    return {
      passed: false,
      status,
      category: 'UNIT_OR_REGRESSION_TEST_FAILURE',
      headline: `${prefix}${topTest}`,
      rootCauseDetails: testFailures,
      baselineContext,
      recoveryAttempted: recoverySummary,
      recommendedNextAction:
        baselineBuildPassed === false
          ? 'Stabilize the pre-existing failing test on `main`, then re-verify this patch.'
          : 'Inspect the failing test assertion(s) in the tier build log to confirm whether behavioral drift occurred.'
    };
  }

  // 12. Fallback concise extraction from first meaningful error line
  const meaningfulLines = combined
    .split(/\r?\n/)
    .map((l) => cleanLine(l, 180))
    .filter((l) => l && !/^(?:\[TIER-|Build Command:|Exit Code:|--- |Status:|Findings in tier:)/i.test(l))
    .filter((l) => /(?:error|fail|exception|denied|refused|cannot|unable|missing|invalid|broken)/i.test(l));

  const fallbackMsg = meaningfulLines[0] || cleanLine(buildDetail, 160) || `Build exited with code ${exitCode ?? 1}`;
  const baselineNote =
    baselineBuildPassed === false ? 'Pre-existing baseline build failure: ' : 'Build failed: ';

  return {
    passed: false,
    status,
    category: baselineBuildPassed === false ? 'BASELINE_ALREADY_BROKEN' : 'BUILD_FAILED_OTHER',
    headline: `${baselineNote}${fallbackMsg}`,
    rootCauseDetails: uniqueConcise(meaningfulLines.length > 0 ? meaningfulLines : [buildDetail], 3),
    baselineContext,
    recoveryAttempted: recoverySummary,
    recommendedNextAction: 'Inspect the linked tier build log for the full stacktrace and resolve the root error before merging.'
  };
}
