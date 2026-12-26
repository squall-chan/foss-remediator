import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { detectAdapter } from './adapter-loader.mjs';
import { buildJuniorDeveloperGuide, computeArchitecturalImpact } from './architectural-narrative.mjs';
import { explainBuildOutcomeConcise } from './build-failure-explainer.mjs';
import { captureManifestSnapshot, runBestEffortBuildRecovery } from './build-failure-recovery.mjs';
import { buildCodeGraphSqlite, buildCodeGraphSqliteAsync, queryMethodParamContext, withCodeGraphReadOnly } from './code-graph-sqlite.mjs';
import { executeDeterministicCodemod, findDeterministicCodemodRecipe } from './codemod-executor.mjs';
import { groupByRepo, parseCiCsvFile, writePortfolioReport } from './csv-intake.mjs';
import { writeEvidenceBundle, writeHumanReviewReport } from './evidence-bundler.mjs';
import {
  analyzeMajorUpgradeImpact,
  generateNoFixProposal,
  synthesizeTrackEReplacementBlueprint
} from './impact-analyzer.mjs';
import { runSemanticReachabilityTriage } from './semantic-reachability.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { createRunNotifier } from './notifier.mjs';
import { emitWakeUpEvent, flushCoalescedHttpWakes } from './opencode-v1-wakeup.mjs';
import { classifyDeterministicHardBlockDiff, diffGoldenMaster } from './golden-master.mjs';
import { createOpenVexDocument, writeOpenVexFile } from './openvex.mjs';
import { openCyberLedger } from './ledger-store.mjs';
import { exportRepoEvidencePackage } from './repo-evidence-packager.mjs';
import { classifyRemediationTier, exportExecutivePortfolioExcel, sanitizeValidFindings } from './excel-exporter.mjs';
import {
  buildExecutiveDashboardDataFromPortfolio,
  exportExecutiveDashboardHtml
} from './executive-dashboard.mjs';
import { buildTieredPrPackagesForRepo } from './tiered-pr-packager.mjs';
import { evaluateCisaSsvcDecision } from './ssvc-prioritizer.mjs';
import { buildCycloneDx16WithCdxaAndVex, emitInTotoDsseAttestation } from './attestation-emitter.mjs';
import { acquireRepo, acquireRepoAsync, slugifyRepoUrl } from './repo-manager.mjs';
import { buildRepoMap, buildRepoMapAsync, createRepoScanContext, queryDependencySlice } from './repo-map.mjs';
import { execFileAsync, resolveAdaptiveBuildTimeoutMs } from './exec-async.mjs';
import { runSleepConsolidation } from '../core/intelligence/memory-consolidator.mjs';
import { runAutonomousRsiCycle } from '../core/intelligence/rsi-evolver.mjs';
import { buildMultiNexusBuildOverlay } from './build-accelerator.mjs';
import {
  buildAdaptiveSandboxTestExclusions,
  detectSandboxExternalTestFailure,
  verifyStop003AfterAdaptiveSkip
} from './sandbox-test-filter.mjs';
import {
  BoundedLruMap,
  buildPlaybookKey,
  computeAppCasKey,
  loadCasAppResult,
  loadMigrationPlaybook,
  saveCasAppResult,
  saveMigrationPlaybook,
  suggestZeroTokenCodemod,
  withSingleFlight
} from './perf-cache.mjs';
import {
  detectRuntimeMismatchFromBuildLog,
  discoverInstalledPolyglotRuntimes,
  planRuntimeMismatchCandidates,
  resolveInternalToolchainSetup,
  runtimeKindForEcosystem,
  selectBestMatchingRuntime
} from './runtime-resolver.mjs';
import { classifyTrack, compareVersions, evaluateEolHorizon, isConcreteVersion, loadCatalogData, normalizeScaInput, parseVersion } from './sca-normalizer.mjs';
import { computeMinFixVersions, enrichCsvRowsWithSonatypeIq } from './sonatype-iq.mjs';
import { createIqDiscoveryCoordinator } from './sonatype-iq-scanner.mjs';
import { loadIntelBundle } from './intel-prefetch.mjs';
import { loadSdlcContext } from './sdlc-context.mjs';
import { buildQuarantineRecoveryPlan, detectNexusQuarantine, SharedQuarantineRegistry } from './nexus-quarantine.mjs';
import { runDynamicRemediationLoop } from './dynamic-remediation-loop.mjs';
import { resolveContextAwarePaths } from './runtime-context.mjs';
import { lookupReliableCveFix, lookupReliableCveFixesBatch } from './advisory-lookup.mjs';
import {
  buildExternalPackageUrl,
  discoverInternalRegistryUrls,
  evaluateInternalMeetsAdvisoryMinimum,
  finalizeExternalFixWithAllNexusDoubleCheck,
  queryExternalPublicRegistryFix,
  queryNexusAvailableVersions,
  queryNexusAvailableVersionsBatch,
  reconcileFixWithNexus,
  resolveGoldenApprovedReplacement
} from './nexus-registry.mjs';
import { enhanceReachability, enhanceReachabilityAsync } from './native-reachability.mjs';
import {
  discoverUpgradedParentCandidate,
  evaluateChildSubsumption,
  evaluateParentCompatibilityBoundary,
  generateExternalParentPatchProposal,
  matchFindingToBomRole,
  resolveEffectivePomChain,
  resolveEffectivePomChainAsync,
  resolveOwningAncestorForDependency
} from './maven-bom-resolver.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  executeDagWithAdaptiveConcurrency,
  executeWaveWithAdaptiveConcurrency,
  slimAppResultForPortfolio,
  synthesizeUpstreamOutcome
} from './portfolio-scheduler.mjs';
import {
  PHASES,
  TRACKS,
  evictStateCache,
  getStateDir,
  initSession,
  loadState,
  normalizeRelPath,
  recordBaselineQuarantine,
  recordBuildVerification,
  registerCve,
  transitionPhase,
  withStateTransaction
} from './state-machine.mjs';
import { createPortfolioProgressTracker } from './progress-logger.mjs';
import { classifyFailureKind, mapWithConcurrency, OriginCircuitBreaker } from './resilience.mjs';
import {
  evaluateTestConfidence,
  extractExistingTestExemplar,
  generateTestPlan,
  runAgenticTestSynthesis
} from './test-generator.mjs';
import {
  getPreRemediationContext,
  lookupBuildRepairHint,
  persistReachabilitySubgraph,
  recordVerifiedLearning,
  seedSchedulerFromGraph
} from '../core/intelligence/graph-advisor.mjs';

export const CRITICALITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];

const CLEARED_PHASES = new Set([PHASES.VERIFIED, PHASES.EVIDENCE_READY]);

function normalizeSeverity(sev) {
  const s = String(sev || '').trim().toUpperCase();
  if (s === 'CRITICAL' || s === 'CRIT') return 'CRITICAL';
  if (s === 'HIGH') return 'HIGH';
  if (s === 'MEDIUM' || s === 'MODERATE' || s === 'MED') return 'MEDIUM';
  if (s === 'LOW' || s === 'INFO') return 'LOW';
  return 'UNKNOWN';
}

function toRelPosix(fromDir, targetPath) {
  if (!targetPath) return '';
  return path.relative(fromDir, targetPath).replace(/\\/g, '/');
}

function emptyCriticalityMap() {
  return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
}

function deriveAppName(repoUrl, rows = []) {
  const explicit = rows.find((r) => r.appName)?.appName;
  if (explicit) return explicit;
  const cleaned = String(repoUrl || 'unknown-app').replace(/\.git$/i, '').replace(/\/+$/, '');
  const parts = cleaned.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || slugifyRepoUrl(repoUrl);
}

function buildPurl(ecosystem, packageKey, version) {
  const pkg = String(packageKey || 'unknown');
  const ver = version ? `@${version}` : '';
  if (ecosystem === 'java-maven' || ecosystem === 'java-gradle') {
    const [group, artifact] = pkg.includes(':') ? pkg.split(':') : ['unknown', pkg];
    return `pkg:maven/${group}/${artifact}${ver}`;
  }
  if (ecosystem === 'node-npm') return `pkg:npm/${pkg}${ver}`;
  if (ecosystem === 'python-pip') return `pkg:pypi/${pkg}${ver}`;
  if (ecosystem === 'go-mod') return `pkg:golang/${pkg}${ver}`;
  if (ecosystem === 'rust-cargo') return `pkg:cargo/${pkg}${ver}`;
  if (ecosystem === 'dotnet-nuget') return `pkg:nuget/${pkg}${ver}`;
  if (ecosystem === 'ruby-bundler') return `pkg:gem/${pkg}${ver}`;
  if (ecosystem === 'php-composer') return `pkg:composer/${pkg}${ver}`;
  return `pkg:generic/${pkg}${ver}`;
}

/**
 * Lane 3 (`CPU_BUILD_PATCH`) core application remediation worker:
 * - Stage A (`Promise.all`): overlaps baseline native build probe with Sonatype IQ / Advisory / Multi-Nexus triage
 * - Stage B (`mapWithConcurrency: 16`): parallelizes 5-layer reachability & Nexus reconciliation across CVEs
 * - Pass 1 (Parent BOMs) -> Pass 2 (Quick-Win manifest patches) with 0 repeated inventory() calls inside the loop
 * - Single batched post-patch inventory() + single post-remediation native build (`POST_REMEDIATION_BUILD`)
 *
 * Returns a lightweight `coreResult` + `_postScanContext` so the 5-Lane Pipelined DAG Scheduler can
 * IMMEDIATELY release the heavy CPU/RAM build slot and unblock downstream DAG consumers while Lane 4
 * (`finalizeAppPostRemediationPhase`) runs post-remediation scans, Track D/E deep-dives, and reports in parallel!
 */
export async function runAppBuildAndPatchPhase({
  repoUrl,
  appName,
  repoDir,
  branch,
  rows,
  minEolMonths = 3,
  referenceDate = new Date().toISOString().slice(0, 10),
  applyQuickWins = true,
  skipBuildExec = true,
  iqReportMap = {},
  iqBaseUrl = process.env.SONATYPE_IQ_URL || null,
  iqBaseDir = process.cwd(),
  iqFetchImpl = undefined,
  confluenceMap = {},
  confluenceFetchImpl = undefined,
  advisoryMap = {},
  allowLiveAdvisory = false,
  advisoryFetchImpl = undefined,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  pomMap = null,
  m2RepoDir = undefined,
  parentOnlyStrict = false,
  sharedAdvisoryCache = null,
  sharedNexusCache = null,
  sharedExternalCache = null,
  sharedIqCache = null,
  sharedConfluenceCache = null,
  sharedParentDiscoveryCache = null,
  userToolchainInstructions = null,
  cliToolchain = null,
  installedJdks = null,
  installedRuntimesByKind = null,
  maxAdaptiveTimeoutRetries = 2,
  quarantineRegistry = null,
  networkCircuitBreaker = null,
  enforceCooldown = true,
  enableNativeReachability = false,
  preferMinorOverVex = false,
  runtimeTrace = null,
  externalReachabilityByCve = {},
  verifyBuild = true,
  buildTimeoutMs = null,
  allowAutoCodemod = false,
  enableBuildRecovery = true,
  enableDynamicOodaLoop = false,
  architectCallback = null,
  remediatorCallback = null,
  buildRecoveryReasoner = null,
  maxRecoveryHypotheses = 3,
  maxBisectRounds = undefined,
  maxBisectDurationMs = undefined,
  testSynthesizer = null,
  reachabilityReasoner = null,
  trackEBlueprintReasoner = null,
  baselineProbe = null,
  postBuildProbe = null,
  postRemediationScanFn = null,
  postScanIq = false,
  iqCoordinator = null,
  iqScanExecutor = null,
  upstreamOutcomes = {},
  waveIndex = 0,
  hasDownstreamDependents = false,
  onEarlyUpstreamOutcome = null,
  preDetectedAdapter = null,
  activeWorkers = 1,
  localRepoPrefix = null,
  offline = false,
  intelDir = null,
  kevFile = null,
  advisoryCacheDir = null,
  nexusCacheDir = null,
  playbookDir = null,
  iqUnreachableOrigins = null,
  iqTimeoutMs = undefined,
  signal = null,
  progress = null,
  ledger = null,
  runId = null,
  applicationId = null,
  orgUnit = null,
  tier = 2,
  commitSha = null,
  workspaceOutputRoot = null,
  emitTieredPrPackages = false,
  compressTieredPackages = true,
  removeOriginalAfterCompress = true,
  tier1Tests = null,
  tier2Tests = null,
  tier3Tests = null,
  tier2Files = null,
  tier3Files = null,
  tier2BuildProbe = null,
  tier3BuildProbe = null,
  trackDRemediatorCallback = null,
  tier2TestSynthesizerCallback = null,
  tier3TestSynthesizerCallback = null
}) {
  const startedAt = Date.now();
  progress?.appStage({ appName, stage: 'INDEX_MAP', detail: 'Detecting adapter & indexing repo-map' });
  const det = preDetectedAdapter || (await detectAdapter(repoDir));
  const repoMap = await buildRepoMapAsync(repoDir, { ecosystem: det.ecosystem, profile: det.profile });
  const scanContext = createRepoScanContext(repoDir, repoMap);
  const preloadedEolCatalog = loadCatalogData(getStateDir(repoDir)).eolLifecycle;
  const inv = await det.adapter.inventory(repoDir, { skipMavenExec: skipBuildExec });
  const repoDnaProfile =
    ledger?.memory?.getRepoProfile
      ? (() => {
          try {
            return ledger.memory.getRepoProfile(applicationId || appName);
          } catch {
            return null;
          }
        })()
      : null;
  const adaptiveBaseTimeoutMs = resolveAdaptiveBuildTimeoutMs({
    ecosystem: det.ecosystem,
    phase: 'build',
    requestedTimeoutMs: buildTimeoutMs,
    moduleCount: (inv?.bomGraph?.modules?.length || 0) + 1,
    repoFileCount: repoMap?.summary?.totalFiles || 0,
    repoProfile: repoDnaProfile
  }).timeoutMs;
  const effectiveBuildTimeoutMs = buildTimeoutMs ?? adaptiveBaseTimeoutMs;
  let activeRuntimeEnv = {};
  let activeExtraMavenArgs = [];
  let activeExtraGradleArgs = [];
  let activeExtraDotnetArgs = [];
  let resolvedToolchainSetup = resolveInternalToolchainSetup({
    repoDir,
    ecosystem: det.ecosystem,
    userInstructions: userToolchainInstructions,
    cliToolchain,
    bomGraph: inv.bomGraph || null,
    installedJdks,
    installedRuntimesByKind
  });
  activeRuntimeEnv = { ...(resolvedToolchainSetup.scopedEnv || {}) };
  activeExtraMavenArgs = [...(resolvedToolchainSetup.extraMavenArgs || [])];

  const applyMultiNexusOverlayToActiveBuild = (overlay) => {
    if (!overlay?.applied) return;
    activeRuntimeEnv = { ...activeRuntimeEnv, ...(overlay.extraEnv || {}) };
    if (overlay.mergedUserSettings && overlay.ephemeralConfigPath) {
      // Replace prior `-s <old>` / `--settings <old>` with the merged multi-Nexus settings file
      const cleaned = [];
      for (let i = 0; i < activeExtraMavenArgs.length; i++) {
        const a = String(activeExtraMavenArgs[i] || '');
        if (a === '-s' || a === '--settings') {
          i += 1;
          continue;
        }
        if (a.startsWith('--settings=')) continue;
        cleaned.push(activeExtraMavenArgs[i]);
      }
      activeExtraMavenArgs = cleaned;
    }
    for (const flag of overlay.extraMavenArgs || []) {
      if (!activeExtraMavenArgs.includes(flag)) activeExtraMavenArgs.push(flag);
    }
    for (const flag of overlay.extraGradleArgs || []) {
      if (!activeExtraGradleArgs.includes(flag)) activeExtraGradleArgs.push(flag);
    }
    for (const flag of overlay.extraDotnetArgs || []) {
      if (!activeExtraDotnetArgs.includes(flag)) activeExtraDotnetArgs.push(flag);
    }
  };

  // Pre-baseline Multi-Nexus Overlay (never treat a single Nexus source as the whole picture during setup/installs!)
  const preBaselineInternalNexusUrls = offline
    ? []
    : discoverInternalRegistryUrls({
        repoDir,
        toolchainSetup: resolvedToolchainSetup,
        nexusUrl,
        nexusUrls,
        m2SettingsPath: resolvedToolchainSetup?.mavenSettingsPath || process.env.FOSS_M2_SETTINGS_XML || null
      });
  if (!offline && preBaselineInternalNexusUrls.length > 0) {
    applyMultiNexusOverlayToActiveBuild(
      buildMultiNexusBuildOverlay({
        ecosystem: det.ecosystem,
        repoDir,
        internalNexusUrls: preBaselineInternalNexusUrls,
        userMavenSettingsPath: resolvedToolchainSetup?.mavenSettingsPath || null,
        existingMavenArgs: activeExtraMavenArgs,
        stateDir: getStateDir(repoDir)
      })
    );
  }

  // Level-2 RSI Repo DNA Pass-1 Replay (strictly BELOW Tier-1 USER_INSTRUCTION precedence!):
  // Replay previously verified learnedRuntime, GR-003-safe build flags, and STOP-003-verified
  // sandbox external-test filter directly on Pass 1 to skip predictable failed Pass-1 builds!
  let replayedLearnedRuntime = null;
  let replayedSandboxTestFilter = null;
  let replayedSandboxExclusions = null;
  let discoveredWinningRuntime = null;
  let discoveredWinningSandboxFilter = null;
  const runtimeSwitchHistory = [];

  const applyRepoDnaBuildOverrides = () => {
    replayedLearnedRuntime = null;
    if (resolvedToolchainSetup?.runtime?.precedenceSource !== 'USER_INSTRUCTION') {
      try {
        const activeKind = runtimeKindForEcosystem(det.ecosystem);
        let targetRt = repoDnaProfile?.learnedRuntime || null;
        let targetSource = 'REPO_DNA';
        // Cross-repo RSI Shoot-Straight Runtime Recall: when a repo has no Repo DNA and no explicit REPO_CONFIG pin,
        // recall proven JDK 17/21 or Node 16/18/20/22 runtime from sibling parent-BOM/org trajectories & L3 RSI overlays!
        if (
          !targetRt &&
          activeKind !== 'generic' &&
          resolvedToolchainSetup?.runtime?.precedenceSource !== 'REPO_CONFIG' &&
          typeof ledger?.memory?.recallToolchainRuntimePrior === 'function'
        ) {
          const availForRecall =
            installedRuntimesByKind?.[activeKind] ||
            (activeKind === 'jdk' ? installedJdks : null) ||
            discoverInstalledPolyglotRuntimes({ runtimeKind: activeKind });
          const prior = ledger.memory.recallToolchainRuntimePrior({
            ecosystem: det.ecosystem,
            runtimeKind: activeKind,
            parentBomFamily: inv?.bomGraph?.parent?.packageKey || null,
            orgUnit: orgUnit || 'default-org',
            applicationId: applicationId || appName,
            installedVersions: (availForRecall || []).map((r) => String(r.version ?? r.major)).filter(Boolean)
          });
          if (prior?.recommendedVersion) {
            targetRt = { runtimeKind: activeKind, version: prior.recommendedVersion };
            targetSource = prior.source || 'RSI_TOOLCHAIN_PRIOR';
          }
        }
        if (targetRt?.runtimeKind && targetRt?.version) {
          const availRts =
            installedRuntimesByKind?.[targetRt.runtimeKind] ||
            (targetRt.runtimeKind === 'jdk' ? installedJdks : null) ||
            discoverInstalledPolyglotRuntimes({ runtimeKind: targetRt.runtimeKind });
          const rtSel = selectBestMatchingRuntime({
            runtimeKind: targetRt.runtimeKind,
            requiredVersion: targetRt.version,
            installedRuntimes: availRts
          });
          if (rtSel.matched && rtSel.selectedRuntime) {
            activeRuntimeEnv = { ...activeRuntimeEnv, ...rtSel.scopedEnv };
            replayedLearnedRuntime = {
              runtimeKind: targetRt.runtimeKind,
              version: rtSel.selectedRuntime.version || targetRt.version,
              home: rtSel.selectedRuntime.home || null,
              source: targetSource
            };
          }
        }
      } catch {
        // non-fatal fallback to standard toolchain selection
      }
    }

    if (det.ecosystem === 'java-maven' && Array.isArray(repoDnaProfile?.preferredBuildFlags)) {
      const hasUserSettingsFlag = activeExtraMavenArgs.some(
        (a) => a === '-s' || a === '--settings' || String(a).startsWith('-s')
      );
      for (const flag of repoDnaProfile.preferredBuildFlags) {
        if (hasUserSettingsFlag && (flag === '-s' || flag === '--settings' || String(flag).startsWith('-s'))) continue;
        if (!activeExtraMavenArgs.includes(flag)) {
          activeExtraMavenArgs.push(flag);
        }
      }
    }
  };
  applyRepoDnaBuildOverrides();

  /**
   * Intelligent Trajectory-Guided Multi-Candidate Runtime Mismatch Recovery (0 LLM tokens, part of RSI):
   * Never gives up after a single JDK 17/21 or Node 16/18/20/22 toolchain mismatch!
   * Iterates across RSI-ranked non-repeating installed runtimes, records failed AND winning trajectories
   * into SQLite (`memory_trajectories`, `memory_bandit_stats`, `negative_repair_memory`, Repo DNA)
   * so future builds & sibling repos shoot straight to the right runtime automatically.
   */
  const attemptAdaptiveRuntimeRecovery = async ({ failedRes, probeFn, stageLabel = 'POST_BUILD', maxSwitches = 3 } = {}) => {
    if (!failedRes || typeof probeFn !== 'function') {
      return { recovered: false, res: failedRes, switchedRuntime: null, attemptedVersions: [] };
    }
    const initialMismatch = detectRuntimeMismatchFromBuildLog(`${failedRes?.error || ''}\n${failedRes?.output || ''}`);
    if (!initialMismatch.mismatched || !initialMismatch.runtimeKind) {
      return { recovered: false, res: failedRes, switchedRuntime: null, attemptedVersions: [] };
    }
    const rtKind = initialMismatch.runtimeKind;
    const availRts =
      installedRuntimesByKind?.[rtKind] ||
      (rtKind === 'jdk' ? installedJdks : null) ||
      discoverInstalledPolyglotRuntimes({ runtimeKind: rtKind });
    const initialVersion =
      replayedLearnedRuntime?.runtimeKind === rtKind
        ? replayedLearnedRuntime.version
        : resolvedToolchainSetup?.runtime?.selectedRuntime?.version ||
          (initialMismatch.detectedCurrentMajor != null ? String(initialMismatch.detectedCurrentMajor) : null);

    const failedVersions = [];
    if (initialVersion) failedVersions.push(String(initialVersion));

    const parentBomKey = inv?.bomGraph?.parent?.packageKey || null;
    const learnedPrior =
      typeof ledger?.memory?.recallToolchainRuntimePrior === 'function'
        ? ledger.memory.recallToolchainRuntimePrior({
            ecosystem: det.ecosystem,
            runtimeKind: rtKind,
            parentBomFamily: parentBomKey,
            mismatchSignature: initialMismatch.mismatchSignature,
            orgUnit: orgUnit || 'default-org',
            applicationId: applicationId || appName,
            installedVersions: (availRts || []).map((r) => String(r.version ?? r.major)).filter(Boolean)
          })
        : null;

    const triedSet = new Set(failedVersions.map((v) => String(v)));
    let curRes = failedRes;
    let curMismatch = initialMismatch;
    let winningCandidate = null;
    const attemptedVersions = [];

    for (let attempt = 0; attempt < Math.max(1, Number(maxSwitches) || 3); attempt++) {
      const candidates = planRuntimeMismatchCandidates({
        runtimeKind: rtKind,
        mismatch: curMismatch,
        installedRuntimes: availRts,
        currentVersion: initialVersion,
        learnedPrior,
        avoidVersions: Array.from(triedSet),
        maxCandidates: 1
      });
      const cand = candidates[0];
      if (!cand || !cand.selectedRuntime) break;
      const candVer = String(cand.version);
      triedSet.add(candVer);
      attemptedVersions.push(candVer);
      const nextEnv = { ...activeRuntimeEnv, ...cand.scopedEnv };
      progress?.appStage({
        appName,
        stage: 'RUNTIME_SWITCH',
        detail: `${stageLabel}: switching scoped ${rtKind} runtime -> ${candVer} (${cand.source})`
      });
      const retryStart = Date.now();
      const retryRes = await probeFn(nextEnv, cand);
      const switchRecord = {
        stage: stageLabel,
        runtimeKind: rtKind,
        fromVersion: initialVersion,
        toVersion: candVer,
        home: cand.selectedRuntime.home || null,
        source: cand.source,
        mismatchSignature: curMismatch.mismatchSignature,
        passed: Boolean(retryRes?.passed),
        durationMs: retryRes?.durationMs ?? Date.now() - retryStart
      };
      runtimeSwitchHistory.push(switchRecord);
      curRes = retryRes || curRes;

      if (retryRes?.passed) {
        activeRuntimeEnv = nextEnv;
        discoveredWinningRuntime = { runtimeKind: rtKind, version: candVer };
        winningCandidate = cand;
        if (typeof ledger?.memory?.recordToolchainMismatchTrajectory === 'function') {
          try {
            ledger.memory.recordToolchainMismatchTrajectory({
              runId,
              snapshotDate: referenceDate,
              applicationId: applicationId || appName,
              orgUnit: orgUnit || 'default-org',
              ecosystem: det.ecosystem,
              runtimeKind: rtKind,
              parentBomFamily: parentBomKey,
              mismatchSignature: initialMismatch.mismatchSignature,
              failedVersions,
              winningVersion: candVer,
              recovered: true,
              durationMs: switchRecord.durationMs,
              detail: `${stageLabel}: switched ${rtKind} -> ${candVer} (${cand.source}) after "${initialMismatch.matchedSignal}"`
            });
          } catch {
            // non-fatal trajectory write
          }
        }
        return { recovered: true, res: retryRes, switchedRuntime: cand, attemptedVersions };
      }

      failedVersions.push(candVer);
      const nextMismatch = detectRuntimeMismatchFromBuildLog(`${retryRes?.error || ''}\n${retryRes?.output || ''}`);
      if (!nextMismatch.mismatched) {
        // Build progressed past the toolchain mismatch to a different non-toolchain error — keep this runtime env and stop switching
        activeRuntimeEnv = nextEnv;
        break;
      }
      curMismatch = nextMismatch;
    }

    if (typeof ledger?.memory?.recordToolchainMismatchTrajectory === 'function') {
      try {
        ledger.memory.recordToolchainMismatchTrajectory({
          runId,
          snapshotDate: referenceDate,
          applicationId: applicationId || appName,
          orgUnit: orgUnit || 'default-org',
          ecosystem: det.ecosystem,
          runtimeKind: rtKind,
          parentBomFamily: parentBomKey,
          mismatchSignature: initialMismatch.mismatchSignature,
          failedVersions,
          winningVersion: null,
          recovered: false,
          detail: `${stageLabel}: toolchain mismatch "${initialMismatch.matchedSignal}" persisted after trying [${failedVersions.join(', ')}]`
        });
      } catch {
        // non-fatal trajectory write
      }
    }
    return { recovered: false, res: curRes, switchedRuntime: winningCandidate, attemptedVersions };
  };

  if (repoDnaProfile?.learnedSandboxTestFilter?.stop003Verified === true) {
    try {
      let nodeTestScript = '';
      if (det.ecosystem === 'node-npm' && repoDir) {
        try {
          const pkgJson = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
          nodeTestScript = String(pkgJson?.scripts?.test || '');
        } catch {
          // ignore
        }
      }
      replayedSandboxExclusions = buildAdaptiveSandboxTestExclusions({
        ecosystem: det.ecosystem,
        skippableExternalTests: repoDnaProfile.learnedSandboxTestFilter.skippableExternalTests || [],
        testScript: nodeTestScript
      });
      replayedSandboxTestFilter = repoDnaProfile.learnedSandboxTestFilter;
    } catch {
      replayedSandboxExclusions = null;
      replayedSandboxTestFilter = null;
    }
  }

  // Principle: NEVER rely on static verification alone — default verifyBuild=true attempts real native build & tests
  const effectiveBaselineProbe =
    baselineProbe ||
    (verifyBuild
      ? async (probeArgs = {}) => {
          const t0 = Date.now();
          try {
            const c = await det.adapter.characterize(repoDir, {
              signal: probeArgs.signal || signal,
              timeoutMs: probeArgs.timeoutMs ?? effectiveBuildTimeoutMs,
              activeWorkers,
              localRepoPrefix,
              runtimeEnv: probeArgs.runtimeEnv ?? activeRuntimeEnv,
              extraMavenArgs: probeArgs.extraMavenArgs ?? activeExtraMavenArgs,
              extraGradleArgs: probeArgs.extraGradleArgs ?? activeExtraGradleArgs,
              extraDotnetArgs: probeArgs.extraDotnetArgs ?? activeExtraDotnetArgs
            });
            return {
              passed: Boolean(c?.passed),
              blueprint: Boolean(c?.blueprint),
              realBuildExecuted: c?.realBuildExecuted !== false && !c?.blueprint,
              timedOut: Boolean(c?.timedOut),
              exitCode: c?.exitCode ?? (c?.passed ? 0 : 1),
              durationMs: Date.now() - t0,
              logPath: c?.logPath || c?.digest?.logPath || null,
              output:
                typeof c?.digest === 'string'
                  ? c.digest
                  : c?.digest?.compact || c?.message || ''
            };
          } catch (err) {
            return { passed: false, exitCode: 1, durationMs: Date.now() - t0, error: err.message, output: '' };
          }
        }
      : null);

  const effectivePostBuildProbe =
    postBuildProbe ||
    (verifyBuild
      ? async (probeArgs = {}) => {
          const t0 = Date.now();
          const isTrial = Boolean(probeArgs?.recoveryMeta?.trial);
          const skipQualityPlugins = Boolean(probeArgs?.recoveryMeta?.skipQualityPlugins || isTrial);
          const mergedMavenArgs = [
            ...(Array.isArray(activeExtraMavenArgs) ? activeExtraMavenArgs : []),
            ...(Array.isArray(probeArgs.extraMavenArgs) ? probeArgs.extraMavenArgs : []),
            ...(Array.isArray(probeArgs?.recoveryMeta?.extraMavenArgs) ? probeArgs.recoveryMeta.extraMavenArgs : [])
          ];
          const effectiveExtraTestArgs = probeArgs.extraTestArgs ?? probeArgs?.recoveryMeta?.extraTestArgs ?? null;
          try {
            const v = await det.adapter.verify(repoDir, {
              verifyExploits: !isTrial,
              incremental: isTrial,
              offline: Boolean(probeArgs.offline ?? probeArgs?.recoveryMeta?.offline ?? offline),
              skipQualityPlugins,
              installPomOverlay: !isTrial && Boolean(hasDownstreamDependents),
              activeWorkers,
              localRepoPrefix,
              runtimeEnv: probeArgs.runtimeEnv ?? probeArgs?.recoveryMeta?.runtimeEnv ?? activeRuntimeEnv,
              extraMavenArgs: mergedMavenArgs.length > 0 ? Array.from(new Set(mergedMavenArgs)) : null,
              extraGradleArgs: activeExtraGradleArgs.length > 0 ? [...activeExtraGradleArgs] : null,
              extraDotnetArgs: activeExtraDotnetArgs.length > 0 ? [...activeExtraDotnetArgs] : null,
              extraTestArgs: effectiveExtraTestArgs,
              timeoutMs: probeArgs.timeoutMs ?? probeArgs?.recoveryMeta?.timeoutMs ?? effectiveBuildTimeoutMs,
              signal: probeArgs.signal || signal
            });
            const passed = Boolean(v?.compiled !== false && v?.testsPassed);
            return {
              passed,
              compiled: v?.compiled !== false,
              testsPassed: Boolean(v?.testsPassed),
              testsExecuted: v?.testsExecuted ?? null,
              noTestsFound: Boolean(v?.noTestsFound),
              timedOut: Boolean(v?.timedOut),
              exitCode: v?.exitCode ?? (passed ? 0 : 1),
              durationMs: Date.now() - t0,
              logPath: v?.logPath || v?.digest?.logPath || null,
              buildLogPath: v?.buildLogPath || null,
              output:
                typeof v?.digest === 'string'
                  ? v.digest
                  : v?.digest?.compact || (passed ? 'Native build & regression tests passed' : 'Native build/verification tests failed')
            };
          } catch (err) {
            return { passed: false, exitCode: 1, durationMs: Date.now() - t0, error: err.message, output: '' };
          }
        }
      : null);

  if (!loadState(repoDir)) {
    initSession(repoDir, {
      ecosystem: det.ecosystem,
      repoUrl,
      branch,
      policy: { minEolMonths }
    });
  }

  const existingTestFiles = (repoMap.files || [])
    .filter((f) => String(f.role || '').toLowerCase() === 'test')
    .map((f) => f.path);

  // ============================================================================
  // CONCURRENT STAGE A (`Promise.all`):
  // Overlap CPU-bound Baseline Build Probe with Network-bound SDLC / Sonatype IQ /
  // External Advisory / Multi-Nexus Triage (100% independent — hides intel I/O behind baseline build!)
  // ============================================================================
  const stageAStartedAt = Date.now();
  const advisoryCache = sharedAdvisoryCache || new Map();
  const nexusCache = sharedNexusCache || new Map();
  const externalCache = sharedExternalCache || new Map();

  const runBaselineStage = async () => {
    let detectedQuarantine = null;
    let baselineBuildFailed = false;
    let baselineBuildPassed = null;
    let baselineBlueprintOnly = false;
    let baselineBuildDetail = null;
    let baselineLogPath = null;
    const t0 = Date.now();
    if (typeof effectiveBaselineProbe === 'function') {
      progress?.appStage({ appName, stage: 'BASELINE_BUILD', detail: `${det.ecosystem} baseline check` });
      try {
        let probeRes = await effectiveBaselineProbe({ repoUrl, appName, repoDir, ecosystem: det.ecosystem, runtimeEnv: activeRuntimeEnv, signal });
        if (probeRes && !probeRes.passed) {
          const baseRtRec = await attemptAdaptiveRuntimeRecovery({
            failedRes: probeRes,
            stageLabel: 'BASELINE_BUILD',
            probeFn: (nextEnv) =>
              effectiveBaselineProbe({ repoUrl, appName, repoDir, ecosystem: det.ecosystem, runtimeEnv: nextEnv, signal })
          });
          if (baseRtRec.res) probeRes = baseRtRec.res;
        }
        baselineLogPath = probeRes?.logPath || null;
        baselineBlueprintOnly = Boolean(probeRes?.blueprint && probeRes?.realBuildExecuted === false);
        if (probeRes && !probeRes.passed) {
          baselineBuildFailed = true;
          baselineBuildPassed = false;
          baselineBuildDetail = String(probeRes.error || probeRes.output || 'Baseline build failed').slice(0, 300);
          const q = detectNexusQuarantine({
            output: probeRes.output || '',
            errorMessage: probeRes.error || '',
            ecosystem: det.ecosystem
          });
          if (q.quarantined) {
            detectedQuarantine = q;
            quarantineRegistry?.recordFromBuildLog?.({
              ecosystem: det.ecosystem,
              output: probeRes.output || '',
              errorMessage: probeRes.error || ''
            });
          }
        } else if (probeRes?.passed) {
          baselineBuildPassed = true;
        }
      } catch (err) {
        baselineBuildFailed = true;
        baselineBuildPassed = false;
        baselineBuildDetail = err.message;
      }
    }
    return {
      detectedQuarantine,
      baselineBuildFailed,
      baselineBuildPassed,
      baselineBlueprintOnly,
      baselineBuildDetail,
      baselineLogPath,
      durationMs: Date.now() - t0
    };
  };

  const runIntelAndNexusStage = async () => {
    const t0 = Date.now();
    progress?.appStage({ appName, stage: 'INTEL_TRIAGE', detail: `${rows.length} CVE(s)` });

    const [sdlcContext, iqEnriched, effectiveParentModel] = await Promise.all([
      loadSdlcContext(repoDir, {
        confluenceMap,
        circuitBreaker: networkCircuitBreaker,
        cache: sharedConfluenceCache,
        signal,
        ...(confluenceFetchImpl ? { fetchImpl: confluenceFetchImpl, fetchConfluence: true } : {})
      }),
      enrichCsvRowsWithSonatypeIq(rows, {
        iqReportMap,
        iqBaseUrl,
        intelDir,
        baseDir: iqBaseDir,
        offline,
        unreachableOrigins: iqUnreachableOrigins,
        cache: sharedIqCache,
        signal,
        ...(iqTimeoutMs != null ? { timeoutMs: iqTimeoutMs } : {}),
        ...(iqFetchImpl ? { fetchImpl: iqFetchImpl } : {})
      }),
      det.ecosystem === 'java-maven' && inv.bomGraph?.parent
        ? resolveEffectivePomChainAsync(inv.bomGraph, {
            repoDir,
            nexusUrl: offline ? null : nexusUrl,
            nexusUrls: offline ? null : preBaselineInternalNexusUrls.length > 0 ? preBaselineInternalNexusUrls : nexusUrls,
            pomMap,
            m2RepoDir,
            diskCacheDir: nexusCacheDir,
            fetchImpl: nexusFetchImpl,
            signal
          }).catch(() => null)
        : Promise.resolve(null)
    ]);

    let effectiveRows = iqEnriched.rows;
    // Principle #2: In CSV/portfolio mode, if Sonatype IQ REST failed/unreachable and a live CLM/CLI
    // coordinator + internal IQ server URL exist (and not offline), attempt live clm-maven-plugin:evaluate
    // build fallback BEFORE failing over to external OSV/NVD!
    const fallbackIqServerUrl = iqBaseUrl || sdlcContext?.iqServerUrl || null;
    if (
      !offline &&
      !skipBuildExec &&
      Boolean(iqEnriched.iqSummary?.fallbackActive) &&
      iqCoordinator &&
      fallbackIqServerUrl &&
      typeof iqCoordinator.discoverForApplication === 'function'
    ) {
      try {
        const clmFallback = await iqCoordinator.discoverForApplication({
          repoDir,
          applicationId: applicationId || appName,
          ecosystem: det.ecosystem,
          iqServerUrl: fallbackIqServerUrl,
          preferRestDiscovery: false,
          signal
        });
        const clmRows = Array.isArray(clmFallback?.discoveredRows)
          ? clmFallback.discoveredRows
          : Array.isArray(clmFallback?.rows)
            ? clmFallback.rows
            : [];
        if (clmRows.length > 0) {
          const clmByKey = new Map(
            clmRows.map((r) => [`${String(r.cveId || '').toUpperCase()}::${String(r.packageKey || '').toLowerCase()}`, r])
          );
          const clmByCve = new Map(clmRows.map((r) => [String(r.cveId || '').toUpperCase(), r]));
          effectiveRows = effectiveRows.map((row) => {
            const k = `${String(row.cveId || '').toUpperCase()}::${String(row.packageKey || '').toLowerCase()}`;
            const hit = clmByKey.get(k) || clmByCve.get(String(row.cveId || '').toUpperCase());
            if (!hit) return row;
            return {
              ...row,
              sonatypeIqReport: hit.sonatypeIqReport || row.sonatypeIqReport,
              fixedVersions: Array.from(new Set([...(row.fixedVersions || []), ...(hit.fixedVersions || [])])),
              iqSuggestedVersionChange: hit.iqSuggestedVersionChange || row.iqSuggestedVersionChange,
              iqMinFixVersion: hit.iqMinFixVersion || row.iqMinFixVersion,
              iqMinSameMajorFixVersion: hit.iqMinSameMajorFixVersion || row.iqMinSameMajorFixVersion,
              iqAdvisory: hit.iqAdvisory || row.iqAdvisory,
              iqDetail: hit.iqDetail || row.iqDetail,
              recommendedVersions: hit.recommendedVersions || row.recommendedVersions
            };
          });
          if (iqEnriched.iqSummary) {
            iqEnriched.iqSummary.fallbackActive = false;
            iqEnriched.iqSummary.clmBuildFallbackUsed = true;
          }
        }
      } catch {
        // Non-fatal: continue to external failover if CLM build fallback fails
      }
    }
    // Auto-failover: if Sonatype IQ is unreachable / timed out (>10s) and strict --offline is NOT forced,
    // automatically search external reliable intel sources (OSV.dev, NVD, CISA KEV, FIRST EPSS)!
    const autoExternalFallback = !offline && Boolean(iqEnriched.iqSummary?.fallbackActive);
    const effectiveAllowLiveAdvisory = offline ? false : Boolean(allowLiveAdvisory || autoExternalFallback);

    const findings = normalizeScaInput(effectiveRows, {
      format: 'csv',
      repoInventory: inv,
      overlayDir: getStateDir(repoDir)
    });

    // Backfill parent-managed Maven versions (e.g. `installedVersion: 'managed'`) from resolved N-level
    // effective parent POM BEFORE Nexus reconciliation & Track classification so same-major minor fixes
    // are NEVER misclassified as Tier 2 Major jumps (where parseVersion('managed').major === 0)!
    const managedVersionsLower = new Map();
    for (const [k, v] of Object.entries(effectiveParentModel?.effectiveManagedVersions || {})) {
      if (isConcreteVersion(v)) managedVersionsLower.set(String(k).toLowerCase(), String(v).trim());
    }
    for (const finding of findings) {
      if (!isConcreteVersion(finding.installedVersion) && finding.packageKey) {
        const resolvedFromParent = managedVersionsLower.get(String(finding.packageKey).toLowerCase()) || null;
        if (resolvedFromParent) {
          finding.installedVersion = resolvedFromParent;
        }
      }
    }

    // Composite (cveId::packageKey) lookup prevents row collision when multiple components share one CVE ID!
    const rowByCve = new Map();
    const rowByCvePkg = new Map();
    for (const r of effectiveRows) {
      if (!rowByCve.has(r.cveId)) rowByCve.set(r.cveId, r);
      if (r.packageKey) {
        rowByCvePkg.set(`${r.cveId}::${String(r.packageKey).toLowerCase()}`, r);
      }
    }
    const getSrcRow = (cveId, packageKey) =>
      (packageKey ? rowByCvePkg.get(`${cveId}::${String(packageKey).toLowerCase()}`) : null) ||
      rowByCve.get(cveId) ||
      {};

    const advisoryResults = new Map();
    const internalIqFixVersionsByCvePkg = new Map();
    const iqMinFixByCvePkg = new Map();
    const iqAdvisoryByCvePkg = new Map();

    // Step 1A: Capture FULL Sonatype IQ Advisory & Minimum Fix Requirement from IQ reports FIRST
    for (const finding of findings) {
      const srcRow = getSrcRow(finding.cveId, finding.packageKey);
      const iqRecObj = srcRow.iqDetail?.recommendedVersions || finding.iqDetail?.recommendedVersions || null;
      const capturedIqAdvisory =
        srcRow.iqAdvisory || srcRow.iqDetail?.advisory || finding.iqAdvisory || finding.iqDetail?.advisory || null;
      const cvePkgKey = `${finding.cveId}::${String(finding.packageKey || '').toLowerCase()}`;
      if (capturedIqAdvisory) {
        iqAdvisoryByCvePkg.set(cvePkgKey, capturedIqAdvisory);
      }

      const isFromInternalIq = Boolean(
        srcRow.triageSource === 'INTERNAL_SONATYPE_IQ' ||
          srcRow.scanner === 'SONATYPE-IQ-BUILD' ||
          srcRow.iqDetail?.found ||
          capturedIqAdvisory ||
          iqRecObj ||
          srcRow.iqMinFixVersion ||
          srcRow.iqSuggestedVersionChange
      );
      const iqCandidates = Array.from(
        new Set(
          [
            ...(Array.isArray(srcRow.fixedVersions) ? srcRow.fixedVersions : []),
            ...(Array.isArray(iqRecObj?.allCandidates) ? iqRecObj.allCandidates : []),
            ...(Array.isArray(capturedIqAdvisory?.fixedVersions) ? capturedIqAdvisory.fixedVersions : []),
            srcRow.iqSuggestedVersionChange,
            srcRow.iqMinFixVersion,
            srcRow.iqMinSameMajorFixVersion,
            capturedIqAdvisory?.suggestedVersionChange,
            capturedIqAdvisory?.minFixVersion,
            capturedIqAdvisory?.minSameMajorFixVersion,
            iqRecObj?.suggestedVersionChange,
            iqRecObj?.recommendedNonBreaking,
            iqRecObj?.recommendedNonBreakingWithDependencies,
            iqRecObj?.minFixVersion,
            iqRecObj?.minSameMajorFixVersion,
            iqRecObj?.nextNonFailing,
            iqRecObj?.nextNonFailingWithDependencies,
            iqRecObj?.nextNoViolations,
            iqRecObj?.nextNoSecurityViolations,
            iqRecObj?.nextNoSecurityViolationsWithDependencies,
            iqRecObj?.nextNoViolationsWithDependencies,
            iqRecObj?.innerSourceLatest,
            iqRecObj?.innerSourceLatestNonBreaking
          ].filter((v) => isConcreteVersion(v))
        )
      );

      if (iqCandidates.length > 0 && isFromInternalIq) {
        const minInfo = computeMinFixVersions(iqCandidates, finding.installedVersion);
        const resolvedMin = minInfo.minFixVersion || srcRow.iqMinFixVersion || capturedIqAdvisory?.minFixVersion || iqRecObj?.minFixVersion || null;
        const resolvedSameMajorMin =
          minInfo.minSameMajorFixVersion || srcRow.iqMinSameMajorFixVersion || capturedIqAdvisory?.minSameMajorFixVersion || iqRecObj?.minSameMajorFixVersion || null;
        const resolvedSuggested =
          srcRow.iqSuggestedVersionChange ||
          iqRecObj?.suggestedVersionChange ||
          capturedIqAdvisory?.suggestedVersionChange ||
          resolvedSameMajorMin ||
          resolvedMin ||
          null;
        internalIqFixVersionsByCvePkg.set(cvePkgKey, minInfo.sortedCandidates.length > 0 ? minInfo.sortedCandidates : iqCandidates);
        iqMinFixByCvePkg.set(cvePkgKey, {
          iqMinFixVersion: resolvedMin,
          iqMinSameMajorFixVersion: resolvedSameMajorMin,
          iqSuggestedVersionChange: resolvedSuggested,
          iqRecommendedVersions: iqRecObj
            ? {
                ...iqRecObj,
                suggestedVersionChange: iqRecObj.suggestedVersionChange || resolvedSuggested,
                minFixVersion: resolvedMin,
                minSameMajorFixVersion: resolvedSameMajorMin
              }
            : {
                suggestedVersionChange: resolvedSuggested,
                minFixVersion: resolvedMin,
                minSameMajorFixVersion: resolvedSameMajorMin,
                allCandidates: minInfo.sortedCandidates
              }
        });
        if (capturedIqAdvisory) {
          iqAdvisoryByCvePkg.set(cvePkgKey, {
            ...capturedIqAdvisory,
            suggestedVersionChange: capturedIqAdvisory.suggestedVersionChange || resolvedSuggested,
            minFixVersion: capturedIqAdvisory.minFixVersion || resolvedMin,
            minSameMajorFixVersion: capturedIqAdvisory.minSameMajorFixVersion || resolvedSameMajorMin
          });
        }
        finding.fixedVersions = Array.from(new Set([...(finding.fixedVersions || []), ...iqCandidates]));
        const iqAdv = {
          cveId: finding.cveId,
          packageKey: finding.packageKey,
          status: 'INTERNAL_SONATYPE_IQ_VERIFIED',
          sources: ['internal-sonatype-iq'],
          fixedVersions: finding.fixedVersions,
          iqMinFixVersion: resolvedMin,
          iqAdvisory: iqAdvisoryByCvePkg.get(cvePkgKey) || null,
          summary:
            capturedIqAdvisory?.summary ||
            `Internal Sonatype IQ advisory guidance (min fix: ${resolvedMin || iqCandidates[0]}; candidates: ${iqCandidates.join(', ')})`,
          severity: srcRow.severity || capturedIqAdvisory?.severity || finding.severity || null,
          cvss: srcRow.cvss ?? capturedIqAdvisory?.cvss ?? finding.cvss ?? null,
          kev: Boolean(finding.kev),
          kevSource: 'internal-sonatype-iq',
          epss: finding.epss ?? null,
          epssPercentile: null,
          epssSource: 'internal-sonatype-iq',
          references: Array.from(
            new Set([capturedIqAdvisory?.advisoryUrl, srcRow.sonatypeIqReport].filter(Boolean))
          ),
          warnings: []
        };
        const advKey = `${finding.cveId}::${finding.packageKey || ''}::${det.ecosystem || ''}`;
        advisoryResults.set(advKey, iqAdv);
        if (!advisoryResults.has(finding.cveId)) advisoryResults.set(finding.cveId, iqAdv);
      }
    }

    // Re-evaluate 4-tier toolchain setup precedence WITH fetched Confluence setup guides & effective N-level parent POM!
    const toolchainSetup = resolveInternalToolchainSetup({
      repoDir,
      ecosystem: det.ecosystem,
      userInstructions: userToolchainInstructions,
      cliToolchain,
      sdlcContext,
      bomGraph: inv.bomGraph || null,
      effectiveParentModel,
      installedJdks,
      installedRuntimesByKind
    });

    // Step 1B: Query ALL configured, repo-discovered, AND Confluence-discovered internal Nexus / Artifactory registries FIRST
    // BEFORE deciding whether any finding requires an external reliable-source lookup!
    const discoveredInternalNexusUrls = offline
      ? []
      : discoverInternalRegistryUrls({
          repoDir,
          sdlcContext,
          toolchainSetup,
          nexusUrl,
          nexusUrls
        });

    const { resultsByKey: nexusResults } = await queryNexusAvailableVersionsBatch(findings, {
      concurrency: 16,
      ecosystem: det.ecosystem,
      nexusUrl: null,
      nexusUrls: discoveredInternalNexusUrls.length > 0 ? discoveredInternalNexusUrls : null,
      nexusVersionMap,
      cacheDir: nexusCacheDir || process.env.NEXUS_VERSION_CACHE_DIR,
      baseDir: iqBaseDir,
      circuitBreaker: networkCircuitBreaker,
      signal,
      ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {}),
      cache: nexusCache
    });

    // Step 1C (Principle #2 Strict Internal-First Gate):
    // ONLY consult external reliable sources when the latest non-quarantined EOL-safe versions from internal
    // Nexus CANNOT meet the minimum requirement from the Sonatype IQ advisory report (or IQ gave no minimum fix)!
    const findingsNeedingExternalFallback = [];
    for (const finding of findings) {
      const cvePkgKey = `${finding.cveId}::${String(finding.packageKey || '').toLowerCase()}`;
      const iqMinMeta = iqMinFixByCvePkg.get(cvePkgKey) || null;
      const iqMinReq = iqMinMeta?.iqMinFixVersion || null;
      const nexusKey = `${det.ecosystem || ''}::${String(finding.packageKey || '').toLowerCase()}`;
      const nInfo = nexusResults.get(nexusKey) || nexusResults.get(String(finding.packageKey || '').toLowerCase()) || null;
      const sharedQVers = quarantineRegistry?.getQuarantinedVersions?.(det.ecosystem, finding.packageKey) || [];

      if (iqMinReq) {
        const cov = evaluateInternalMeetsAdvisoryMinimum({
          packageKey: finding.packageKey,
          installedVersion: finding.installedVersion,
          advisoryMinRequirement: iqMinReq,
          nexusInfo: nInfo,
          quarantinedVersions: sharedQVers,
          minEolMonths,
          referenceDate
        });
        // Latest internal Nexus version ALREADY meets the Sonatype IQ advisory minimum requirement -> ZERO external lookup!
        if (cov.internalMeetsAdvisoryRequirement) continue;
        // Same-major internal IQ min fix already known & Nexus has no contradicting inventory -> ZERO external lookup!
        const hasSameMajorIqMin = Boolean(iqMinMeta?.iqMinSameMajorFixVersion);
        const nexusHasNoInventory = !nInfo?.queried || ((nInfo.availableVersions?.length || 0) === 0 && !nInfo.packageNotFoundInNexus);
        if (hasSameMajorIqMin && nexusHasNoInventory) continue;
      }

      findingsNeedingExternalFallback.push(finding);
    }

    if (findingsNeedingExternalFallback.length > 0) {
      const { resultsByKey: fallbackAdvisoryResults } = await lookupReliableCveFixesBatch(findingsNeedingExternalFallback, {
        concurrency: 16,
        ecosystem: det.ecosystem,
        overlayDir: getStateDir(repoDir),
        advisoryMap,
        kevFile: kevFile || process.env.FOSS_KEV_FILE || null,
        cacheDir: advisoryCacheDir || process.env.FOSS_ADVISORY_CACHE_DIR,
        baseDir: iqBaseDir,
        allowNetwork: effectiveAllowLiveAdvisory,
        circuitBreaker: networkCircuitBreaker,
        signal,
        ...(advisoryFetchImpl ? { fetchImpl: advisoryFetchImpl } : {}),
        cache: advisoryCache
      });
      for (const [k, v] of fallbackAdvisoryResults.entries()) {
        const existing = advisoryResults.get(k);
        if (existing && existing.status === 'INTERNAL_SONATYPE_IQ_VERIFIED') {
          advisoryResults.set(k, {
            ...existing,
            sources: Array.from(new Set([...(existing.sources || []), ...(v?.sources || [])])),
            fixedVersions: Array.from(new Set([...(existing.fixedVersions || []), ...(v?.fixedVersions || [])])),
            kev: Boolean(existing.kev || v?.kev),
            epss: existing.epss ?? v?.epss ?? null
          });
        } else {
          advisoryResults.set(k, v);
        }
      }
    }

    // Backfill any missing packageKey/installedVersion from fallback advisory results,
    // and query internal Nexus for any newly-discovered packageKey!
    const newlyResolvedForNexus = [];
    for (const finding of findings) {
      const advKey = `${finding.cveId}::${finding.packageKey || ''}::${det.ecosystem || ''}`;
      const adv = advisoryResults.get(advKey) || advisoryResults.get(finding.cveId);
      if (adv) {
        if (!finding.packageKey && adv.packageKey) {
          finding.packageKey = adv.packageKey;
          const matchedComp = (inv.components || []).find((c) => {
            const key = c.group ? `${c.group}:${c.name}` : c.name;
            return key.toLowerCase() === String(finding.packageKey).toLowerCase();
          });
          if (matchedComp && !isConcreteVersion(finding.installedVersion)) {
            finding.installedVersion = matchedComp.version;
          }
          if (!isConcreteVersion(finding.installedVersion)) {
            const fromParent = managedVersionsLower.get(String(finding.packageKey).toLowerCase()) || null;
            if (fromParent) finding.installedVersion = fromParent;
          }
          newlyResolvedForNexus.push(finding);
        }
        finding.fixedVersions = Array.from(
          new Set([...(finding.fixedVersions || []), ...(adv.fixedVersions || [])].filter((v) => isConcreteVersion(v)))
        );
      }
    }
    if (newlyResolvedForNexus.length > 0) {
      const { resultsByKey: extraNexus } = await queryNexusAvailableVersionsBatch(newlyResolvedForNexus, {
        concurrency: 16,
        ecosystem: det.ecosystem,
        nexusUrl: null,
        nexusUrls: discoveredInternalNexusUrls.length > 0 ? discoveredInternalNexusUrls : null,
        nexusVersionMap,
        cacheDir: nexusCacheDir || process.env.NEXUS_VERSION_CACHE_DIR,
        baseDir: iqBaseDir,
        circuitBreaker: networkCircuitBreaker,
        signal,
        ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {}),
        cache: nexusCache
      });
      for (const [k, v] of extraNexus.entries()) nexusResults.set(k, v);
    }

    return {
      sdlcContext,
      toolchainSetup,
      iqEnriched,
      effectiveParentModel,
      effectiveRows,
      findings,
      rowByCve,
      getSrcRow,
      internalIqFixVersionsByCvePkg,
      iqMinFixByCvePkg,
      iqAdvisoryByCvePkg,
      advisoryResults,
      nexusResults,
      discoveredInternalNexusUrls,
      effectiveAllowLiveAdvisory,
      durationMs: Date.now() - t0
    };
  };

  const [baselineOut, intelOut] = await Promise.all([runBaselineStage(), runIntelAndNexusStage()]);
  const stageAWallMs = Date.now() - stageAStartedAt;
  const { detectedQuarantine, baselineBuildFailed, baselineBuildPassed, baselineBuildDetail, baselineLogPath } = baselineOut;
  const {
    sdlcContext,
    toolchainSetup,
    iqEnriched,
    effectiveParentModel,
    findings,
    rowByCve,
    getSrcRow,
    internalIqFixVersionsByCvePkg,
    iqMinFixByCvePkg,
    iqAdvisoryByCvePkg,
    advisoryResults,
    nexusResults,
    discoveredInternalNexusUrls,
    effectiveAllowLiveAdvisory
  } = intelOut;

  // Apply finalized 4-tier toolchain setup (including Confluence setup guides & inherited parent <java.version>) for post-patch builds,
  // then re-apply Repo DNA learnedRuntime & safe build flags (strictly below Tier-1 USER_INSTRUCTION)!
  if (toolchainSetup) {
    resolvedToolchainSetup = toolchainSetup;
    activeRuntimeEnv = { ...(toolchainSetup.scopedEnv || {}) };
    activeExtraMavenArgs = [...(toolchainSetup.extraMavenArgs || [])];
    applyRepoDnaBuildOverrides();
  }

  // ============================================================================
  // CONCURRENT STAGE B (`mapWithConcurrency: 16`):
  // Parallelize per-CVE 5-layer reachability (including native jdeps/govulncheck),
  // graph pre-remediation context, and Nexus reconciliation!
  // ============================================================================
  const stageBStartedAt = Date.now();
  const triagedItems = await mapWithConcurrency(findings, 16, async (finding) => {
    const advKey = `${finding.cveId}::${finding.packageKey || ''}::${det.ecosystem || ''}`;
    const advisoryInfo =
      advisoryResults.get(advKey) ||
      advisoryResults.get(finding.cveId) ||
      (await lookupReliableCveFix(finding.cveId, {
        packageKey: finding.packageKey,
        ecosystem: det.ecosystem,
        installedVersion: finding.installedVersion || null,
        overlayDir: getStateDir(repoDir),
        advisoryMap,
        kevFile: kevFile || process.env.FOSS_KEV_FILE || null,
        cacheDir: advisoryCacheDir || process.env.FOSS_ADVISORY_CACHE_DIR,
        baseDir: iqBaseDir,
        allowNetwork: effectiveAllowLiveAdvisory,
        circuitBreaker: networkCircuitBreaker,
        signal,
        ...(advisoryFetchImpl ? { fetchImpl: advisoryFetchImpl } : {}),
        cache: advisoryCache
      }));

    const srcRowForGraph = getSrcRow(finding.cveId, finding.packageKey);
    const graphContext = ledger
      ? getPreRemediationContext(ledger, {
          applicationId: applicationId || appName,
          cveId: finding.cveId,
          packageKey: finding.packageKey,
          packageUrl: finding.packageUrl || srcRowForGraph.packageUrl || null,
          cweId: finding.iqDetail?.cwe || srcRowForGraph.iqDetail?.cwe || null,
          ecosystem: det.ecosystem,
          severity: srcRowForGraph.severity || advisoryInfo.severity || finding.severity,
          tier,
          snapshotDate: referenceDate
        })
      : null;

    const baseReach = await det.adapter.reachability(repoDir, finding, {
      coConsumers: inv.coConsumers,
      bomGraph: inv.bomGraph || null,
      scanContext
    });
    const reach = await enhanceReachabilityAsync({
      repoDir,
      repoMap,
      ecosystem: det.ecosystem,
      finding: { ...finding, kev: Boolean(advisoryInfo.kev ?? finding.kev) },
      baseReachability: baseReach,
      inventory: inv,
      enableNativeTools: enableNativeReachability,
      runtimeTrace,
      externalReachability: externalReachabilityByCve?.[finding.cveId] || null,
      scanContext,
      ontologySafety: graphContext?.ontologySafety || null
    });
    const bomRole = inv.bomGraph ? matchFindingToBomRole(finding, inv.bomGraph) : { isBomOrParent: false, role: null, ownership: null, artifact: null };

    const nexusKey = `${det.ecosystem || ''}::${String(finding.packageKey || '').toLowerCase()}`;
    const rawNexusInfo =
      nexusResults.get(nexusKey) ||
      nexusResults.get(String(finding.packageKey || '').toLowerCase()) ||
      (await queryNexusAvailableVersions({
        ecosystem: det.ecosystem,
        packageKey: finding.packageKey,
        nexusUrl: null,
        nexusUrls: discoveredInternalNexusUrls.length > 0 ? discoveredInternalNexusUrls : null,
        nexusVersionMap,
        baseDir: iqBaseDir,
        circuitBreaker: networkCircuitBreaker,
        signal,
        ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {}),
        cache: nexusCache
      }));

    // Merge portfolio-wide SharedQuarantineRegistry into nexusInfo BEFORE version selection (0-retry quarantine avoidance!)
    const sharedQVers = quarantineRegistry?.getQuarantinedVersions?.(det.ecosystem, finding.packageKey) || [];
    const nexusInfo =
      sharedQVers.length > 0 && rawNexusInfo
        ? {
            ...rawNexusInfo,
            availableVersions: (rawNexusInfo.availableVersions || []).filter((v) => !sharedQVers.includes(v)),
            quarantinedVersions: Array.from(new Set([...(rawNexusInfo.quarantinedVersions || []), ...sharedQVers]))
          }
        : rawNexusInfo;

    const cvePkgLookupKey = `${finding.cveId}::${String(finding.packageKey || '').toLowerCase()}`;
    const internalIqVersions = internalIqFixVersionsByCvePkg.get(cvePkgLookupKey) || [];
    const iqMinMeta = iqMinFixByCvePkg.get(cvePkgLookupKey) || {
      iqMinFixVersion: null,
      iqMinSameMajorFixVersion: null,
      iqRecommendedVersions: null
    };
    const capturedIqAdvisory = iqAdvisoryByCvePkg.get(cvePkgLookupKey) || advisoryInfo?.iqAdvisory || srcRowForGraph?.iqAdvisory || null;
    const nexusConfiguredForRun = Boolean(
      discoveredInternalNexusUrls.length > 0 ||
        (nexusVersionMap && Object.keys(nexusVersionMap).length > 0)
    );
    const strictExternalRecordOnly =
      nexusConfiguredForRun &&
      internalIqVersions.length === 0 &&
      (Boolean(nexusInfo?.packageNotFoundInNexus) ||
        nexusInfo?.source === 'nexus-error' ||
        (Boolean(nexusInfo?.queried) && (nexusInfo.availableVersions || []).length === 0));

    let nexusReconciliation = reconcileFixWithNexus({
      ecosystem: det.ecosystem,
      packageKey: finding.packageKey,
      installedVersion: finding.installedVersion,
      reliableFixedVersions: finding.fixedVersions,
      internalFixedVersions: internalIqVersions,
      externalFixedVersions: internalIqVersions.length === 0 ? finding.fixedVersions : [],
      strictInternalOnly: strictExternalRecordOnly,
      advisoryReferences: advisoryInfo.references || [],
      nexusInfo,
      minEolMonths,
      enforceCooldown,
      isKev: Boolean(advisoryInfo.kev ?? finding.kev),
      referenceDate
    });

    // Principle #2 Mandatory Double-Check & Anti-False-No-Fix Guard:
    // 1. If internal Sonatype IQ reported a minimum fix version (`iqMinFixVersion`), probe ALL internal Nexus servers
    //    and preserve the internal IQ minimum fix unless confirmed absent/quarantined across EVERY internal server!
    // 2. ONLY when TRULY NO non-quarantined minimum fix version is available internally, run best-effort external lookup
    //    via reliable sources + direct probe across all internal Nexus servers (strictly RECORD-ONLY, never applied!).
    if (
      !nexusReconciliation.selectedVersion &&
      (nexusReconciliation.status === 'RELIABLE_FIX_MISSING_IN_NEXUS' || nexusReconciliation.status === 'NO_FIX_AVAILABLE') &&
      finding.packageKey
    ) {
      // Single-flight deduplication across duplicate CVEs on the same (ecosystem, packageKey, installedVersion, iqMinFixVersion)
      const extFinalSfKey = `ext-finalize::${det.ecosystem || ''}::${String(finding.packageKey).toLowerCase()}::${finding.installedVersion || ''}::${iqMinMeta.iqMinFixVersion || nexusReconciliation.minSameMajorFixFloor || ''}`;
      nexusReconciliation = await withSingleFlight(externalCache, extFinalSfKey, () =>
        finalizeExternalFixWithAllNexusDoubleCheck({
          reconciliation: nexusReconciliation,
          ecosystem: det.ecosystem,
          packageKey: finding.packageKey,
          installedVersion: finding.installedVersion,
          iqMinFixVersion: iqMinMeta.iqMinFixVersion,
          internalIqVersions,
          advisoryReferences: advisoryInfo.references || [],
          nexusInfo,
          nexusUrls: discoveredInternalNexusUrls,
          quarantinedVersions: sharedQVers,
          allowExternalNetwork: Boolean(effectiveAllowLiveAdvisory || nexusFetchImpl),
          offline,
          minEolMonths,
          referenceDate,
          fetchImpl: nexusFetchImpl || advisoryFetchImpl || globalThis.fetch,
          circuitBreaker: networkCircuitBreaker,
          signal,
          externalCache
        })
      );
    }

    if (nexusReconciliation && (iqMinMeta.iqMinFixVersion || iqMinMeta.iqMinSameMajorFixVersion || iqMinMeta.iqRecommendedVersions || capturedIqAdvisory)) {
      nexusReconciliation = {
        ...nexusReconciliation,
        iqMinFixVersion: nexusReconciliation.iqMinFixVersion || iqMinMeta.iqMinFixVersion || capturedIqAdvisory?.minFixVersion || null,
        iqMinSameMajorFixVersion: nexusReconciliation.iqMinSameMajorFixVersion || iqMinMeta.iqMinSameMajorFixVersion || capturedIqAdvisory?.minSameMajorFixVersion || null,
        iqRecommendedVersions: iqMinMeta.iqRecommendedVersions || nexusReconciliation.iqRecommendedVersions || null,
        iqAdvisory: capturedIqAdvisory || nexusReconciliation.iqAdvisory || null
      };
    }

    let effectiveFinding = finding;
    let upstreamOutcome = null;
    if (bomRole?.isBomOrParent && finding.packageKey) {
      upstreamOutcome = upstreamOutcomes[String(finding.packageKey).toLowerCase()] || null;
    }

    const hasNexusInventoryEvidence =
      Boolean(nexusInfo?.queried) &&
      ((nexusInfo.availableVersions?.length || 0) > 0 || (nexusInfo.quarantinedVersions?.length || 0) > 0);
    const blockedExternalRecordOnly =
      !nexusReconciliation.selectedVersion &&
      (nexusReconciliation.status === 'RELIABLE_FIX_MISSING_IN_NEXUS' || Boolean(nexusReconciliation.externalFixRecordOnly));

    if (upstreamOutcome?.status === 'UPGRADED' && upstreamOutcome.plannedReleaseVersion) {
      effectiveFinding = {
        ...finding,
        fixedVersions: Array.from(new Set([...(finding.fixedVersions || []), upstreamOutcome.plannedReleaseVersion]))
      };
    } else if (
      (nexusReconciliation.status === 'CONFIRMED_IN_INTERNAL_NEXUS_DIRECT_PROBE' ||
        nexusReconciliation.status === 'INTERNAL_SONATYPE_IQ_MIN_FIX_PRESERVED') &&
      nexusReconciliation.selectedVersion
    ) {
      effectiveFinding = {
        ...finding,
        fixedVersions: [nexusReconciliation.selectedVersion]
      };
    } else if (blockedExternalRecordOnly) {
      // NEVER apply an external-only fix version to target repo manifests — record only & route to Track E!
      effectiveFinding = {
        ...finding,
        fixedVersions: []
      };
    } else if (hasNexusInventoryEvidence) {
      if (nexusReconciliation.selectedVersion) {
        effectiveFinding = {
          ...finding,
          fixedVersions: [nexusReconciliation.selectedVersion]
        };
      } else {
        effectiveFinding = {
          ...finding,
          fixedVersions: []
        };
      }
    }

    let route = classifyTrack(effectiveFinding, reach, {
      referenceDate,
      minEolMonths,
      preferMinorOverVex,
      eolCatalog: preloadedEolCatalog
    });
    if (upstreamOutcome && (upstreamOutcome.status === 'BLOCKED_MAJOR' || upstreamOutcome.status === 'BLOCKED_NO_FIX' || upstreamOutcome.status === 'FAILED')) {
      if (upstreamOutcome.status === 'BLOCKED_MAJOR' && route.track !== TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
        route = { ...route, track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, tier: 3 };
      } else if (upstreamOutcome.status !== 'BLOCKED_MAJOR') {
        route = { ...route, track: TRACKS.NO_FIX_REMEDIATION_PLAN, tier: 4, targetVersion: null };
      }
    }
    const csvRow = getSrcRow(finding.cveId, finding.packageKey);
    const severity = normalizeSeverity(csvRow.severity || advisoryInfo.severity || finding.severity);
    effectiveFinding.severity = severity;
    effectiveFinding.targetVersion = route.targetVersion;
    effectiveFinding.slaDueDate = csvRow.slaDueDate || null;

    return {
      finding: effectiveFinding,
      reach,
      route,
      severity,
      csvRow,
      advisoryInfo,
      nexusInfo,
      nexusReconciliation,
      iqMinMeta,
      iqAdvisory: capturedIqAdvisory,
      bomRole,
      upstreamOutcome,
      graphContext
    };
  });
  const stageBWallMs = Date.now() - stageBStartedAt;

  // Contention-Free Multi-Nexus Build Overlay:
  // Order all internal Nexus/Artifactory sources winning-registry-first -> fastest-healthy-first for the build
  // subprocesses WITHOUT mutating user dotfiles or repo files (strictly honoring Tier-1 user `-s` settings!).
  if (!offline && discoveredInternalNexusUrls.length > 0) {
    const winningRegistryUrls = [];
    for (const t of triagedItems) {
      if (t.nexusReconciliation?.selectedRegistryUrl) {
        winningRegistryUrls.push(t.nexusReconciliation.selectedRegistryUrl);
      }
      for (const u of t.nexusReconciliation?.winningRegistryUrls || []) {
        winningRegistryUrls.push(u);
      }
    }
    const multiNexusOverlay = buildMultiNexusBuildOverlay({
      ecosystem: det.ecosystem,
      repoDir,
      internalNexusUrls: discoveredInternalNexusUrls,
      winningRegistryUrls,
      userMavenSettingsPath: resolvedToolchainSetup?.mavenSettingsPath || null,
      existingMavenArgs: activeExtraMavenArgs,
      stateDir: getStateDir(repoDir)
    });
    applyMultiNexusOverlayToActiveBuild(multiNexusOverlay);
  }

  // Early Parent BOM Triage Unblock (Dynamic DAG Edge Relaxation): if this repo is a Parent BOM with
  // downstream dependents AND Stage-A triage determined it will NOT emit a new parent patch/version bump
  // (0 CVEs / clean parent, OpenVEX/waived/open-PR only, or all Track D/E blocked), immediately release
  // downstream consumers BEFORE waiting on this parent's full Maven build!
  if (hasDownstreamDependents && typeof onEarlyUpstreamOutcome === 'function') {
    const hasQuickWinPatch =
      applyQuickWins &&
      triagedItems.some(
        (t) =>
          (t.route.track === TRACKS.MINOR_OR_PATCH_UPGRADE || t.route.track === TRACKS.DEAD_DEPENDENCY_REMOVAL) &&
          !t.graphContext?.activeWaiver &&
          !t.graphContext?.openPr
      );
    if (!hasQuickWinPatch) {
      try {
        onEarlyUpstreamOutcome({
          repoUrl,
          appName,
          status: 'COMPLETED',
          earlyUnblockedAtTriage: true,
          bomGraph: inv.bomGraph || null,
          cves: triagedItems.map((t) => ({
            cveId: t.finding.cveId,
            packageKey: t.finding.packageKey,
            installedVersion: t.finding.installedVersion,
            targetVersion: t.route.targetVersion,
            track: t.route.track,
            cleared: t.route.track === TRACKS.OPENVEX_NOT_AFFECTED
          }))
        });
      } catch {
        // non-fatal; normal completion will synthesize upstream outcome
      }
    }
  }

  // Deterministic state registration in order inside ONE batched state.json write transaction!
  withStateTransaction(repoDir, () => {
    for (const item of triagedItems) {
      const { finding: effectiveFinding, reach, route, severity, csvRow, advisoryInfo, nexusReconciliation, bomRole } = item;
      registerCve(repoDir, {
        cveId: effectiveFinding.cveId,
        packageKey: effectiveFinding.packageKey,
        installedVersion: effectiveFinding.installedVersion,
        targetVersion: route.targetVersion,
        track: route.track,
        tier: route.tier,
        severity,
        cvss: csvRow.cvss ?? advisoryInfo.cvss ?? effectiveFinding.cvss ?? null,
        kev: Boolean(advisoryInfo.kev ?? effectiveFinding.kev),
        epss: advisoryInfo.epss ?? effectiveFinding.epss ?? null,
        slaDueDate: effectiveFinding.slaDueDate,
        sonatypeIqReport: csvRow.sonatypeIqReport || effectiveFinding.sonatypeIqReport || null,
        iqDetail: effectiveFinding.iqDetail || csvRow.iqDetail || null,
        iqFallbackStatus: csvRow.iqFallbackStatus || null,
        advisoryInfo,
        nexusReconciliation,
        reachability: reach.status,
        bomContext: bomRole.isBomOrParent
          ? { isBomOrParent: true, role: bomRole.role, ownership: bomRole.ownership }
          : null,
        reachabilityProof: {
          verdictLevel: reach.verdictLevel,
          confidence: reach.confidence,
          vexEligible: reach.vexEligible,
          deadRemovalEligible: reach.deadRemovalEligible,
          graphResolved: reach.graphResolved,
          runtimeConfirmed: reach.runtimeConfirmed,
          runtimeVerifiedZeroLoads: reach.runtimeVerifiedZeroLoads,
          failClosedReasons: reach.failClosedReasons || [],
          proofSummary: reach.proofSummary,
          enhancers: (reach.enhancers || []).map((e) => ({ tool: e.tool, detail: e.detail }))
        },
        rejectedImminentEol: route.rejectedImminentEol
      });
      const curPhase = loadState(repoDir)?.cves?.[effectiveFinding.cveId]?.phase;
      if (!curPhase || curPhase === PHASES.IDLE) {
        transitionPhase(repoDir, effectiveFinding.cveId, PHASES.TRIAGED);
      }
    }
  });

  // Two-pass topological ordering: Pass 1 Parent BOMs BEFORE Pass 2 child CVEs
  const trackPriority = {
    [TRACKS.DEAD_DEPENDENCY_REMOVAL]: 1,
    [TRACKS.MINOR_OR_PATCH_UPGRADE]: 2,
    [TRACKS.OPENVEX_NOT_AFFECTED]: 3,
    [TRACKS.MAJOR_UPGRADE_DEEP_DIVE]: 4,
    [TRACKS.NO_FIX_REMEDIATION_PLAN]: 5
  };
  triagedItems.sort((a, b) => {
    const aIsBom = a.bomRole?.isBomOrParent ? 0 : 1;
    const bIsBom = b.bomRole?.isBomOrParent ? 0 : 1;
    if (aIsBom !== bIsBom) return aIsBom - bIsBom;
    return (trackPriority[a.route.track] || 9) - (trackPriority[b.route.track] || 9);
  });

  const upgradedBoms = [];
  const lockedParents = [];
  const subsumedCves = [];
  const compatibilityBlockedCves = [];
  const corporateParentEscalations = [];
  const upstreamDependencies = [];
  const dynamicBomMatrix = {};
  let refreshedInvAfterBom = null;
  let manifestChangesCount = 0;
  const prePatchSnapshot = captureManifestSnapshot(repoDir, [], repoMap);

  // PackageKey Lattice Consolidation (Pass 2):
  // When multiple Track C Quick-Win CVEs target the SAME canonical packageKey, compute ONE unified targetVersion
  // (highest safe non-quarantined minFix floor across all sibling CVEs) so we edit the manifest ONCE and NEVER
  // let a later CVE downgrade an earlier CVE's fix!
  const consolidatedMinorTargetByPkg = new Map();
  for (const t of triagedItems) {
    if (
      !t.bomRole?.isBomOrParent &&
      t.route.track === TRACKS.MINOR_OR_PATCH_UPGRADE &&
      t.route.targetVersion &&
      t.finding?.packageKey &&
      !t.graphContext?.activeWaiver &&
      !t.graphContext?.openPr
    ) {
      const pk = String(t.finding.packageKey).trim().toLowerCase();
      const prev = consolidatedMinorTargetByPkg.get(pk);
      if (!prev || compareVersions(t.route.targetVersion, prev.targetVersion) > 0) {
        consolidatedMinorTargetByPkg.set(pk, {
          targetVersion: t.route.targetVersion,
          cveIds: prev ? [...prev.cveIds, t.finding.cveId] : [t.finding.cveId]
        });
      } else {
        prev.cveIds.push(t.finding.cveId);
      }
    }
  }
  const appliedConsolidatedPkgResults = new Map();

  // Reuse N-level effectiveParentModel already resolved in Stage A (0 duplicate POM fetches!)
  let parentReleaseContext = null;

  // Proactive Wave-k Propagation: if this repo's <parent> was UPGRADED in an earlier wave
  if (det.ecosystem === 'java-maven' && inv.bomGraph?.parent && applyQuickWins) {
    const parentKey = inv.bomGraph.parent.packageKey;
    const parentInCsv = triagedItems.some((t) => t.bomRole?.role === 'PARENT_POM');
    const parentUp = upstreamOutcomes[parentKey.toLowerCase()];
    if (!parentInCsv && parentUp?.status === 'UPGRADED' && parentUp.plannedReleaseVersion) {
      const fixesAnyChild = triagedItems.some((t) => Boolean(parentUp.fixedChildPackages?.[t.finding.packageKey]));
      if (fixesAnyChild) {
        const proRes = await det.adapter.remediate(repoDir, {
          action: 'UPDATE_PARENT_VERSION',
          packageKey: parentKey,
          targetVersion: parentUp.plannedReleaseVersion,
          m2RepoDir
        });
        if (proRes?.applied) {
          manifestChangesCount += 1;
          upgradedBoms.push({
            cveId: parentUp.clearedCveIds?.[0] || 'UPSTREAM_WAVE_BUMP',
            packageKey: parentKey,
            fromVersion: inv.bomGraph.parent.version,
            targetVersion: parentUp.plannedReleaseVersion,
            role: 'PARENT_POM',
            ownership: inv.bomGraph.parent.ownership,
            cleanedStaleOverrides: proRes.cleanedStaleOverrides || []
          });
          dynamicBomMatrix[parentKey] = {
            [parentUp.plannedReleaseVersion]: parentUp.fixedChildPackages
          };
          parentReleaseContext = {
            role: 'CHILD_CONSUMER',
            parentKey,
            fromVersion: inv.bomGraph.parent.version,
            targetVersion: parentUp.plannedReleaseVersion,
            availability: 'WAIT_FOR_UPSTREAM_RELEASE',
            blockedOnUpstreamRelease: `${parentKey}@${parentUp.plannedReleaseVersion}`,
            upstreamRepoUrl: parentUp.upstreamRepoUrl || null,
            cleanedStaleOverrides: proRes.cleanedStaleOverrides || []
          };
          upstreamDependencies.push({
            upstreamAppName: parentUp.upstreamAppName,
            upstreamRepoUrl: parentUp.upstreamRepoUrl,
            artifactKey: parentKey,
            plannedReleaseVersion: parentUp.plannedReleaseVersion,
            status: 'UPGRADED_PR_DEPENDENCY',
            upstreamReportPath: parentUp.upstreamReportPath || null
          });
        }
      }
    } else if (!parentInCsv && parentUp && parentUp.status !== 'UPGRADED' && parentUp.status !== 'CLEAN_OR_UPGRADED') {
      lockedParents.push({
        cveId: parentUp.openCveIds?.[0] || 'UPSTREAM_BLOCKED',
        packageKey: parentKey,
        version: inv.bomGraph.parent.version,
        role: 'PARENT_POM',
        ownership: inv.bomGraph.parent.ownership,
        track: parentUp.status === 'BLOCKED_MAJOR' ? TRACKS.MAJOR_UPGRADE_DEEP_DIVE : TRACKS.NO_FIX_REMEDIATION_PLAN
      });
      upstreamDependencies.push({
        upstreamAppName: parentUp.upstreamAppName,
        upstreamRepoUrl: parentUp.upstreamRepoUrl,
        artifactKey: parentKey,
        plannedReleaseVersion: null,
        status: parentUp.status,
        upstreamReportPath: parentUp.upstreamReportPath || null
      });
    } else if (!parentInCsv && !parentUp && inv.bomGraph.parent.ownership !== 'IN_REPO') {
      // Case 1 (Invisible Parent Already Published in Nexus!):
      // Check ONCE whether a newer non-quarantined EOL-safe version of this corporate/OSS parent ALREADY
      // exists in Nexus and subsumes child CVEs (1-line parent bump beats hundreds of local overrides!).
      const childFindingList = triagedItems
        .filter((t) => !t.bomRole?.isBomOrParent && t.finding?.packageKey)
        .map((t) => ({
          cveId: t.finding.cveId,
          packageKey: t.finding.packageKey,
          fixedVersions: t.finding.fixedVersions || [],
          minFixedVersion: t.route?.targetVersion || null
        }));
      if (childFindingList.length > 0 && ((!offline && (nexusUrl || nexusUrls)) || Object.keys(nexusVersionMap || {}).length > 0)) {
        const nexusParentDiscovery = await discoverUpgradedParentCandidate({
          parentArtifact: inv.bomGraph.parent,
          childFindings: childFindingList,
          currentEffectiveModel: effectiveParentModel,
          nexusUrl: offline ? null : nexusUrl,
          nexusUrls: offline ? null : nexusUrls,
          nexusVersionMap,
          pomMap,
          m2RepoDir,
          diskCacheDir: nexusCacheDir,
          minEolMonths,
          eolCatalog: preloadedEolCatalog,
          enforceCooldown,
          referenceDate,
          fetchImpl: nexusFetchImpl,
          nexusCache,
          parentDiscoveryCache: sharedParentDiscoveryCache,
          signal
        });
        if (nexusParentDiscovery?.found && nexusParentDiscovery.recommendedTier === 'TIER_1_QUICK_WIN') {
          const cand = nexusParentDiscovery.candidate;
          const proRes = await det.adapter.remediate(repoDir, {
            action: 'UPDATE_PARENT_VERSION',
            packageKey: parentKey,
            targetVersion: cand.targetVersion,
            effectiveNewParentModel: cand.effectiveModel,
            m2RepoDir
          });
          if (proRes?.applied) {
            manifestChangesCount += 1;
            upgradedBoms.push({
              cveId: cand.subsumed[0]?.cveId || 'NEXUS_PARENT_UPGRADE',
              packageKey: parentKey,
              fromVersion: inv.bomGraph.parent.version,
              targetVersion: cand.targetVersion,
              role: 'PARENT_POM',
              ownership: inv.bomGraph.parent.ownership,
              cleanedStaleOverrides: proRes.cleanedStaleOverrides || []
            });
            dynamicBomMatrix[parentKey] = {
              [cand.targetVersion]: cand.effectiveModel?.effectiveManagedVersions || {}
            };
            parentReleaseContext = {
              role: 'CHILD_CONSUMER',
              parentKey,
              fromVersion: inv.bomGraph.parent.version,
              targetVersion: cand.targetVersion,
              availability: 'ALREADY_IN_NEXUS',
              blockedOnUpstreamRelease: null,
              impactLevel: cand.diff?.impactLevel || 'PARENT_PATCH_SAFE',
              subsumedCount: cand.subsumedCount,
              cleanedStaleOverrides: proRes.cleanedStaleOverrides || []
            };
          }
        }
      }
    }
  }

  // Pass 1 & Pass 2: Apply minimal manifest edits ONLY — defer heavy deep-dives, test scaffolds,
  // post-remediation IQ scans, and Markdown rendering to decoupled Lane 4 (`POST_REMEDIATION_SCAN`)!
  const plannedWorkItems = [];
  for (const item of triagedItems) {
    const { finding, reach, route, severity, csvRow, advisoryInfo, nexusReconciliation, bomRole, upstreamOutcome, graphContext } = item;
    const cveQuarantined = Boolean(
      (detectedQuarantine?.quarantined &&
        (detectedQuarantine.quarantinedArtifacts.length === 0 ||
          detectedQuarantine.quarantinedArtifacts.some((art) => {
            const artLower = art.toLowerCase();
            const pkgLower = String(finding.packageKey || '').toLowerCase();
            const shortPkg = pkgLower.includes(':') ? pkgLower.split(':')[1] : pkgLower;
            return (pkgLower && artLower.includes(pkgLower)) || (shortPkg && artLower.includes(shortPkg));
          }))) ||
        (nexusReconciliation?.nexusQuarantinedVersions || []).includes(String(finding.installedVersion || ''))
    );

    const quarantineRecovery = cveQuarantined
      ? buildQuarantineRecoveryPlan({
          track: route.track,
          cveId: finding.cveId,
          packageKey: finding.packageKey,
          installedVersion: finding.installedVersion,
          targetVersion: route.targetVersion,
          quarantineInfo: detectedQuarantine || {
            vendor: 'sonatype-nexus-firewall',
            quarantinedArtifacts: [`${finding.packageKey}@${finding.installedVersion}`]
          }
        })
      : null;

    let effectiveRoute = { ...route };
    // Principle #2 / #8 (Baseline Quarantine Unblock — NEVER Treat as Pending!):
    // If the installed artifact is blocked by baseline Nexus 403 quarantine and static reachability routed to
    // Track A (OpenVEX, 0 manifest edits), promote to Tier-1 Minor/Patch upgrade whenever a non-quarantined
    // same-major internal fix exists so applying the Tier-1 patch directly unblocks the quarantined build!
    if (cveQuarantined && effectiveRoute.track === TRACKS.OPENVEX_NOT_AFFECTED && applyQuickWins) {
      const instMaj = parseVersion(finding.installedVersion)?.major;
      const candVer =
        nexusReconciliation?.selectedVersion ||
        (finding.fixedVersions || []).find((v) => {
          const p = parseVersion(v);
          return p && instMaj != null && p.major === instMaj && compareVersions(v, finding.installedVersion) > 0;
        }) ||
        null;
      const candMaj = candVer ? parseVersion(candVer)?.major : null;
      if (candVer && (instMaj == null || candMaj == null || candMaj === instMaj)) {
        effectiveRoute = {
          ...effectiveRoute,
          track: TRACKS.MINOR_OR_PATCH_UPGRADE,
          tier: 2,
          targetVersion: candVer,
          reason: `Promoted from OpenVEX to Tier-1 Quick Win (${finding.installedVersion} -> ${candVer}) to directly unblock baseline Nexus 403 quarantine.`
        };
      }
    }
    let bomContext = bomRole?.isBomOrParent
      ? {
          isBomOrParent: true,
          role: bomRole.role,
          ownership: bomRole.ownership,
          cleanedStaleOverrides: [],
          ...(upstreamOutcome
            ? {
                upstreamWaveOutcome: {
                  upstreamAppName: upstreamOutcome.upstreamAppName,
                  status: upstreamOutcome.status,
                  plannedReleaseVersion: upstreamOutcome.plannedReleaseVersion,
                  upstreamReportPath: upstreamOutcome.upstreamReportPath || null
                }
              }
            : {})
        }
      : null;

    let workKind = 'NO_FIX';
    let remRes = null;
    let subsumption = { subsumed: false };
    let compatCheck = null;
    let cveError = null;
    let initialStatus = PHASES.TRIAGED;

    try {
      if (cveQuarantined) {
        recordBaselineQuarantine(repoDir, finding.cveId, {
          vendor: detectedQuarantine?.vendor || 'sonatype-nexus-firewall',
          quarantinedArtifacts: detectedQuarantine?.quarantinedArtifacts?.length
            ? detectedQuarantine.quarantinedArtifacts
            : [`${finding.packageKey}@${finding.installedVersion}`],
          detail: detectedQuarantine?.rawExcerpt || nexusReconciliation?.note || 'Quarantined in internal Nexus',
          sealedFiles: existingTestFiles,
          allowQuickWinUnblock: Boolean(quarantineRecovery?.autoUnblockAllowed)
        });
      }

      if (!bomRole?.isBomOrParent && upgradedBoms.length > 0 && det.ecosystem === 'java-maven') {
        if (!refreshedInvAfterBom) {
          refreshedInvAfterBom = await det.adapter.inventory(repoDir, { skipMavenExec: skipBuildExec });
        }
        const minFixed = finding.fixedVersions?.length
          ? [...finding.fixedVersions].sort(compareVersions)[0]
          : effectiveRoute.targetVersion;
        subsumption = evaluateChildSubsumption({
          upgradedBoms,
          childPackageKey: finding.packageKey,
          minFixedVersion: minFixed,
          refreshedInventory: refreshedInvAfterBom,
          bomMatrix: Object.keys(dynamicBomMatrix).length > 0 ? dynamicBomMatrix : null,
          overlayDir: getStateDir(repoDir)
        });
      }

      if (
        !bomRole?.isBomOrParent &&
        !subsumption.subsumed &&
        det.ecosystem === 'java-maven' &&
        inv.bomGraph &&
        (effectiveRoute.track === TRACKS.MINOR_OR_PATCH_UPGRADE ||
          effectiveRoute.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE)
      ) {
        compatCheck = evaluateParentCompatibilityBoundary({
          bomGraph: inv.bomGraph,
          effectiveModel: effectiveParentModel,
          components: inv.components,
          childPackageKey: finding.packageKey,
          targetVersion: effectiveRoute.targetVersion,
          lockedParent: lockedParents[0] || inv.bomGraph.parent || null
        });
        if (!compatCheck.compatible) {
          compatibilityBlockedCves.push({
            cveId: finding.cveId,
            packageKey: finding.packageKey,
            targetVersion: effectiveRoute.targetVersion,
            reason: compatCheck.reason,
            linkedParentCve: lockedParents[0]?.cveId || null
          });
          bomContext = {
            ...(bomContext || {}),
            compatibilityBlocked: true,
            compatibilityReason: compatCheck.reason,
            linkedParentCve: lockedParents[0]?.cveId || null,
            cohesiveFamily: compatCheck.family?.label || null
          };
          effectiveRoute = {
            ...effectiveRoute,
            track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
            tier: 3,
            reason: compatCheck.reason
          };
          registerCve(repoDir, {
            cveId: finding.cveId,
            track: effectiveRoute.track,
            tier: effectiveRoute.tier,
            bomContext
          });
        } else if (compatCheck.family || effectiveParentModel?.parentChainDepth > 1) {
          const ancestorAttribution = effectiveParentModel
            ? resolveOwningAncestorForDependency(effectiveParentModel, finding.packageKey)
            : null;
          bomContext = {
            ...(bomContext || {}),
            ...(compatCheck.family ? { cohesiveFamily: compatCheck.family.label } : {}),
            recommendedOverrideMode: compatCheck.recommendedOverrideMode,
            recommendedProperty: compatCheck.recommendedProperty || null,
            precedenceReason: compatCheck.precedenceReason || null,
            ...(ancestorAttribution?.chainDepth > 1
              ? {
                  parentChainDepth: ancestorAttribution.chainDepth,
                  parentChainSummary: ancestorAttribution.chainSummary,
                  declaringAncestor: ancestorAttribution.declaringAncestor,
                  owningCorporateParent: ancestorAttribution.owningCorporateParent
                }
              : {})
          };
        }
      }

      if (graphContext?.activeWaiver) {
        workKind = 'ACTIVE_WAIVER';
        initialStatus = 'DEFERRED_ACTIVE_WAIVER';
      } else if (graphContext?.openPr) {
        workKind = 'OPEN_PR';
        initialStatus = 'PR_IN_FLIGHT';
      } else if (subsumption.subsumed) {
        workKind = 'SUBSUMED';
        subsumedCves.push({
          cveId: finding.cveId,
          packageKey: finding.packageKey,
          resolvedVersion: subsumption.resolvedVersion,
          byParent: subsumption.byParent
        });
        bomContext = {
          ...(bomContext || {}),
          subsumedByParent: {
            cveId: subsumption.byParent.cveId,
            packageKey: subsumption.byParent.packageKey,
            fromVersion: subsumption.byParent.fromVersion,
            targetVersion: subsumption.byParent.targetVersion,
            resolvedChildVersion: subsumption.resolvedVersion,
            source: subsumption.source
          }
        };
        registerCve(repoDir, {
          cveId: finding.cveId,
          targetVersion: subsumption.resolvedVersion,
          track: TRACKS.MINOR_OR_PATCH_UPGRADE,
          bomContext
        });
        const curPhaseBeforeSub = loadState(repoDir)?.cves?.[finding.cveId]?.phase;
        if (curPhaseBeforeSub === PHASES.BASELINE_LOCKED) {
          transitionPhase(repoDir, finding.cveId, PHASES.REMEDIATED);
        }
        transitionPhase(repoDir, finding.cveId, PHASES.VERIFIED);
        transitionPhase(repoDir, finding.cveId, PHASES.EVIDENCE_READY);
        initialStatus = PHASES.EVIDENCE_READY;
        effectiveRoute = {
          ...effectiveRoute,
          track: TRACKS.MINOR_OR_PATCH_UPGRADE,
          targetVersion: subsumption.resolvedVersion
        };
      } else if (effectiveRoute.track === TRACKS.OPENVEX_NOT_AFFECTED) {
        workKind = 'OPENVEX';
        transitionPhase(repoDir, finding.cveId, PHASES.VERIFIED);
        transitionPhase(repoDir, finding.cveId, PHASES.EVIDENCE_READY);
        initialStatus = PHASES.EVIDENCE_READY;
      } else if (
        (effectiveRoute.track === TRACKS.DEAD_DEPENDENCY_REMOVAL || effectiveRoute.track === TRACKS.MINOR_OR_PATCH_UPGRADE) &&
        applyQuickWins
      ) {
        const pkgNorm = String(finding.packageKey || '').trim().toLowerCase();
        const latticeEntry =
          !bomRole?.isBomOrParent && effectiveRoute.track === TRACKS.MINOR_OR_PATCH_UPGRADE
            ? consolidatedMinorTargetByPkg.get(pkgNorm)
            : null;
        if (latticeEntry && latticeEntry.targetVersion && compareVersions(latticeEntry.targetVersion, effectiveRoute.targetVersion) > 0) {
          effectiveRoute = { ...effectiveRoute, targetVersion: latticeEntry.targetVersion };
        }

        const priorConsolidatedRes =
          latticeEntry && appliedConsolidatedPkgResults.has(pkgNorm)
            ? appliedConsolidatedPkgResults.get(pkgNorm)
            : null;

        if (priorConsolidatedRes) {
          remRes = {
            ...priorConsolidatedRes,
            consolidatedSiblingPatch: true,
            summary: `${priorConsolidatedRes.summary || 'Applied'} (consolidated lattice target ${effectiveRoute.targetVersion} across ${latticeEntry.cveIds.length} CVE(s))`
          };
        } else {
          const action =
            effectiveRoute.track === TRACKS.DEAD_DEPENDENCY_REMOVAL
              ? 'REMOVE_DEPENDENCY'
              : bomRole?.role === 'PARENT_POM'
                ? 'UPDATE_PARENT_VERSION'
                : bomRole?.role === 'IMPORTED_BOM'
                  ? 'UPDATE_BOM_VERSION'
                  : 'UPDATE_VERSION';
          const isExternalParentManaged =
            !bomRole?.isBomOrParent &&
            det.ecosystem === 'java-maven' &&
            Boolean(inv.bomGraph?.parent) &&
            (lockedParents.length > 0 || Boolean(effectiveParentModel?.managedOriginMap?.[finding.packageKey]));
          const parentTargetRef = lockedParents[0] || inv.bomGraph?.parent || null;
          const tempComment = isExternalParentManaged && parentTargetRef
            ? `FOSS-REMEDIATOR TEMPORARY OVERRIDE (${finding.cveId}) [FOSS-TACTICAL-OVERRIDE]: remove once ${parentTargetRef.packageKey} upgrades past ${parentTargetRef.version}`
            : null;

          // Case 3 Policy Choice: Dual Relief (default) emits precedence-safe tactical override + Platform Parent Proposal;
          // Strict Parent-Only Mode (`parentOnlyStrict: true`) holds child repo for Platform Parent release without local override!
          if (parentOnlyStrict && isExternalParentManaged && upgradedBoms.length === 0) {
            remRes = {
              applied: false,
              tier: null,
              remediationMode: 'DEFERRED_PARENT_ONLY_STRICT',
              changedFiles: [],
              summary: `Held ${finding.packageKey} under strict parent-only policy; awaiting Platform upgrade of ${parentTargetRef.packageKey}@${parentTargetRef.version}.`
            };
          } else {
            remRes = await det.adapter.remediate(repoDir, {
              action,
              cveId: finding.cveId,
              packageKey: finding.packageKey,
              targetVersion: effectiveRoute.targetVersion,
              overrideMode: compatCheck?.recommendedOverrideMode || null,
              bomPropertyName: compatCheck?.recommendedProperty || null,
              familyBom: compatCheck?.family?.familyBom || null,
              atomicFamilyArtifacts: compatCheck?.atomicFamilyArtifacts || [],
              bomGraph: inv.bomGraph || null,
              effectiveParentModel,
              temporaryComment: tempComment,
              m2RepoDir
            });
          }
          if (latticeEntry && remRes?.applied) {
            appliedConsolidatedPkgResults.set(pkgNorm, remRes);
          }
        }
        if (remRes?.applied) {
          if (!priorConsolidatedRes) manifestChangesCount += 1;
          workKind = 'QUICK_WIN_PATCHED';
          if (bomRole?.isBomOrParent) {
            upgradedBoms.push({
              cveId: finding.cveId,
              packageKey: finding.packageKey,
              fromVersion: finding.installedVersion,
              targetVersion: effectiveRoute.targetVersion,
              role: bomRole.role,
              ownership: bomRole.ownership,
              cleanedStaleOverrides: remRes.cleanedStaleOverrides || []
            });
            if (upstreamOutcome?.fixedChildPackages && Object.keys(upstreamOutcome.fixedChildPackages).length > 0) {
              dynamicBomMatrix[finding.packageKey] = {
                ...(dynamicBomMatrix[finding.packageKey] || {}),
                [effectiveRoute.targetVersion]: upstreamOutcome.fixedChildPackages
              };
            }
            if (upstreamOutcome?.status === 'UPGRADED') {
              upstreamDependencies.push({
                upstreamAppName: upstreamOutcome.upstreamAppName,
                upstreamRepoUrl: upstreamOutcome.upstreamRepoUrl,
                artifactKey: finding.packageKey,
                plannedReleaseVersion: effectiveRoute.targetVersion,
                status: 'UPGRADED_PR_DEPENDENCY',
                upstreamReportPath: upstreamOutcome.upstreamReportPath || null
              });
            }
            bomContext = {
              ...(bomContext || {}),
              cleanedStaleOverrides: remRes.cleanedStaleOverrides || []
            };
            refreshedInvAfterBom = null;
          }
          const curPhaseAfterQ = loadState(repoDir)?.cves?.[finding.cveId]?.phase;
          if (curPhaseAfterQ !== PHASES.BASELINE_LOCKED) {
            transitionPhase(repoDir, finding.cveId, PHASES.BASELINE_LOCKED);
          }
          transitionPhase(repoDir, finding.cveId, PHASES.REMEDIATED);
          registerCve(repoDir, { cveId: finding.cveId, bomContext });
          initialStatus = PHASES.REMEDIATED;
        } else {
          workKind = 'QUICK_WIN_MANUAL';
          if (bomRole?.isBomOrParent) {
            lockedParents.push({
              cveId: finding.cveId,
              packageKey: finding.packageKey,
              version: finding.installedVersion,
              role: bomRole.role,
              ownership: bomRole.ownership,
              track: effectiveRoute.track
            });
            if (bomRole.ownership === 'CORPORATE') {
              corporateParentEscalations.push({
                cveId: finding.cveId,
                packageKey: finding.packageKey,
                installedVersion: finding.installedVersion,
                role: bomRole.role,
                severity,
                effectiveParentModel,
                reason: remRes?.summary || `Corporate ${bomRole.role} requires Platform-level parent POM upgrade (do NOT detach).`
              });
            }
          }
          transitionPhase(repoDir, finding.cveId, PHASES.PROPOSAL_READY);
          initialStatus = PHASES.PROPOSAL_READY;
        }
      } else if (effectiveRoute.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
        workKind = 'MAJOR_UPGRADE';
        if (bomRole?.isBomOrParent) {
          lockedParents.push({
            cveId: finding.cveId,
            packageKey: finding.packageKey,
            version: finding.installedVersion,
            role: bomRole.role,
            ownership: bomRole.ownership,
            track: effectiveRoute.track
          });
        }
        initialStatus = PHASES.IMPACT_ASSESSED;
      } else {
        workKind = 'NO_FIX';
        if (bomRole?.isBomOrParent) {
          lockedParents.push({
            cveId: finding.cveId,
            packageKey: finding.packageKey,
            version: finding.installedVersion,
            role: bomRole.role,
            ownership: bomRole.ownership,
            track: effectiveRoute.track
          });
          if (bomRole.ownership === 'CORPORATE') {
            corporateParentEscalations.push({
              cveId: finding.cveId,
              packageKey: finding.packageKey,
              installedVersion: finding.installedVersion,
              role: bomRole.role,
              severity
            });
            bomContext = {
              ...(bomContext || {}),
              corporateParentEscalation: true,
              doNotDetachWarning:
                'Do NOT detach from internal corporate parent POM (preserves Nexus repos, Sonar/Checkstyle plugins, and HKMA audit compliance). Escalate to Platform Team while applying binary-compatible tactical child overrides.'
            };
            registerCve(repoDir, { cveId: finding.cveId, bomContext });
          }
        }
        initialStatus = PHASES.PROPOSAL_READY;
      }
      route.track = effectiveRoute.track;
      route.targetVersion = effectiveRoute.targetVersion;
    } catch (err) {
      workKind = 'ERROR_BEST_EFFORT';
      cveError = err.message;
      initialStatus = 'ERROR_BEST_EFFORT';
    }

    plannedWorkItems.push({
      ...item,
      effectiveRoute,
      bomContext,
      cveQuarantined,
      quarantineRecovery,
      workKind,
      remRes,
      subsumption,
      compatCheck,
      cveError,
      status: initialStatus,
      scaRescanCleared: false
    });
  }

  // Single Batched Post-Patch Manifest Rescan (1 inventory() + 1 batched normalizeScaInput() + 1 state.json write!)
  const patchedItems = plannedWorkItems.filter((w) => w.workKind === 'QUICK_WIN_PATCHED');
  if (patchedItems.length > 0) {
    const batchedPostInv = await det.adapter.inventory(repoDir, { skipMavenExec: skipBuildExec });
    const rescanFindings = normalizeScaInput(
      patchedItems.map((w) => ({ cveId: w.finding.cveId, packageKey: w.finding.packageKey })),
      {
        format: 'csv',
        repoInventory: batchedPostInv,
        overlayDir: getStateDir(repoDir)
      }
    );
    withStateTransaction(repoDir, () => {
      for (let i = 0; i < patchedItems.length; i++) {
        const w = patchedItems[i];
        const rescanFinding = rescanFindings[i] || {};
        const minFixed = rescanFinding.fixedVersions?.length
          ? [...rescanFinding.fixedVersions].sort(compareVersions)[0]
          : w.effectiveRoute.targetVersion;
        const cleared =
          w.remRes.remediationMode === 'BOM_FAMILY_PROPERTY_OVERRIDE' ||
          w.remRes.remediationMode === 'BOM_FAMILY_IMPORT_OVERRIDE' ||
          !rescanFinding.installedVersion ||
          rescanFinding.installedVersion === 'managed' ||
          (minFixed ? compareVersions(rescanFinding.installedVersion, minFixed) >= 0 : true);
        w.scaRescanCleared = cleared;
        if (cleared) {
          transitionPhase(repoDir, w.finding.cveId, PHASES.VERIFIED);
          transitionPhase(repoDir, w.finding.cveId, PHASES.EVIDENCE_READY);
          w.status = PHASES.EVIDENCE_READY;
        }
      }
    });
  }

  // Wave 2: Execute matching Tier-0.5 deterministic AST codemods INSIDE Lane 3 BEFORE verifyBuild
  // so verifyBuild compiles & tests the codemodded call sites directly (instead of post-build)!
  const lane3CodemodResults = [];
  if (allowAutoCodemod) {
    for (const w of plannedWorkItems) {
      if (w.workKind === 'MAJOR_UPGRADE' && w.effectiveRoute?.targetVersion) {
        const matched = findDeterministicCodemodRecipe({
          ecosystem: det.ecosystem,
          packageKey: w.finding.packageKey,
          installedVersion: w.finding.installedVersion,
          targetVersion: w.effectiveRoute.targetVersion,
          ledger
        });
        if (matched) {
          try {
            const cm = await executeDeterministicCodemod({
              repoDir,
              ecosystem: det.ecosystem,
              packageKey: w.finding.packageKey,
              installedVersion: w.finding.installedVersion,
              targetVersion: w.effectiveRoute.targetVersion,
              cveId: w.finding.cveId,
              dryRun: false,
              playbookDir,
              ledger
            });
            lane3CodemodResults.push({ cveId: w.finding.cveId, ...cm });
            const touchedFiles = cm.filesModified || cm.modifiedFiles || [];
            if (cm.applied && touchedFiles.length > 0) {
              manifestChangesCount += 1;
            }
          } catch (err) {
            lane3CodemodResults.push({ cveId: w.finding.cveId, applied: false, error: err.message });
          }
        }
      }
    }
  }

  // Level-2 RSI "Shoot Straight With the Most Effective Trajectory" + Pre-Pass-1 Proactive Companion Alignment:
  // Resolves the highest-effectiveness verified trajectory at 0 LLM tokens, enforces the hard NEVER-REPEAT
  // anti-repeat failure blocklist, and applies validated same-major non-quarantined EOL-safe companion bumps
  // BEFORE Pass 1 so the harness jumps straight to the proven winning trajectory!
  const appliedProactiveRecipes = [];
  let optimalTrajectoryFastPath = null;
  if (
    applyQuickWins &&
    manifestChangesCount > 0 &&
    patchedItems.length > 0 &&
    (ledger?.memory?.resolveOptimalTrajectoryFastPath || ledger?.memory?.recallHighConfidenceProactiveRecipes)
  ) {
    try {
      const patchedPkgs = Array.from(new Set(patchedItems.map((w) => w.finding.packageKey).filter(Boolean)));
      const alreadyPatchedByPkg = new Map(
        patchedItems
          .filter((w) => w.finding?.packageKey && w.effectiveRoute?.targetVersion)
          .map((w) => [String(w.finding.packageKey).toLowerCase(), w.effectiveRoute.targetVersion])
      );
      const invVerByPkg = new Map();
      for (const comp of inv?.components || []) {
        const key = comp.group ? `${comp.group}:${comp.name}` : comp.name;
        if (key && isConcreteVersion(comp.version)) invVerByPkg.set(key.toLowerCase(), comp.version);
      }
      const fastPath =
        typeof ledger.memory.resolveOptimalTrajectoryFastPath === 'function'
          ? ledger.memory.resolveOptimalTrajectoryFastPath({
              ecosystem: det.ecosystem,
              packageKeys: patchedPkgs,
              orgUnit: orgUnit || sdlcContext?.orgUnit || 'default-org',
              applicationId: applicationId || appName,
              minConfidence: 0.90
            })
          : null;
      const blockedPairsSet = new Set(
        (fastPath?.antiRepeatBlocklist?.blockedVersionPairs || []).map((p) => String(p).toLowerCase())
      );
      if (fastPath) {
        optimalTrajectoryFastPath = {
          shootStraight: Boolean(fastPath.shootStraight),
          bestStrategyId: fastPath.bestStrategy?.strategyId || null,
          bestAction: fastPath.bestAction || null,
          bestCodemodRuleId: fastPath.bestCodemod?.ruleId || null,
          antiRepeatBlockedCount: fastPath.antiRepeatBlocklist?.totalBlocked || 0,
          rationale: fastPath.rationale
        };
      }
      const recalledProactive =
        typeof ledger.memory.recallHighConfidenceProactiveRecipes === 'function'
          ? ledger.memory.recallHighConfidenceProactiveRecipes({
              ecosystem: det.ecosystem,
              packageKeys: patchedPkgs,
              orgUnit: orgUnit || sdlcContext?.orgUnit || 'default-org',
              applicationId: applicationId || appName,
              minConfidence: 0.90,
              minSuccesses: 3,
              maxRecipes: 3
            })
          : [];
      const seenRecipeIds = new Set();
      const proactiveCandidates = [];
      for (const rec of [...(fastPath?.proactiveRecipes || []), ...recalledProactive]) {
        if (!rec?.strategyId || seenRecipeIds.has(rec.strategyId)) continue;
        seenRecipeIds.add(rec.strategyId);
        proactiveCandidates.push(rec);
      }
      for (const rec of proactiveCandidates) {
        const changes = rec.executableRecipe?.changes || [];
        const validatedChanges = [];
        let allSafe = changes.length > 0;
        for (const ch of changes) {
          const pkg = String(ch.packageKey || '').trim();
          const ver = String(ch.targetVersion || '').trim();
          const normPkg = pkg.toLowerCase();
          if (!pkg || !isConcreteVersion(ver)) {
            allSafe = false;
            break;
          }
          if (blockedPairsSet.has(`${normPkg}@${ver}`)) {
            allSafe = false;
            break;
          }
          if (alreadyPatchedByPkg.get(normPkg) === ver) continue;
          if (quarantineRegistry?.isQuarantined?.(pkg, ver)) {
            allSafe = false;
            break;
          }
          // GR-007 same-major boundary check against known installed version
          const baseVer = invVerByPkg.get(normPkg) || null;
          if (baseVer) {
            const fromMaj = parseVersion(baseVer)?.major;
            const toMaj = parseVersion(ver)?.major;
            if (fromMaj != null && toMaj != null && toMaj !== fromMaj) {
              allSafe = false;
              break;
            }
          }
          // GR-009 EOL horizon fence
          const eolCheck = evaluateEolHorizon(pkg, ver, { referenceDate, minEolMonths, eolCatalog: preloadedEolCatalog });
          if (eolCheck && eolCheck.safe === false) {
            allSafe = false;
            break;
          }
          // Internal Nexus availability fence when Nexus inventory was queried
          const nxInfo =
            nexusResults.get(`${det.ecosystem || ''}::${normPkg}`) ||
            nexusResults.get(normPkg) ||
            null;
          if (nxInfo?.queried) {
            if ((nxInfo.quarantinedVersions || []).includes(ver)) {
              allSafe = false;
              break;
            }
            if (Array.isArray(nxInfo.availableVersions) && nxInfo.availableVersions.length > 0 && !nxInfo.availableVersions.includes(ver)) {
              allSafe = false;
              break;
            }
          }
          validatedChanges.push({ packageKey: pkg, targetVersion: ver });
        }

        if (allSafe && validatedChanges.length > 0 && typeof det.adapter?.remediate === 'function') {
          const beforeProactive = captureManifestSnapshot(repoDir, [], repoMap);
          try {
            const appliedList = [];
            for (const ch of validatedChanges) {
              const r = await det.adapter.remediate(repoDir, {
                action: 'UPDATE_VERSION',
                cveId: `PROACTIVE-RECIPE-${rec.strategyId}`,
                packageKey: ch.packageKey,
                targetVersion: ch.targetVersion,
                overrideMode: 'DEPENDENCY_MANAGEMENT',
                temporaryComment: `FOSS-REMEDIATOR PROACTIVE FLEET COMPANION ALIGNMENT (${rec.strategyId})`
              });
              if (r?.applied) {
                appliedList.push(ch);
                alreadyPatchedByPkg.set(ch.packageKey.toLowerCase(), ch.targetVersion);
              }
            }
            if (appliedList.length > 0) {
              manifestChangesCount += appliedList.length;
              appliedProactiveRecipes.push({
                strategyId: rec.strategyId,
                title: rec.title,
                confidence: rec.confidence,
                changes: appliedList
              });
            }
          } catch {
            // Roll back partial proactive edits cleanly on adapter error
            for (const [rel, content] of beforeProactive.entries()) {
              fs.writeFileSync(path.join(repoDir, rel), content, 'utf8');
            }
          }
        }
      }
    } catch {
      // non-fatal: proceed with normal Pass 1 build
    }
  }

  const preliminaryCves = plannedWorkItems.map((w) => ({
    repoUrl,
    appName,
    ecosystem: det.ecosystem,
    branch,
    cveId: w.finding.cveId,
    packageKey: w.finding.packageKey,
    installedVersion: w.finding.installedVersion,
    targetVersion: w.effectiveRoute.targetVersion,
    severity: w.severity,
    track: w.effectiveRoute.track,
    status: w.status,
    cleared: CLEARED_PHASES.has(w.status),
    prReady: CLEARED_PHASES.has(w.status),
    baselineQuarantined: w.cveQuarantined
  }));

  // Mandatory best-effort post-remediation build & test verification (NEVER just static verification — NEVER blocks report generation!)
  let buildStatus = 'BUILD_NOT_EXECUTED_UNVERIFIED';
  let buildDetail = 'Build verification was explicitly skipped (verifyBuild=false); static checks alone are NEVER sufficient for merge approval.';
  let buildVerified = false;
  let buildAttempted = false;
  let buildExitCode = null;
  let buildDurationMs = 0;
  let buildLogPath = baselineLogPath;
  let postCompileLogPath = null;
  let buildRecovery = null;

  // Zero-Patch Double-Build Elimination (preserves STOP-003/GR-003!):
  // If 0 manifest edits were applied AND a REAL native baseline build ALREADY passed cleanly
  // (never reusing a blueprint-only no-test-script pass!), reuse that verified baseline evidence!
  const canReuseVerifiedBaseline =
    manifestChangesCount === 0 &&
    baselineBuildPassed === true &&
    !baselineOut.baselineBlueprintOnly &&
    !hasDownstreamDependents &&
    !postBuildProbe;

  if (canReuseVerifiedBaseline) {
    buildAttempted = true;
    buildVerified = true;
    buildExitCode = 0;
    buildDurationMs = baselineOut.durationMs || 0;
    buildStatus = 'BUILD_PASSED';
    buildDetail = 'Reused verified native baseline build & tests (0 manifest changes applied).';
    progress?.appStage({
      appName,
      stage: 'BUILD_RESULT',
      detail: `BUILD_PASSED (reused verified baseline, 0 manifest edits)`
    });
  } else if (typeof effectivePostBuildProbe === 'function') {
    buildAttempted = true;
    progress?.appStage({
      appName,
      stage: 'POST_REMEDIATION_BUILD',
      detail: `${det.ecosystem} native build & tests${replayedLearnedRuntime ? ` [DNA:${replayedLearnedRuntime.runtimeKind}@${replayedLearnedRuntime.version}]` : ''}${replayedSandboxExclusions ? ` [DNA:${replayedSandboxExclusions.strategy}]` : ''}`
    });
    const postStart = Date.now();
    try {
      const pass1RuntimeEnv = replayedSandboxExclusions
        ? { ...activeRuntimeEnv, ...(replayedSandboxExclusions.extraEnv || {}) }
        : activeRuntimeEnv;
      const pass1ExtraMavenArgs = replayedSandboxExclusions?.extraMavenArgs?.length
        ? replayedSandboxExclusions.extraMavenArgs
        : undefined;
      const pass1ExtraTestArgs = replayedSandboxExclusions?.extraTestArgs?.length
        ? replayedSandboxExclusions.extraTestArgs
        : undefined;
      let postRes = await effectivePostBuildProbe({
        repoUrl,
        appName,
        repoDir,
        ecosystem: det.ecosystem,
        cves: preliminaryCves,
        runtimeEnv: pass1RuntimeEnv,
        ...(pass1ExtraMavenArgs ? { extraMavenArgs: pass1ExtraMavenArgs } : {}),
        ...(pass1ExtraTestArgs ? { extraTestArgs: pass1ExtraTestArgs } : {}),
        ...(replayedLearnedRuntime || replayedSandboxTestFilter
          ? {
              repoDnaReplay: {
                learnedRuntime: replayedLearnedRuntime,
                learnedSandboxTestFilter: replayedSandboxTestFilter
              }
            }
          : {}),
        signal
      });
      buildDurationMs = postRes?.durationMs ?? Date.now() - postStart;
      buildExitCode = postRes?.exitCode ?? (postRes?.passed ? 0 : 1);
      buildLogPath = postRes?.logPath || buildLogPath;
      postCompileLogPath = postRes?.buildLogPath || null;

      // Enforce STOP-003 even when replaying a Repo DNA learnedSandboxTestFilter on Pass 1!
      let pass1Passed = Boolean(postRes?.passed);
      if (pass1Passed && replayedSandboxExclusions) {
        const dnaStop003 = verifyStop003AfterAdaptiveSkip(postRes);
        if (!dnaStop003.allowed) {
          pass1Passed = false;
          postRes = {
            ...postRes,
            passed: false,
            error: dnaStop003.reason
          };
          replayedSandboxExclusions = null;
        }
      }

      if (pass1Passed) {
        buildVerified = true;
        if (replayedSandboxExclusions && replayedSandboxTestFilter) {
          buildStatus = 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP';
          buildDetail = `Pass 1 unit & CVE tests passed directly via Repo DNA learned sandbox external-test filter (${replayedSandboxExclusions.strategy}).`;
          discoveredWinningSandboxFilter = {
            ...replayedSandboxTestFilter,
            stop003Verified: true
          };
          buildRecovery = {
            recovered: true,
            recoveredBy: 'REPO_DNA_SANDBOX_FILTER_PASS1_REPLAY',
            buildStatus: 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP',
            adaptiveExternalTestsSkipped: {
              strategy: replayedSandboxExclusions.strategy,
              signals: replayedSandboxTestFilter.signals || [],
              skippedExternalTests: replayedSandboxTestFilter.skippableExternalTests || [],
              excludedPatterns: replayedSandboxExclusions.excludedPatterns || [],
              stop003Verified: true,
              replayedFromRepoDna: true,
              testsExecuted: postRes?.testsExecuted ?? null
            }
          };
        } else {
          buildStatus = detectedQuarantine?.quarantined
            ? 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK'
            : 'BUILD_PASSED';
          buildDetail = String(postRes.output || 'Native build and regression tests passed.').slice(0, 300);
        }
        if (replayedLearnedRuntime) {
          discoveredWinningRuntime = {
            runtimeKind: replayedLearnedRuntime.runtimeKind,
            version: replayedLearnedRuntime.version
          };
        }
      } else {
        buildVerified = false;
        const postQ = detectNexusQuarantine({
          output: postRes?.output || '',
          errorMessage: postRes?.error || '',
          ecosystem: det.ecosystem
        });
        if (postQ.quarantined) {
          quarantineRegistry?.recordFromBuildLog?.({
            ecosystem: det.ecosystem,
            output: postRes?.output || '',
            errorMessage: postRes?.error || ''
          });
        }
        buildStatus = postQ.quarantined ? 'BUILD_BLOCKED_QUARANTINE' : 'BUILD_FAILED';
        buildDetail = String(postRes?.error || postRes?.output || 'Build failed after best-effort Quick Wins.').slice(0, 300);

        // Adaptive Runtime Switch & Adaptive Build Timeout (ALWAYS active even outside OODA mode —
        // never falsely treat a JDK mismatch or slow-repo build timeout as a terminal code failure!)
        let effectivePostRes = postRes;
        if (!enableDynamicOodaLoop && typeof architectCallback !== 'function') {
          const isBuildTimeout = (r) =>
            Boolean(
              r?.timedOut ||
                r?.exitCode === 124 ||
                /timed?\s*out|stalled with no output|APP_TIMEOUT|exceeded hard ceiling/i.test(`${r?.error || ''}\n${r?.output || ''}`)
            );
          const rtRec = await attemptAdaptiveRuntimeRecovery({
            failedRes: effectivePostRes,
            stageLabel: 'POST_BUILD',
            probeFn: (nextEnv) =>
              effectivePostBuildProbe({
                repoUrl,
                appName,
                repoDir,
                ecosystem: det.ecosystem,
                cves: preliminaryCves,
                runtimeEnv: nextEnv,
                timeoutMs: effectiveBuildTimeoutMs,
                signal
              })
          });
          if (rtRec.recovered && rtRec.switchedRuntime) {
            buildVerified = true;
            buildStatus = 'BUILD_PASSED_AFTER_RUNTIME_SWITCH';
            buildDetail = `Auto-switched scoped ${rtRec.switchedRuntime.selectedRuntime.runtimeKind} runtime to ${rtRec.switchedRuntime.version} (${rtRec.switchedRuntime.selectedRuntime.home}; source=${rtRec.switchedRuntime.source}) and passed native build & tests.`;
            buildExitCode = 0;
            effectivePostRes = rtRec.res;
          } else if (rtRec.res) {
            effectivePostRes = rtRec.res;
          }

          if (!buildVerified && isBuildTimeout(effectivePostRes) && Number(maxAdaptiveTimeoutRetries) > 0) {
            let curTimeout = effectiveBuildTimeoutMs;
            const mults = [1.5, 2.0];
            for (let ti = 0; ti < Math.min(Number(maxAdaptiveTimeoutRetries), mults.length); ti++) {
              curTimeout = Math.min(3_600_000, Math.max(curTimeout + 1000, Math.round(curTimeout * mults[ti])));
              progress?.appStage({ appName, stage: 'ADAPTIVE_TIMEOUT', detail: `Retry #${ti + 1} with expanded timeout ${curTimeout}ms` });
              const tRetry = await effectivePostBuildProbe({
                repoUrl,
                appName,
                repoDir,
                ecosystem: det.ecosystem,
                cves: preliminaryCves,
                runtimeEnv: activeRuntimeEnv,
                timeoutMs: curTimeout,
                adaptiveTimeoutAttempt: ti + 1,
                signal
              });
              if (tRetry?.passed) {
                buildVerified = true;
                buildStatus = 'BUILD_PASSED_AFTER_ADAPTIVE_TIMEOUT';
                buildDetail = `Build passed after adaptive timeout expansion to ${curTimeout}ms (attempt #${ti + 1}).`;
                buildExitCode = 0;
                effectivePostRes = tRetry;
                break;
              }
              effectivePostRes = tRetry;
              if (!isBuildTimeout(tRetry)) break;
            }
            if (!buildVerified && isBuildTimeout(effectivePostRes)) {
              buildStatus = 'BUILD_TIMEOUT_EXHAUSTED';
              buildDetail = `Build timed out even after adaptive timeout expansion to ${curTimeout}ms (distinct from compile/test code failure).`;
            }
          }

          // Adaptive Sandbox External / Cluster Test Skipping (GR-003 & STOP-003 Safe, 0 LLM tokens):
          // When sandboxed outbound connections block live DB/Kafka/Redis/Docker/cluster integration tests,
          // adaptively skip ONLY those external/cluster tests while preserving all unit & CVE tests!
          if (!buildVerified && buildStatus !== 'BUILD_TIMEOUT_EXHAUSTED' && buildStatus !== 'BUILD_BLOCKED_QUARANTINE') {
            const extDetect = detectSandboxExternalTestFailure({
              output: effectivePostRes?.output || '',
              errorMessage: effectivePostRes?.error || '',
              ecosystem: det.ecosystem
            });
            if (extDetect.isSandboxExternalFailure) {
              let nodeTestScript = '';
              if (det.ecosystem === 'node-npm' && repoDir) {
                try {
                  const pkgJson = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
                  nodeTestScript = String(pkgJson?.scripts?.test || '');
                } catch {
                  // ignore
                }
              }
              const exclusions = buildAdaptiveSandboxTestExclusions({
                ecosystem: det.ecosystem,
                skippableExternalTests: extDetect.skippableExternalTests,
                testScript: nodeTestScript
              });
              progress?.appStage({
                appName,
                stage: 'ADAPTIVE_SANDBOX_TEST_SKIP',
                detail: `Skipping sandbox-blocked external/cluster tests via ${exclusions.strategy}`
              });
              const extRetry = await effectivePostBuildProbe({
                repoUrl,
                appName,
                repoDir,
                ecosystem: det.ecosystem,
                cves: preliminaryCves,
                runtimeEnv: { ...activeRuntimeEnv, ...exclusions.extraEnv },
                extraMavenArgs: exclusions.extraMavenArgs,
                extraTestArgs: exclusions.extraTestArgs,
                timeoutMs: effectiveBuildTimeoutMs,
                signal
              });
              const stop003Check = verifyStop003AfterAdaptiveSkip(extRetry);
              if (stop003Check.allowed) {
                buildVerified = true;
                buildStatus = 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP';
                buildDetail = `Unit & CVE tests passed after adaptively skipping sandbox-blocked external/cluster tests (${exclusions.strategy}; signals: ${extDetect.signals.join(', ')}).`;
                buildExitCode = 0;
                discoveredWinningSandboxFilter = {
                  strategy: exclusions.strategy,
                  skippableExternalTests: extDetect.skippableExternalTests,
                  signals: extDetect.signals,
                  stop003Verified: true
                };
                effectivePostRes = extRetry;
                buildRecovery = {
                  recovered: true,
                  recoveredBy: 'ADAPTIVE_SANDBOX_EXTERNAL_TEST_SKIP',
                  buildStatus: 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP',
                  adaptiveExternalTestsSkipped: {
                    strategy: exclusions.strategy,
                    signals: extDetect.signals,
                    skippedExternalTests: extDetect.skippableExternalTests,
                    excludedPatterns: exclusions.excludedPatterns,
                    stop003Verified: true,
                    testsExecuted: extRetry?.testsExecuted ?? null
                  }
                };
              } else {
                effectivePostRes = extRetry || effectivePostRes;
              }
            }
          }
        }

        // Dynamic LLM-Reasoned OODA Loop (when architectCallback / enableDynamicOodaLoop is active)
        // OR Thoughtworks 4-Stage Best-Effort Build-Failure Recovery:
        if (!buildVerified && (enableDynamicOodaLoop || typeof architectCallback === 'function')) {
          const oodaActiveCves = plannedWorkItems.map((w) => ({
            cveId: w.finding.cveId,
            packageKey: w.finding.packageKey,
            installedVersion: w.finding.installedVersion,
            targetVersion: w.effectiveRoute.targetVersion,
            track: w.effectiveRoute.track,
            minFixFloor: w.nexusReconciliation?.minSameMajorFixFloor || w.effectiveRoute.targetVersion || null
          }));
          buildRecovery = await runDynamicRemediationLoop({
            repoDir,
            applicationId: applicationId || appName,
            appName,
            orgUnit: orgUnit || sdlcContext?.orgUnit || 'default-org',
            ecosystem: det.ecosystem,
            snapshotDate: referenceDate,
            adapter: det.adapter,
            activeCves: oodaActiveCves,
            initialBuildResult: effectivePostRes,
            prePatchSnapshot,
            buildTimeoutMs: effectiveBuildTimeoutMs,
            maxAdaptiveTimeoutRetries,
            installedJdks,
            installedRuntimesByKind,
            initialRuntimeEnv: activeRuntimeEnv,
            buildProbe: (meta) =>
              effectivePostBuildProbe({
                repoUrl,
                appName,
                repoDir,
                ecosystem: det.ecosystem,
                cves: preliminaryCves,
                timeoutMs: meta?.timeoutMs ?? effectiveBuildTimeoutMs,
                runtimeEnv: meta?.runtimeEnv ?? activeRuntimeEnv,
                recoveryMeta: meta,
                signal
              }),
            nexusUrl: offline ? null : nexusUrl,
            nexusUrls: offline ? null : discoveredInternalNexusUrls.length > 0 ? discoveredInternalNexusUrls : nexusUrls,
            nexusVersionMap,
            nexusCache,
            nexusResultsByKey: nexusResults,
            ...(maxBisectRounds != null ? { maxBisectRounds } : {}),
            ...(maxBisectDurationMs != null ? { maxBisectDurationMs } : {}),
            sealedBaselineFiles: existingTestFiles,
            ledger,
            repoMap,
            architectCallback,
            remediatorCallback,
            sdlcContext,
            minEolMonths,
            referenceDate,
            progress
          });
          if (buildRecovery?.recovered) {
            buildVerified = true;
            buildStatus = buildRecovery.buildStatus || 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT';
            buildDetail = `Recovered via dynamic OODA loop (${buildRecovery.recoveredBy || buildRecovery.finalStrategyState})`;
            buildExitCode = 0;
            if (buildRecovery.buildStatus === 'BUILD_PASSED_AFTER_RUNTIME_SWITCH' && buildRecovery.selectedRuntime) {
              discoveredWinningRuntime = {
                runtimeKind: buildRecovery.selectedRuntime.runtimeKind,
                version: buildRecovery.selectedRuntime.version
              };
            }
            if (
              buildRecovery.buildStatus === 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP' &&
              buildRecovery.adaptiveExternalTestsSkipped?.stop003Verified
            ) {
              discoveredWinningSandboxFilter = {
                strategy: buildRecovery.adaptiveExternalTestsSkipped.strategy,
                skippableExternalTests: buildRecovery.adaptiveExternalTestsSkipped.skippedExternalTests || [],
                signals: buildRecovery.adaptiveExternalTestsSkipped.signals || [],
                stop003Verified: true
              };
            }
            if (buildRecovery.updatedTargetVersions) {
              for (const [cid, newVer] of Object.entries(buildRecovery.updatedTargetVersions)) {
                const pw = plannedWorkItems.find((w) => w.finding.cveId === cid);
                if (pw) pw.effectiveRoute.targetVersion = newVer;
                const pc = preliminaryCves.find((c) => c.cveId === cid);
                if (pc) pc.targetVersion = newVer;
              }
            }
          } else if (buildRecovery?.buildStatus === 'BUILD_TIMEOUT_EXHAUSTED') {
            buildVerified = false;
            buildStatus = 'BUILD_TIMEOUT_EXHAUSTED';
            buildDetail = `Build timed out after adaptive extensions up to ${buildRecovery.adaptedBuildTimeoutMs || effectiveBuildTimeoutMs}ms.`;
          } else if (buildRecovery?.partialQuickWinsPreserved) {
            buildVerified = true;
            buildStatus = 'BUILD_PASSED_PARTIAL_QUICK_WINS';
            buildExitCode = 0;
            const breakingSet = new Set([
              ...(buildRecovery.breakingCveIds || []),
              ...(buildRecovery.escalatedTrackDCves || []).map((e) => e.cveId).filter(Boolean)
            ]);
            for (const pw of plannedWorkItems) {
              if (breakingSet.has(pw.finding.cveId)) {
                pw.status = 'ESCALATED_BUILD_FAILURE';
                pw.workKind = 'ERROR_BEST_EFFORT';
                pw.cveError = 'Isolated breaking CVE during dynamic OODA pivot';
              }
            }
            for (const pc of preliminaryCves) {
              if (breakingSet.has(pc.cveId)) {
                pc.status = 'ESCALATED_BUILD_FAILURE';
                pc.cleared = false;
                pc.prReady = false;
              }
            }
          }
        } else if (!buildVerified && buildStatus !== 'BUILD_TIMEOUT_EXHAUSTED' && enableBuildRecovery) {
          const recoveryAppliedCves = plannedWorkItems.map((w) => ({
            cveId: w.finding.cveId,
            packageKey: w.finding.packageKey,
            installedVersion: w.finding.installedVersion,
            targetVersion: w.effectiveRoute.targetVersion,
            track: w.effectiveRoute.track,
            patched: w.workKind === 'QUICK_WIN_PATCHED',
            sameMajorCandidateLadder: w.nexusReconciliation?.sameMajorCandidateLadder || [],
            minSameMajorFixFloor: w.nexusReconciliation?.minSameMajorFixFloor || null,
            nexusQuarantinedVersions: w.nexusReconciliation?.nexusQuarantinedVersions || [],
            nexusInfo: w.nexusInfo || null,
            importPrefixes: w.finding.importPrefixes || []
          }));
          buildRecovery = await runBestEffortBuildRecovery({
            repoDir,
            appName,
            ecosystem: det.ecosystem,
            adapter: det.adapter,
            appliedCves: recoveryAppliedCves,
            prePatchSnapshot,
            initialBuildResult: effectivePostRes,
            buildProbe: (meta) =>
              effectivePostBuildProbe({
                repoUrl,
                appName,
                repoDir,
                ecosystem: det.ecosystem,
                cves: preliminaryCves,
                recoveryMeta: meta,
                signal
              }),
            nexusResultsByKey: nexusResults,
            queryNexusFn: ({ ecosystem: eco, packageKey: pkg }) =>
              queryNexusAvailableVersions({
                ecosystem: eco || det.ecosystem,
                packageKey: pkg,
                nexusUrl: offline ? null : nexusUrl,
                nexusUrls: offline ? null : discoveredInternalNexusUrls.length > 0 ? discoveredInternalNexusUrls : nexusUrls,
                nexusVersionMap,
                baseDir: iqBaseDir,
                circuitBreaker: networkCircuitBreaker,
                signal,
                ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {}),
                cache: nexusCache
              }),
            quarantineRegistry,
            ledger,
            repoMap,
            reasonerCallback: buildRecoveryReasoner,
            maxHypotheses: maxRecoveryHypotheses,
            ...(maxBisectRounds != null ? { maxBisectRounds } : {}),
            ...(maxBisectDurationMs != null ? { maxBisectDurationMs } : {}),
            minEolMonths,
            referenceDate,
            progress
          });

          if (buildRecovery?.recovered) {
            buildVerified = true;
            buildStatus =
              buildRecovery.buildStatus ||
              (detectedQuarantine?.quarantined
                ? 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK'
                : 'BUILD_PASSED_AFTER_AUTO_RECOVERY');
            buildDetail = buildRecovery.buildDetail || buildDetail;
            buildExitCode = 0;
            if (buildRecovery.updatedTargetVersions) {
              for (const [cid, newVer] of Object.entries(buildRecovery.updatedTargetVersions)) {
                const pw = plannedWorkItems.find((w) => w.finding.cveId === cid);
                if (pw) pw.effectiveRoute.targetVersion = newVer;
                const pc = preliminaryCves.find((c) => c.cveId === cid);
                if (pc) pc.targetVersion = newVer;
              }
            }
          } else if (buildRecovery?.partialQuickWinsPreserved) {
            buildVerified = true;
            buildStatus = 'BUILD_PASSED_PARTIAL_QUICK_WINS';
            buildDetail = buildRecovery.buildDetail || buildDetail;
            buildExitCode = 0;
            const breakingSet = new Set(buildRecovery.breakingCveIds || []);
            for (const pw of plannedWorkItems) {
              if (breakingSet.has(pw.finding.cveId)) {
                pw.status = 'ESCALATED_BUILD_FAILURE';
                pw.workKind = 'ERROR_BEST_EFFORT';
                pw.cveError = `Isolated breaking CVE during build-failure bisection (${buildRecovery.breakingDetails?.find((b) => b.cveId === pw.finding.cveId)?.error || 'build failed'})`;
              }
            }
            for (const pc of preliminaryCves) {
              if (breakingSet.has(pc.cveId)) {
                pc.status = 'ESCALATED_BUILD_FAILURE';
                pc.cleared = false;
                pc.prReady = false;
              }
            }
          }
        }
      }
    } catch (err) {
      buildDurationMs = Date.now() - postStart;
      buildExitCode = 1;
      buildVerified = false;
      buildStatus = 'BUILD_FAILED';
      buildDetail = err.message;
    }
    progress?.appStage({
      appName,
      stage: 'BUILD_RESULT',
      detail: `${buildStatus} (exit=${buildExitCode ?? '?'}, ${buildDurationMs}ms)`
    });
  } else if (detectedQuarantine?.quarantined) {
    // STOP-003 (Principle #8): NEVER fabricate buildVerified=true when verifyBuild=false (no real post-patch build ran!)
    buildAttempted = true;
    const stillQuarantined = preliminaryCves.some((c) => c.baselineQuarantined && !c.cleared);
    buildStatus = stillQuarantined ? 'BUILD_BLOCKED_QUARANTINE' : 'BUILD_NOT_EXECUTED_UNVERIFIED';
    buildVerified = false;
    buildDetail = stillQuarantined
      ? `Baseline quarantined by ${detectedQuarantine.vendor}; Quick Wins unblocked, remaining Track D/E item(s) still need Nexus unblock or waiver.`
      : `Baseline quarantined by ${detectedQuarantine.vendor}; Quick Wins were applied statically (verifyBuild=false) — real post-remediation build is still required before merge approval (STOP-003).`;
  } else if (baselineBuildFailed) {
    buildAttempted = true;
    buildVerified = false;
    buildStatus = 'BUILD_FAILED';
    buildDetail = baselineBuildDetail || 'Baseline build failed; best-effort fixes, impact analysis, and test proposals still generated.';
  }

  for (const rec of preliminaryCves) {
    if (!buildVerified && rec.track !== TRACKS.OPENVEX_NOT_AFFECTED) {
      rec.prReady = false;
    }
  }

  const bomSummary = inv.bomGraph
    ? {
        projectKey: inv.bomGraph.project?.group && inv.bomGraph.project?.name ? `${inv.bomGraph.project.group}:${inv.bomGraph.project.name}` : null,
        projectVersion: inv.bomGraph.project?.version || null,
        parent: inv.bomGraph.parent || null,
        parentChainDepth: effectiveParentModel?.parentChainDepth ?? (inv.bomGraph.parent ? 1 : 0),
        ancestorChain: effectiveParentModel?.ancestorChain || [],
        grandparents: effectiveParentModel?.grandparents || inv.bomGraph.grandparents || [],
        closestCorporateParent: effectiveParentModel?.closestCorporateParent || null,
        rootCorporateParent: effectiveParentModel?.rootCorporateParent || null,
        unresolvedAncestors: effectiveParentModel?.unresolvedAncestors || [],
        importedBoms: inv.bomGraph.importedBoms || [],
        javaVersion: effectiveParentModel?.effectiveJavaVersion ?? inv.bomGraph.javaVersion ?? null,
        springBootLine: effectiveParentModel?.effectiveSpringBootLine || null,
        waveIndex,
        upgradedBoms,
        lockedParents,
        subsumedCves,
        compatibilityBlockedCves,
        corporateParentEscalations,
        upstreamDependencies,
        parentReleaseContext,
        scmRepoUrl: effectiveParentModel?.scmRepoUrl || null
      }
    : null;

  // Level-2 Memory Hooks: Update Repo DNA (`memory_repo_profiles`), Proactive Recipes & Self-Healing Codemod Outcomes
  if (ledger?.memory && buildAttempted) {
    try {
      const effectiveAppIdForMem = applicationId || appName || repoUrl;
      ledger.memory.updateRepoProfile(effectiveAppIdForMem, {
        ecosystem: det.ecosystem,
        buildDurationMs,
        buildPassed: Boolean(buildVerified),
        passesToGreen: buildRecovery?.passesExecuted ? buildRecovery.passesExecuted + 1 : 1,
        ...(discoveredWinningRuntime ? { learnedRuntime: discoveredWinningRuntime } : {}),
        ...(replayedLearnedRuntime && !discoveredWinningRuntime && !buildVerified ? { clearLearnedRuntime: true } : {}),
        ...(discoveredWinningSandboxFilter ? { learnedSandboxTestFilter: discoveredWinningSandboxFilter } : {}),
        ...(replayedSandboxTestFilter && !discoveredWinningSandboxFilter && !buildVerified
          ? { clearLearnedSandboxTestFilter: true }
          : {}),
        knownParentBomKey: inv?.bomGraph?.parent?.packageKey || null,
        commitSha
      });
      // Bayesian self-healing feedback loop on proactively replayed fleet companion recipes
      for (const pr of appliedProactiveRecipes || []) {
        if (pr?.strategyId && typeof ledger.memory.recordStrategyReplayOutcome === 'function') {
          ledger.memory.recordStrategyReplayOutcome(pr.strategyId, { succeeded: Boolean(buildVerified) });
        }
      }
      // Feedback loop on any distilled codemods executed in Lane 3 (auto-quarantines breaking codemods!)
      for (const cm of lane3CodemodResults || []) {
        if (cm?.applied && cm?.ruleId) {
          ledger.memory.recordCodemodOutcome(cm.ruleId, { succeeded: Boolean(buildVerified) });
        }
      }
    } catch {
      // non-fatal memory update
    }
  }

  const expectedReviewReportPath = path.join(getStateDir(repoDir), 'HUMAN_REVIEW_REPORT.md');

  return {
    repoUrl,
    appName,
    ecosystem: det.ecosystem,
    repoDir,
    branch,
    waveIndex,
    status: 'COMPLETED',
    buildStatus,
    buildVerified,
    buildDetail,
    buildRecovery,
    rsiPerformanceReplay: {
      replayedLearnedRuntime,
      replayedSandboxTestFilter,
      appliedProactiveRecipes,
      discoveredWinningRuntime,
      discoveredWinningSandboxFilter,
      runtimeSwitchHistory
    },
    reviewReportPath: expectedReviewReportPath,
    bomSummary,
    bomGraph: inv.bomGraph || null,
    cves: preliminaryCves,
    durationMs: Date.now() - startedAt,
    _postScanContext: {
      startedAt,
      repoUrl,
      appName,
      applicationId,
      repoDir,
      branch,
      waveIndex,
      referenceDate,
      applyQuickWins,
      offline,
      det,
      repoMap,
      scanContext,
      inv,
      sdlcContext,
      iqEnriched,
      detectedQuarantine,
      baselineBuildPassed,
      buildStatus,
      verifyBuild,
      buildVerified,
      buildAttempted,
      buildExitCode,
      buildDurationMs,
      buildLogPath,
      postCompileLogPath,
      buildDetail,
      buildRecovery,
      testSynthesizer,
      reachabilityReasoner,
      trackEBlueprintReasoner,
      effectiveBaselineProbe,
      nexusUrl,
      nexusUrls,
      nexusVersionMap,
      nexusFetchImpl,
      nexusCache,
      minEolMonths,
      iqBaseDir,
      networkCircuitBreaker,
      bomSummary,
      lockedParents,
      subsumedCves,
      compatibilityBlockedCves,
      prePatchSnapshot,
      workspaceOutputRoot,
      emitTieredPrPackages,
      compressTieredPackages,
      removeOriginalAfterCompress,
      tier1Tests,
      tier2Tests,
      tier3Tests,
      tier2Files,
      tier3Files,
      tier2BuildProbe,
      tier3BuildProbe,
      trackDRemediatorCallback,
      tier2TestSynthesizerCallback,
      tier3TestSynthesizerCallback,
      plannedWorkItems,
      preliminaryCves,
      codemodResults: lane3CodemodResults,
      appliedProactiveRecipes,
      optimalTrajectoryFastPath,
      manifestChangesCount,
      playbookDir,
      ledger,
      runId,
      commitSha,
      progress,
      postRemediationScanFn,
      postScanIq,
      iqCoordinator,
      iqBaseUrl,
      iqScanExecutor,
      iqFetchImpl,
      signal,
      parallelTelemetry: {
        stageAWallMs,
        baselineDurationMs: baselineOut.durationMs,
        intelDurationMs: intelOut.durationMs,
        stageBWallMs
      }
    }
  };
}

/**
 * Lane 4 (`POST_REMEDIATION_SCAN`) decoupled concurrent finalizer:
 * Runs AFTER Lane 3 frees the heavy CPU/RAM build slot! Executes concurrently across apps:
 *   1. Post-remediation verification scan (optional live Sonatype IQ re-evaluation or custom `postRemediationScanFn`)
 *   2. 6-way parallel per-CVE Track D/E impact analysis, test plan/scaffold generation, OpenVEX & evidence writing
 *   3. Closed-loop SQLite graph learning + endpoint reachability subgraph persistence
 *   4. Guaranteed `HUMAN_REVIEW_REPORT.md` + per-CVE `DEEP_DIVE.md` generation
 */
export async function finalizeAppPostRemediationPhase(ctx) {
  const postScanStart = Date.now();
  const {
    startedAt,
    repoUrl,
    appName,
    applicationId,
    repoDir,
    branch,
    waveIndex,
    referenceDate,
    applyQuickWins,
    offline,
    det,
    repoMap,
    scanContext,
    inv,
    sdlcContext,
    iqEnriched,
    detectedQuarantine,
    baselineBuildPassed,
    buildStatus,
    verifyBuild = true,
    buildVerified,
    buildAttempted,
    buildExitCode,
    buildDurationMs,
    buildLogPath,
    postCompileLogPath,
    buildDetail,
    buildRecovery = null,
    testSynthesizer = null,
    reachabilityReasoner = null,
    trackEBlueprintReasoner = null,
    effectiveBaselineProbe = null,
    enableMutationCheck = false,
    strictMethodTraceability = false,
    nexusUrl = null,
    nexusUrls = null,
    nexusVersionMap = {},
    nexusFetchImpl = undefined,
    nexusCache = null,
    minEolMonths = 3,
    iqBaseDir = process.cwd(),
    networkCircuitBreaker = null,
    bomSummary,
    lockedParents,
    subsumedCves,
    compatibilityBlockedCves,
    plannedWorkItems,
    preliminaryCves,
    codemodResults = [],
    appliedProactiveRecipes = [],
    optimalTrajectoryFastPath = null,
    manifestChangesCount,
    playbookDir,
    ledger,
    commitSha,
    progress,
    postRemediationScanFn,
    postScanIq,
    iqCoordinator,
    iqBaseUrl,
    iqScanExecutor,
    iqFetchImpl,
    signal,
    parallelTelemetry
  } = ctx;

  progress?.appStage({
    appName,
    stage: 'POST_REMEDIATION_SCAN',
    detail: `${plannedWorkItems.length} CVE(s), patches=${manifestChangesCount}`
  });

  // Sub-branch P1: Optional Post-Remediation Verification Scan (live Sonatype IQ re-evaluation or custom hook)
  const runPostRemediationVerificationScan = async () => {
    const t0 = Date.now();
    const patchedCveIds = plannedWorkItems
      .filter((w) => w.workKind === 'QUICK_WIN_PATCHED' || w.workKind === 'SUBSUMED')
      .map((w) => w.finding.cveId);

    if (typeof postRemediationScanFn === 'function') {
      try {
        const customRes = await postRemediationScanFn({
          repoUrl,
          appName,
          applicationId: applicationId || appName,
          repoDir,
          ecosystem: det.ecosystem,
          manifestChangesCount,
          buildVerified,
          cves: preliminaryCves,
          signal
        });
        return {
          executed: true,
          source: customRes?.source || 'CUSTOM_POST_REMEDIATION_SCAN',
          manifestChangesCount,
          verifiedClearedCveIds: customRes?.verifiedClearedCveIds || patchedCveIds,
          remainingCveIds: customRes?.remainingCveIds || [],
          reportUrl: customRes?.reportUrl || null,
          durationMs: Date.now() - t0,
          warnings: customRes?.warnings || []
        };
      } catch (err) {
        return {
          executed: false,
          source: 'CUSTOM_POST_REMEDIATION_SCAN_ERROR',
          manifestChangesCount,
          verifiedClearedCveIds: [],
          remainingCveIds: patchedCveIds,
          reportUrl: null,
          durationMs: Date.now() - t0,
          warnings: [err.message]
        };
      }
    }

    // Optimization: Skip `--post-scan-iq` cleanly when patches === 0 (or when patches were not built/verified)!
    // Only rescan repos where manifest/source edits were actually applied and built.
    if (postScanIq && !offline && manifestChangesCount === 0) {
      return {
        executed: false,
        skipped: true,
        source: 'POST_SCAN_IQ_SKIPPED_ZERO_PATCHES',
        skipReason: 'ZERO_PATCHES_APPLIED',
        manifestChangesCount: 0,
        verifiedClearedCveIds: plannedWorkItems.filter((w) => CLEARED_PHASES.has(w.status)).map((w) => w.finding.cveId),
        remainingCveIds: plannedWorkItems.filter((w) => !CLEARED_PHASES.has(w.status)).map((w) => w.finding.cveId),
        reportUrl: null,
        durationMs: Date.now() - t0,
        warnings: []
      };
    }

    if (postScanIq && !offline && manifestChangesCount > 0 && verifyBuild && !buildVerified) {
      return {
        executed: false,
        skipped: true,
        source: 'POST_SCAN_IQ_SKIPPED_UNBUILT',
        skipReason: 'PATCHES_NOT_BUILT_OR_ROLLED_BACK',
        manifestChangesCount,
        verifiedClearedCveIds: [],
        remainingCveIds: plannedWorkItems.map((w) => w.finding.cveId),
        reportUrl: null,
        durationMs: Date.now() - t0,
        warnings: []
      };
    }

    if (postScanIq && !offline && manifestChangesCount > 0 && iqCoordinator && (iqBaseUrl || typeof iqScanExecutor === 'function')) {
      try {
        const rescan = await iqCoordinator.discoverForApplication({
          repoDir,
          repoUrl,
          ecosystem: det.ecosystem,
          applicationId: applicationId || appName,
          appName,
          iqServerUrl: iqBaseUrl,
          stage: 'build',
          mode: 'post-remediation',
          iqScanExecutor,
          iqFetchImpl,
          signal,
          offline: false
        });
        const stillInIq = new Set((rescan.discoveredRows || []).map((r) => String(r.cveId || '').toUpperCase()));
        return {
          executed: true,
          source: rescan.discoverySource || 'SONATYPE_IQ_POST_REMEDIATION_SCAN',
          manifestChangesCount,
          verifiedClearedCveIds: patchedCveIds.filter((id) => !stillInIq.has(String(id).toUpperCase())),
          remainingCveIds: Array.from(stillInIq),
          reportId: rescan.reportId || null,
          reportUrl: rescan.reportUrl || null,
          durationMs: Date.now() - t0,
          warnings: rescan.warnings || []
        };
      } catch (err) {
        return {
          executed: false,
          source: 'SONATYPE_IQ_POST_REMEDIATION_SCAN_ERROR',
          manifestChangesCount,
          verifiedClearedCveIds: [],
          remainingCveIds: patchedCveIds,
          reportUrl: null,
          durationMs: Date.now() - t0,
          warnings: [err.message]
        };
      }
    }

    return {
      executed: true,
      source: 'BATCHED_MANIFEST_RESCAN',
      manifestChangesCount,
      verifiedClearedCveIds: plannedWorkItems.filter((w) => CLEARED_PHASES.has(w.status)).map((w) => w.finding.cveId),
      remainingCveIds: plannedWorkItems.filter((w) => !CLEARED_PHASES.has(w.status)).map((w) => w.finding.cveId),
      reportUrl: null,
      durationMs: Date.now() - t0,
      warnings: []
    };
  };

  // Sub-branch P2: Parallel Per-CVE Scrutiny, Test Scaffolding & Evidence Bundle Generation (16-way bounded concurrency)
  // Pre-build code-graph.sqlite, test exemplar, and read state.json ONCE per app before the 16-way CVE loop!
  const cachedStateSnapshot = loadState(repoDir);
  const needsDeepScrutiny = plannedWorkItems.some(
    (w) => w.workKind === 'MAJOR_UPGRADE' || (w.workKind !== 'ERROR_BEST_EFFORT' && w.workKind !== 'ACTIVE_WAIVER' && w.workKind !== 'OPEN_PR' && w.workKind !== 'SUBSUMED' && w.workKind !== 'OPENVEX' && w.workKind !== 'QUICK_WIN_PATCHED' && w.workKind !== 'QUICK_WIN_MANUAL')
  );
  let codeGraphPrebuilt = false;
  let precomputedTestExemplar = undefined;
  if (needsDeepScrutiny && repoDir && fs.existsSync(repoDir)) {
    const [cgOk, exemplar] = await Promise.all([
      buildCodeGraphSqliteAsync(repoDir, { ecosystem: det.ecosystem })
        .then(() => true)
        .catch(() => false),
      Promise.resolve()
        .then(() => extractExistingTestExemplar(repoDir, repoMap, { maxChars: 1600 }))
        .catch(() => null)
    ]);
    codeGraphPrebuilt = cgOk;
    precomputedTestExemplar = exemplar;
  }
  const pendingStateUpdates = [];
  const runPerCveEvidenceAndScrutiny = async () =>
    mapWithConcurrency(plannedWorkItems, 16, async (w) => {
      const {
        finding,
        reach,
        effectiveRoute,
        severity,
        csvRow,
        advisoryInfo,
        nexusReconciliation,
        iqMinMeta,
        iqAdvisory,
        bomRole,
        graphContext,
        bomContext,
        cveQuarantined,
        quarantineRecovery,
        workKind,
        remRes,
        subsumption
      } = w;

      let resolvedGoldenReplacement = null;
      const slice = queryDependencySlice(repoMap, {
        repoDir,
        importPrefixes: finding.importPrefixes || [],
        symbolPatterns: finding.vulnerableSymbols || [],
        maxTokens: 1500,
        scanContext
      });
      const architecturalImpact = computeArchitecturalImpact({
        repoMap,
        slice,
        reachability: reach,
        finding,
        track: effectiveRoute.track
      });

      let status = w.status;
      let vexPath = null;
      let proposalPath = null;
      let evidencePath = null;
      let confidenceScore = null;
      let cveTestConfidence = null;
      let cveTestSynthesis = null;
      let cveTestPlan = null;
      let cveMutationCheck = null;
      let cveBehavioralParityMatrix = null;
      let recommendedAction = '';
      let cveError = w.cveError;
      let cvePlaybookInfo = null;

      try {
        if (workKind === 'ERROR_BEST_EFFORT') {
          status = 'ERROR_BEST_EFFORT';
          recommendedAction = `Best-effort step encountered error (${cveError}); review manually`;
        } else if (workKind === 'ACTIVE_WAIVER') {
          status = 'DEFERRED_ACTIVE_WAIVER';
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: effectiveRoute.targetVersion,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            bomContext,
            architecturalImpact,
            summary: `Deferred under active ExceptionWaiver ${graphContext.activeWaiver.waiverId} (expires ${graphContext.activeWaiver.expiryDate}); skipped redundant patch execution. Auto-reopens on expiry (ONT-C06).`
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction = `Deferred under active waiver ${graphContext.activeWaiver.waiverId} (expires ${graphContext.activeWaiver.expiryDate})`;
        } else if (workKind === 'OPEN_PR') {
          status = 'PR_IN_FLIGHT';
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: effectiveRoute.targetVersion,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            bomContext,
            architecturalImpact,
            summary: `Remediation PR already OPEN (${graphContext.openPr.url}); skipped duplicate patch/PR generation.`
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction = `Review/merge existing open PR (${graphContext.openPr.url})`;
        } else if (workKind === 'SUBSUMED') {
          status = PHASES.EVIDENCE_READY;
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: subsumption.resolvedVersion,
            track: TRACKS.MINOR_OR_PATCH_UPGRADE,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            remediationMode: 'SUBSUMED_BY_PARENT_UPGRADE',
            bomContext,
            architecturalImpact,
            oracles: {
              subsumedByParentBom: `${subsumption.byParent.packageKey} (${subsumption.byParent.fromVersion} -> ${subsumption.byParent.targetVersion})`,
              resolvedChildVersion: subsumption.resolvedVersion,
              subsumptionSource: subsumption.source
            },
            summary: `Automatically resolved (subsumed) by Parent/BOM upgrade ${subsumption.byParent.packageKey} (${subsumption.byParent.fromVersion} -> ${subsumption.byParent.targetVersion}) which brings ${finding.packageKey} to ${subsumption.resolvedVersion} — 0 redundant child overrides added.`
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction = `Subsumed by Parent BOM upgrade (${subsumption.byParent.packageKey} -> ${subsumption.byParent.targetVersion}); 0 extra pins needed`;
        } else if (workKind === 'OPENVEX') {
          const purl = buildPurl(det.ecosystem, finding.packageKey, finding.installedVersion);
          const doc = createOpenVexDocument({
            productPurl: purl,
            cveId: finding.cveId,
            status: 'not_affected',
            justification: 'vulnerable_code_not_in_execute_path',
            impactStatement:
              reach.proofSummary ||
              `Static call-graph & source-map reachability confirmed 0 invocations of vulnerable symbols for ${finding.packageKey} in ${appName}.`
          });
          vexPath = path.join(getStateDir(repoDir), 'evidence', finding.cveId, `${finding.cveId}.openvex.json`);
          writeOpenVexFile(vexPath, doc);
          status = PHASES.EVIDENCE_READY;
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: finding.installedVersion,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            bomContext,
            architecturalImpact,
            summary: 'Vulnerable function unreachable from application code; OpenVEX v0.2.0 attestation generated with 0 code edits.'
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction = 'Attest OpenVEX v0.2.0 (0 code edits)';
        } else if (workKind === 'QUICK_WIN_PATCHED') {
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: effectiveRoute.targetVersion,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            remediationMode: remRes.remediationMode || 'DIRECT_VERSION_UPDATE',
            bomContext,
            rejectedImminentEol: effectiveRoute.rejectedImminentEol,
            architecturalImpact,
            oracles: {
              manifestPatch: remRes.summary || remRes.detail || 'Applied',
              scaRescanCleared: w.scaRescanCleared,
              ...(remRes.cleanedStaleOverrides?.length > 0
                ? { cleanedStaleOverrides: remRes.cleanedStaleOverrides.map((o) => o.propertyName || o.packageKey) }
                : {}),
              ...(cveQuarantined
                ? { baselineQuarantineUnblocked: true, quarantineVendor: detectedQuarantine?.vendor || 'sonatype-nexus-firewall' }
                : {})
            },
            ...(cveQuarantined ? { quarantineInfo: cachedStateSnapshot?.cves?.[finding.cveId]?.quarantineInfo } : {}),
            summary:
              effectiveRoute.track === TRACKS.DEAD_DEPENDENCY_REMOVAL
                ? `${cveQuarantined ? 'Unblocked Nexus Firewall quarantine: removed' : 'Removed'} unused dependency ${finding.packageKey} (${finding.installedVersion}) with 0 source references.`
                : bomRole?.isBomOrParent
                  ? `Upgraded Maven ${bomRole.role} ${finding.packageKey} (${finding.installedVersion} -> ${effectiveRoute.targetVersion})${remRes.cleanedStaleOverrides?.length ? ` and removed ${remRes.cleanedStaleOverrides.length} stale child override(s)` : ''}.`
                  : remRes.remediationMode === 'BOM_FAMILY_PROPERTY_OVERRIDE'
                    ? `Applied cohesive BOM family property <${remRes.propertyName}>${effectiveRoute.targetVersion}</${remRes.propertyName}> for ${finding.packageKey}${lockedParents.length ? ` (temporary tactical override while parent ${lockedParents[0].packageKey} awaits upgrade)` : ''}.`
                    : `${cveQuarantined ? 'Unblocked Nexus Firewall quarantine: upgraded' : 'Upgraded'} ${finding.packageKey} from ${finding.installedVersion} to non-breaking minor/patch ${effectiveRoute.targetVersion} (${nexusReconciliation?.status === 'MATCHED_OLDER_NEXUS_VERSION' ? 'best non-quarantined Nexus version' : '>= 3m OSS support'}).`
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction =
            effectiveRoute.track === TRACKS.DEAD_DEPENDENCY_REMOVAL
              ? `${cveQuarantined ? '[Unblocked Nexus Quarantine] ' : ''}Merge quick-win unused dependency removal`
              : bomRole?.isBomOrParent
                ? `Merge Parent/BOM upgrade (${finding.installedVersion} -> ${effectiveRoute.targetVersion}) first to subsume child CVEs`
                : remRes.remediationMode === 'BOM_FAMILY_PROPERTY_OVERRIDE'
                  ? `Merge cohesive family property override (<${remRes.propertyName}>${effectiveRoute.targetVersion})`
                  : `${cveQuarantined ? '[Unblocked Nexus Quarantine] ' : ''}Merge quick-win minor upgrade (${finding.installedVersion} -> ${effectiveRoute.targetVersion})`;
        } else if (workKind === 'QUICK_WIN_MANUAL') {
          status = PHASES.PROPOSAL_READY;
          recommendedAction =
            remRes?.remediationMode === 'IN_REPO_PARENT_REDIRECT'
              ? `Patch in-repo multi-module aggregator root pom.xml (${remRes.summary})`
              : `Manual manifest update needed (${remRes?.summary || remRes?.detail || 'adapter could not auto-patch'})`;
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: effectiveRoute.targetVersion,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            remediationMode: remRes?.remediationMode || 'MANUAL_REQUIRED',
            bomContext,
            architecturalImpact,
            summary: remRes?.summary || 'Manual manifest update required.'
          });
          evidencePath = ev.summaryMdPath;
        } else if (workKind === 'MAJOR_UPGRADE') {
          const imp = analyzeMajorUpgradeImpact({
            repoDir,
            repoMap,
            finding,
            reachability: reach,
            precomputedSlice: slice,
            scanContext,
            precomputedArchitecturalImpact: architecturalImpact
          });
          const reachabilityDossier = await runSemanticReachabilityTriage({
            repoDir,
            repoMap,
            ecosystem: det.ecosystem,
            track: effectiveRoute.track,
            finding,
            reachability: reach,
            ontologySafety: graphContext?.ontologySafety || null,
            reasonerCallback: reachabilityReasoner
          });
          const plan = generateTestPlan({
            repoDir,
            repoMap,
            ecosystem: det.ecosystem,
            track: effectiveRoute.track,
            finding,
            reachability: reach,
            advisoryInfo,
            ontologySafety: graphContext?.ontologySafety || null,
            bankApprovedAlt: graphContext?.bankApprovedAlt || null,
            reachabilityDossier,
            precomputedSlice: slice,
            scanContext,
            precomputedArchitecturalImpact: imp.architecturalImpact || architecturalImpact,
            precomputedTestExemplar,
            codeGraphPrebuilt,
            sdlcContext,
            buildErrorOutput: buildDetail || ''
          });
          let synthRes = null;
          if (typeof testSynthesizer === 'function') {
            synthRes = await runAgenticTestSynthesis({
              repoDir,
              repoMap,
              ecosystem: det.ecosystem,
              track: effectiveRoute.track,
              finding,
              plan,
              synthesizerCallback: testSynthesizer,
              baselineTestProbe: effectiveBaselineProbe,
              enableMutationCheck: Boolean(enableMutationCheck),
              strictMethodTraceability: Boolean(strictMethodTraceability),
              forbidStaticTemplates: true
            });
          } else {
            // Architecture Principle (P3 / GR-010v2): NEVER generate static test templates.
            // Persist grounded test-synthesis-context.json & TEST_SYNTHESIS_BRIEF.md for LLM @foss-test-architect pickup!
            synthRes = {
              synthesized: false,
              skipped: false,
              needsAgentPickup: true,
              staticTemplateBlocked: true,
              reason:
                'Architecture Principle (P3 / GR-010v2): Static test templates are strictly forbidden. Test cases MUST be LLM-synthesized via @foss-test-architect using test-synthesis-context.json and TEST_SYNTHESIS_BRIEF.md with structured developer rationale comments.',
              synthesisContextPath: plan?.synthesisContextPath || null,
              synthesisBriefMdPath: plan?.synthesisBriefMdPath || null
            };
          }
          const confidence =
            synthRes?.confidence || evaluateTestConfidence({ repoDir, repoMap, plan, forbidStaticTemplates: true });
          confidenceScore = confidence.confidenceScore;
          cveTestConfidence = confidence;
          cveTestSynthesis = synthRes;
          cveTestPlan = plan;
          cveMutationCheck = synthRes?.mutationCheck || null;
          cveBehavioralParityMatrix = confidence?.behavioralParityMatrix || null;
          pendingStateUpdates.push({ cveId: finding.cveId, phase: PHASES.IMPACT_ASSESSED, extra: { impactAssessed: true } });
          status = PHASES.IMPACT_ASSESSED;
          proposalPath = imp.markdownPath;

          if (playbookDir && finding.packageKey) {
            const pbKey = buildPlaybookKey({
              ecosystem: det.ecosystem,
              packageKey: finding.packageKey,
              installedVersion: finding.installedVersion,
              targetVersion: effectiveRoute.targetVersion
            });
            const existingPb = loadMigrationPlaybook(playbookDir, pbKey);
            if (existingPb) {
              cvePlaybookInfo = { key: pbKey, reused: true, sourceApp: existingPb.sourceApp, codemod: existingPb.codemod || null };
            } else {
              const codemod = suggestZeroTokenCodemod({
                ecosystem: det.ecosystem,
                packageKey: finding.packageKey,
                installedVersion: finding.installedVersion,
                targetVersion: effectiveRoute.targetVersion
              });
              const saved = saveMigrationPlaybook(playbookDir, pbKey, {
                ecosystem: det.ecosystem,
                packageKey: finding.packageKey,
                installedVersion: finding.installedVersion,
                targetVersion: effectiveRoute.targetVersion,
                track: effectiveRoute.track,
                sourceApp: appName,
                cveIds: [finding.cveId],
                codemod,
                breakingSummary: imp.breakingChanges?.join('; ') || `Major API upgrade ${finding.installedVersion} -> ${effectiveRoute.targetVersion}`,
                requiredDimensions: (plan.dimensions || []).filter((d) => d.required).map((d) => d.id)
              });
              if (saved) {
                cvePlaybookInfo = { key: pbKey, reused: false, sourceApp: appName, codemod, mdPath: saved.mdPath };
              }
            }
          }
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: effectiveRoute.targetVersion,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            bomContext,
            rejectedImminentEol: effectiveRoute.rejectedImminentEol,
            architecturalImpact: imp.architecturalImpact || architecturalImpact,
            testPlan: plan,
            testConfidence: confidence,
            testSynthesis: synthRes || null,
            mutationCheck: synthRes?.mutationCheck || null,
            behavioralParityMatrix: confidence?.behavioralParityMatrix || null,
            ...(cveQuarantined ? { quarantineInfo: cachedStateSnapshot?.cves?.[finding.cveId]?.quarantineInfo } : {}),
            summary: bomContext?.compatibilityBlocked
              ? `[Blocked Unsafe Tactical Pin] ${bomContext.compatibilityReason}`
              : bomRole?.isBomOrParent
                ? `[Parent/BOM Major Upgrade] Upgrading ${bomRole.role} ${finding.packageKey} (${finding.installedVersion} -> ${effectiveRoute.targetVersion}) crosses major framework/JVM boundary; complete migration plan & confidence tests before merge.`
                : `${cveQuarantined ? '[Nexus Quarantined Baseline] ' : ''}Major upgrade (${finding.installedVersion} -> ${effectiveRoute.targetVersion}) requires breaking-API review & complementary confidence tests before merge.`
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction = bomContext?.compatibilityBlocked
            ? `Blocked unsafe child pin (${bomContext.linkedParentCve ? `bundled under Parent ${bomContext.linkedParentCve}` : 'requires Parent BOM major upgrade'})`
            : bomRole?.isBomOrParent
              ? `Review Parent BOM major upgrade (${finding.installedVersion} -> ${effectiveRoute.targetVersion}) & migration tests`
              : `${cveQuarantined ? '[URGENT: Nexus Quarantined] ' : ''}Review major upgrade (${finding.installedVersion} -> ${effectiveRoute.targetVersion}) & add confidence tests`;
        } else {
          // Golden-Source Verification: ALWAYS treat Internal Nexus as Golden Source for ApprovedReplacementLibrary!
          // Confluence/Ontology REPLACES entries are non-authoritative SOP hints verified live against Nexus.
          const goldenReplacement = await resolveGoldenApprovedReplacement({
            confluenceHint: graphContext?.bankApprovedAlt || null,
            candidateAlternatives: finding.recommendedAlternatives || [],
            ecosystem: det.ecosystem,
            nexusUrl: offline ? null : nexusUrl,
            nexusUrls: offline ? null : nexusUrls,
            nexusVersionMap,
            nexusFetchImpl,
            nexusCache,
            minEolMonths,
            referenceDate,
            offline,
            baseDir: iqBaseDir,
            circuitBreaker: networkCircuitBreaker,
            signal
          });
          resolvedGoldenReplacement = goldenReplacement;
          const effectiveGraphContext = graphContext
            ? { ...graphContext, goldenReplacement, bankApprovedAlt: goldenReplacement.selected }
            : goldenReplacement.selected || goldenReplacement.staleConfluenceWarning
              ? { goldenReplacement, bankApprovedAlt: goldenReplacement.selected }
              : null;

          const reachabilityDossier = await runSemanticReachabilityTriage({
            repoDir,
            repoMap,
            ecosystem: det.ecosystem,
            track: effectiveRoute.track,
            finding,
            reachability: reach,
            ontologySafety: effectiveGraphContext?.ontologySafety || null,
            reasonerCallback: reachabilityReasoner
          });
          const prop = generateNoFixProposal({
            repoDir,
            repoMap,
            finding,
            reachability: reach,
            graphContext: effectiveGraphContext,
            precomputedSlice: slice,
            scanContext,
            precomputedArchitecturalImpact: architecturalImpact
          });
          if (typeof trackEBlueprintReasoner === 'function') {
            await synthesizeTrackEReplacementBlueprint({
              repoDir,
              repoMap,
              ecosystem: det.ecosystem,
              finding,
              reachability: reach,
              bankApprovedAlt: effectiveGraphContext?.bankApprovedAlt || null,
              goldenReplacement,
              ontologySafety: effectiveGraphContext?.ontologySafety || null,
              reasonerCallback: trackEBlueprintReasoner,
              nexusUrl: offline ? null : nexusUrl,
              nexusUrls: offline ? null : nexusUrls,
              nexusVersionMap,
              nexusFetchImpl,
              offline,
              minEolMonths,
              referenceDate
            });
          }
          const plan = generateTestPlan({
            repoDir,
            repoMap,
            ecosystem: det.ecosystem,
            track: effectiveRoute.track,
            finding,
            reachability: reach,
            advisoryInfo,
            ontologySafety: effectiveGraphContext?.ontologySafety || null,
            bankApprovedAlt: effectiveGraphContext?.bankApprovedAlt || null,
            reachabilityDossier,
            precomputedSlice: slice,
            scanContext,
            precomputedArchitecturalImpact: prop.architecturalImpact || architecturalImpact,
            precomputedTestExemplar,
            codeGraphPrebuilt,
            sdlcContext,
            buildErrorOutput: buildDetail || ''
          });
          let synthRes = null;
          if (typeof testSynthesizer === 'function') {
            synthRes = await runAgenticTestSynthesis({
              repoDir,
              repoMap,
              ecosystem: det.ecosystem,
              track: effectiveRoute.track,
              finding,
              plan,
              synthesizerCallback: testSynthesizer,
              baselineTestProbe: effectiveBaselineProbe,
              enableMutationCheck: Boolean(enableMutationCheck),
              strictMethodTraceability: Boolean(strictMethodTraceability),
              forbidStaticTemplates: true
            });
          } else {
            // Architecture Principle (P3 / GR-010v2): NEVER generate static test templates.
            // Persist grounded test-synthesis-context.json & TEST_SYNTHESIS_BRIEF.md for LLM @foss-test-architect pickup!
            synthRes = {
              synthesized: false,
              skipped: false,
              needsAgentPickup: true,
              staticTemplateBlocked: true,
              reason:
                'Architecture Principle (P3 / GR-010v2): Static test templates are strictly forbidden. Test cases MUST be LLM-synthesized via @foss-test-architect using test-synthesis-context.json and TEST_SYNTHESIS_BRIEF.md with structured developer rationale comments.',
              synthesisContextPath: plan?.synthesisContextPath || null,
              synthesisBriefMdPath: plan?.synthesisBriefMdPath || null
            };
          }
          const confidence =
            synthRes?.confidence || evaluateTestConfidence({ repoDir, repoMap, plan, forbidStaticTemplates: true });
          confidenceScore = confidence.confidenceScore;
          cveTestConfidence = confidence;
          cveTestSynthesis = synthRes;
          cveTestPlan = plan;
          cveMutationCheck = synthRes?.mutationCheck || null;
          cveBehavioralParityMatrix = confidence?.behavioralParityMatrix || null;
          pendingStateUpdates.push({ cveId: finding.cveId, phase: PHASES.PROPOSAL_READY, extra: {} });
          status = PHASES.PROPOSAL_READY;
          proposalPath = prop.markdownPath;
          const nexusGapNote =
            nexusReconciliation?.status === 'RELIABLE_FIX_MISSING_IN_NEXUS'
              ? ` ${nexusReconciliation.note}`
              : '';
          const ev = writeEvidenceBundle(repoDir, finding.cveId, {
            packageKey: finding.packageKey,
            installedVersion: finding.installedVersion,
            targetVersion: null,
            track: effectiveRoute.track,
            status,
            severity,
            reachability: reach,
            advisoryInfo,
            nexusReconciliation,
            bomContext,
            rejectedImminentEol: effectiveRoute.rejectedImminentEol,
            architecturalImpact: prop.architecturalImpact || architecturalImpact,
            testPlan: plan,
            testConfidence: confidence,
            testSynthesis: synthRes || null,
            mutationCheck: synthRes?.mutationCheck || null,
            behavioralParityMatrix: confidence?.behavioralParityMatrix || null,
            ...(cveQuarantined ? { quarantineInfo: cachedStateSnapshot?.cves?.[finding.cveId]?.quarantineInfo } : {}),
            summary: bomContext?.corporateParentEscalation
              ? `[Corporate Parent BOM Escalation — Do Not Detach] No patched version of ${finding.packageKey} (${finding.installedVersion}) available in internal Nexus yet. Escalate to Bank Platform Engineering while safe child overrides mitigate immediate risk.`
              : `${cveQuarantined ? '[URGENT: Nexus Quarantined EOL Library] ' : ''}No available fix in Nexus/upstream (paused by GR-008). Recommended: ${prop.options?.[0]?.title || prop.recommendedOption}.${nexusGapNote}`
          });
          evidencePath = ev.summaryMdPath;
          recommendedAction = bomContext?.corporateParentEscalation
            ? `Escalate internal parent ${finding.packageKey}@${finding.installedVersion} to Platform Team (do NOT detach corporate parent)`
            : `${cveQuarantined ? '[URGENT: Nexus Quarantined] ' : ''}${nexusReconciliation?.status === 'RELIABLE_FIX_MISSING_IN_NEXUS' ? 'Request Nexus mirror/unblock of external fix OR ' : ''}Architect/AppSec decision on ${prop.options?.[0]?.title || prop.recommendedOption} (GR-008)`;
        }
      } catch (err) {
        cveError = err.message;
        status = 'ERROR_BEST_EFFORT';
        recommendedAction = `Best-effort step encountered error (${err.message}); review manually`;
      }

      const deepDivePath = path.join(getStateDir(repoDir), 'evidence', finding.cveId, 'DEEP_DIVE.md');
      const cleared = CLEARED_PHASES.has(status);
      const baselineQuarantineUnblocked = Boolean(
        cveQuarantined &&
          (buildStatus === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK' || (cleared && buildVerified))
      );
      const prReady = buildVerified ? cleared : effectiveRoute.track === TRACKS.OPENVEX_NOT_AFFECTED ? cleared : false;
      const juniorGuide = buildJuniorDeveloperGuide({
        cveId: finding.cveId,
        packageKey: finding.packageKey,
        installedVersion: finding.installedVersion,
        targetVersion: effectiveRoute.targetVersion,
        track: effectiveRoute.track,
        severity,
        kev: Boolean(advisoryInfo?.kev ?? finding.kev),
        epss: advisoryInfo?.epss ?? finding.epss ?? null,
        reachability: reach,
        impact: architecturalImpact,
        bomContext,
        quarantineInfo:
          cveQuarantined && !baselineQuarantineUnblocked
            ? cachedStateSnapshot?.cves?.[finding.cveId]?.quarantineInfo || detectedQuarantine
            : null,
        buildStatus,
        buildVerified,
        bankApprovedAlt: resolvedGoldenReplacement ? resolvedGoldenReplacement.selected : graphContext?.bankApprovedAlt || null
      });

      return {
        repoUrl,
        appName,
        ecosystem: det.ecosystem,
        branch,
        cveId: finding.cveId,
        packageKey: finding.packageKey,
        installedVersion: finding.installedVersion,
        targetVersion: effectiveRoute.targetVersion,
        severity,
        cvss: csvRow.cvss ?? advisoryInfo?.cvss ?? finding.cvss ?? null,
        kev: Boolean(advisoryInfo?.kev ?? finding.kev),
        epss: advisoryInfo?.epss ?? finding.epss ?? null,
        ssvcDecision: evaluateCisaSsvcDecision({
          kev: Boolean(advisoryInfo?.kev ?? finding.kev),
          epss: advisoryInfo?.epss ?? finding.epss ?? null,
          cvss: csvRow.cvss ?? advisoryInfo?.cvss ?? finding.cvss ?? null,
          severity,
          cweId: finding.iqDetail?.cwe || csvRow.iqDetail?.cwe || null,
          reachability: reach.status,
          appTier: ctx.tier ?? 2,
          cleared
        }).decision,
        cwe: finding.iqDetail?.cwe || csvRow.iqDetail?.cwe || iqAdvisory?.cwe || null,
        slaDueDate: csvRow.slaDueDate || null,
        sonatypeIqReport: csvRow.sonatypeIqReport || finding.sonatypeIqReport || iqAdvisory?.reportUrl || null,
        iqReportUrl: csvRow.sonatypeIqReport || finding.sonatypeIqReport || finding.iqDetail?.reportUrl || csvRow.iqDetail?.reportUrl || iqAdvisory?.reportUrl || null,
        iqReference: csvRow.iqReference || finding.iqReference || finding.iqDetail?.reference || csvRow.iqDetail?.reference || iqAdvisory?.reference || finding.cveId,
        iqPolicyAction: csvRow.iqPolicyAction || finding.iqPolicyAction || (finding.iqDetail?.policyViolations || csvRow.iqDetail?.policyViolations || []).find((v) => v?.action)?.action || null,
        iqPolicyViolations: finding.iqDetail?.policyViolations || csvRow.iqDetail?.policyViolations || [],
        iqDirectDependency: finding.iqDetail?.directDependency ?? csvRow.iqDetail?.directDependency ?? null,
        iqPathnames: finding.iqDetail?.pathnames || csvRow.iqDetail?.pathnames || [],
        iqParentComponentPurls: finding.iqDetail?.parentComponentPurls || csvRow.iqDetail?.parentComponentPurls || [],
        iqMinFixVersion: iqMinMeta?.iqMinFixVersion || nexusReconciliation?.iqMinFixVersion || csvRow.iqMinFixVersion || finding.iqMinFixVersion || null,
        iqMinSameMajorFixVersion: iqMinMeta?.iqMinSameMajorFixVersion || nexusReconciliation?.iqMinSameMajorFixVersion || csvRow.iqMinSameMajorFixVersion || finding.iqMinSameMajorFixVersion || null,
        iqRecommendedVersions: iqMinMeta?.iqRecommendedVersions || nexusReconciliation?.iqRecommendedVersions || csvRow.iqDetail?.recommendedVersions || csvRow.iqDetail?.remediationVersions || finding.iqDetail?.recommendedVersions || finding.iqDetail?.remediationVersions || null,
        iqAdvisory: iqAdvisory || nexusReconciliation?.iqAdvisory || csvRow.iqAdvisory || csvRow.iqDetail?.advisory || finding.iqAdvisory || null,
        iqDetail: finding.iqDetail || csvRow.iqDetail || null,
        advisoryStatus: advisoryInfo?.status || null,
        nexusComparisonStatus: nexusReconciliation?.status || null,
        internalLatestVersion: nexusReconciliation?.latestInternalVersion || null,
        internalLatestMinorVersion: nexusReconciliation?.internalLatestMinorVersion || nexusReconciliation?.latestInternalSameMajorVersion || null,
        internalLatestMajorVersion: nexusReconciliation?.internalLatestMajorVersion || null,
        internalMeetsAdvisoryMin:
          nexusReconciliation?.internalMeetsAdvisoryRequirement != null
            ? Boolean(nexusReconciliation.internalMeetsAdvisoryRequirement)
            : Boolean(nexusReconciliation?.selectedVersion),
        externalLookupTriggered: Boolean(nexusReconciliation?.externalLookupTriggered),
        externalLookupReason: nexusReconciliation?.externalLookupReason || null,
        externalFixVersion: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalFixVersion || null : null,
        externalFixUrl: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalFixUrl || null : null,
        externalLatestMinorVersion: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalLatestMinorVersion || null : null,
        externalLatestMajorVersion: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalLatestMajorVersion || null : null,
        externalMinorPackageUrl: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalMinorPackageUrl || null : null,
        externalMajorPackageUrl: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalMajorPackageUrl || null : null,
        externalTierCategory: !nexusReconciliation?.selectedVersion ? nexusReconciliation?.externalTierCategory || 'NONE' : 'NONE',
        externalFixRecordOnly: Boolean(!nexusReconciliation?.selectedVersion && nexusReconciliation?.externalFixRecordOnly),
        triageReasoning: Array.isArray(nexusReconciliation?.triageReasoning) ? nexusReconciliation.triageReasoning : [],
        internalNexusExhaustion: nexusReconciliation?.internalNexusExhaustion || null,
        externalAdvisoryUrl: !nexusReconciliation?.selectedVersion ? (advisoryInfo?.references || [])[0] || null : null,
        bomRole: bomRole?.role || null,
        parentOwnership: bomRole?.ownership || null,
        subsumedByParent: subsumedCves.find((s) => s.cveId === finding.cveId)?.byParent?.packageKey || null,
        compatibilityBlocked: compatibilityBlockedCves.some((b) => b.cveId === finding.cveId),
        reachability: reach.status,
        track: effectiveRoute.track,
        status,
        cleared,
        prReady,
        baselineQuarantined: cveQuarantined,
        baselineQuarantineUnblocked,
        quarantined: Boolean(cveQuarantined && !baselineQuarantineUnblocked),
        quarantineStrategy: quarantineRecovery?.strategy || null,
        blastRiskTier: architecturalImpact?.riskTier || 'LOW',
        blastScore: architecturalImpact?.structuralBlastScore ?? 0,
        confidenceScore,
        testConfidence: cveTestConfidence,
        testSynthesis: cveTestSynthesis,
        testPlan: cveTestPlan,
        mutationCheck: cveMutationCheck,
        behavioralParityMatrix: cveBehavioralParityMatrix,
        playbook: cvePlaybookInfo,
        plainEnglishSummary: juniorGuide.headline,
        juniorGuide,
        detail: {
          architecturalImpact: architecturalImpact
            ? {
                riskTier: architecturalImpact.riskTier,
                structuralBlastScore: architecturalImpact.structuralBlastScore,
                reachabilityStatus: architecturalImpact.reachabilityStatus,
                sinkFiles: architecturalImpact.sinkFiles,
                directCallers: architecturalImpact.directCallers,
                transitiveCallers: architecturalImpact.transitiveCallers,
                reachingEndpoints: architecturalImpact.reachingEndpoints,
                callPaths: architecturalImpact.callPaths,
                fmea: architecturalImpact.fmea
              }
            : null,
          reachabilityProof: {
            verdictLevel: reach.verdictLevel,
            confidence: reach.confidence,
            vexEligible: reach.vexEligible,
            deadRemovalEligible: reach.deadRemovalEligible,
            graphResolved: reach.graphResolved,
            proofSummary: reach.proofSummary,
            failClosedReasons: reach.failClosedReasons || []
          },
          advisoryInfo: advisoryInfo
            ? {
                status: advisoryInfo.status,
                sources: advisoryInfo.sources,
                fixedVersions: advisoryInfo.fixedVersions,
                kev: advisoryInfo.kev,
                epss: advisoryInfo.epss
              }
            : null,
          nexusReconciliation: nexusReconciliation
            ? {
                status: nexusReconciliation.status,
                selectedVersion: nexusReconciliation.selectedVersion,
                iqMinFixVersion: nexusReconciliation.iqMinFixVersion || iqMinMeta?.iqMinFixVersion || null,
                iqMinSameMajorFixVersion: nexusReconciliation.iqMinSameMajorFixVersion || iqMinMeta?.iqMinSameMajorFixVersion || null,
                latestInternalVersion: nexusReconciliation.latestInternalVersion || null,
                internalLatestMinorVersion: nexusReconciliation.internalLatestMinorVersion || nexusReconciliation.latestInternalSameMajorVersion || null,
                internalLatestMajorVersion: nexusReconciliation.internalLatestMajorVersion || null,
                advisoryMinRequirement: nexusReconciliation.advisoryMinRequirement || iqMinMeta?.iqMinFixVersion || null,
                internalMeetsAdvisoryRequirement: Boolean(nexusReconciliation.internalMeetsAdvisoryRequirement),
                externalLookupTriggered: Boolean(nexusReconciliation.externalLookupTriggered),
                externalLookupReason: nexusReconciliation.externalLookupReason || null,
                iqAdvisory: iqAdvisory || nexusReconciliation.iqAdvisory || null,
                externalFixVersion: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalFixVersion || null : null,
                externalFixUrl: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalFixUrl || null : null,
                externalLatestMinorVersion: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalLatestMinorVersion || null : null,
                externalLatestMajorVersion: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalLatestMajorVersion || null : null,
                externalMinorPackageUrl: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalMinorPackageUrl || null : null,
                externalMajorPackageUrl: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalMajorPackageUrl || null : null,
                externalTierCategory: !nexusReconciliation.selectedVersion ? nexusReconciliation.externalTierCategory || 'NONE' : 'NONE',
                externalFixRecordOnly: Boolean(!nexusReconciliation.selectedVersion && nexusReconciliation.externalFixRecordOnly),
                triageReasoning: Array.isArray(nexusReconciliation.triageReasoning) ? nexusReconciliation.triageReasoning : [],
                internalNexusExhaustion: nexusReconciliation.internalNexusExhaustion || null,
                note: nexusReconciliation.note
              }
            : null,
          bomContext,
          behavioralParityMatrix: cveBehavioralParityMatrix,
          mutationCheck: cveMutationCheck,
          juniorGuide
        },
        graphIntelligence: graphContext || resolvedGoldenReplacement
          ? {
              activeWaiver: graphContext?.activeWaiver || null,
              expiredWaiver: graphContext?.expiredWaiver || null,
              openPr: graphContext?.openPr || null,
              existingJira: graphContext?.existingJira || null,
              bankApprovedAlt: resolvedGoldenReplacement ? resolvedGoldenReplacement.selected : graphContext?.bankApprovedAlt || null,
              goldenReplacement: resolvedGoldenReplacement || null,
              staleConfluenceWarning: resolvedGoldenReplacement?.staleConfluenceWarning || null,
              d3fendCountermeasure: graphContext?.ontologySafety?.d3fendCountermeasure || null,
              forbidsStaticOnlyOpenVex: Boolean(graphContext?.ontologySafety?.forbidsStaticOnlyOpenVex),
              verifiedPlaybooks: (graphContext?.verifiedPlaybooks || []).map((p) => ({ docId: p.docId, title: p.title, content: p.content })),
              activeSla: graphContext?.activeSla || null
            }
          : null,
        error: cveError,
        recommendedAction,
        evidencePath,
        deepDivePath,
        vexPath,
        proposalPath
      };
    });

  const [postRemediationScan, cveRecords] = await Promise.all([
    runPostRemediationVerificationScan(),
    runPerCveEvidenceAndScrutiny()
  ]);

  // Apply deferred Track D/E state transitions in ONE batched state.json write transaction!
  if (pendingStateUpdates.length > 0) {
    withStateTransaction(repoDir, () => {
      for (const upd of pendingStateUpdates) {
        transitionPhase(repoDir, upd.cveId, upd.phase, upd.extra);
      }
    });
  }

  // Closed-Loop Graph Opportunity #5 & #7
  const buildRepairHints =
    !buildVerified && ledger
      ? lookupBuildRepairHint(ledger, { ecosystem: det.ecosystem, errorExcerpt: buildDetail })
      : [];

  // Ensure code-graph.sqlite is built off-thread BEFORE opening the single SQLite Lane 4 write transaction!
  const codeGraphDbPath = path.join(getStateDir(repoDir), 'code-graph.sqlite');
  const hasActionableAnalysis = cveRecords.some(
    (c) =>
      c.reachability !== 'UNREACHABLE' ||
      c.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE ||
      c.track === TRACKS.NO_FIX_REMEDIATION_PLAN
  );
  if (
    ledger &&
    typeof ledger.recordAnalysisRun === 'function' &&
    !fs.existsSync(codeGraphDbPath) &&
    hasActionableAnalysis &&
    repoDir &&
    fs.existsSync(repoDir)
  ) {
    try {
      await buildCodeGraphSqliteAsync(repoDir, { ecosystem: det.ecosystem });
    } catch {
      // non-fatal
    }
  }
  const codeGraphReady = fs.existsSync(codeGraphDbPath);

  // Batch-read all CVE method/param call-site graphs via ONE shared read-only SQLite connection (`ensureBuilt: false`)!
  const callSitesByCveKey = new Map();
  if (codeGraphReady && ledger && typeof ledger.recordAnalysisCallSites === 'function') {
    try {
      withCodeGraphReadOnly(
        repoDir,
        (cgDb) => {
          for (const cve of cveRecords) {
            if (!cve.packageKey) continue;
            try {
              const mp = queryMethodParamContext(repoDir, {
                packageKey: cve.packageKey,
                cveId: cve.cveId,
                ecosystem: det.ecosystem,
                ensureBuilt: false,
                db: cgDb
              });
              if (Array.isArray(mp?.callSiteGraph) && mp.callSiteGraph.length > 0) {
                callSitesByCveKey.set(`${cve.cveId}::${cve.packageKey}`, mp.callSiteGraph);
              }
            } catch {
              // non-fatal
            }
          }
        },
        { ecosystem: det.ecosystem, ensureBuilt: false }
      );
    } catch {
      // non-fatal
    }
  }

  const learnedPlaybooks = [];
  let reachabilitySubgraph = null;
  let structuredAnalysisId = null;

  // Wrap ALL per-app Lane 4 SQLite ledger writes in ONE atomic BEGIN IMMEDIATE transaction
  // (converts 300-800 WAL autocommits per repo -> 1 atomic commit!)
  const runLane4LedgerWrites = () => {
    if (buildVerified && ledger) {
      for (const rec of cveRecords) {
        const learned = recordVerifiedLearning(ledger, {
          applicationId: applicationId || appName,
          ecosystem: det.ecosystem,
          cveRecord: rec,
          buildVerified: true,
          snapshotDate: referenceDate
        });
        if (learned) learnedPlaybooks.push(learned);
      }
    }

    reachabilitySubgraph = ledger
      ? persistReachabilitySubgraph(ledger, {
          applicationId: applicationId || appName,
          commitSha,
          snapshotDate: referenceDate,
          repoMap,
          cveRecords,
          ecosystem: det.ecosystem
        })
      : null;

    if (ledger && typeof ledger.recordAnalysisRun === 'function') {
      try {
        const effectiveAppId = applicationId || appName;
        const runRec = ledger.recordAnalysisRun({
          runId: ctx.runId || `lane4-${effectiveAppId}-${referenceDate}`,
          snapshotDate: referenceDate,
          applicationId: effectiveAppId,
          commitSha,
          ecosystem: det.ecosystem,
          status: 'COMPLETED',
          completedAt: new Date().toISOString(),
          metadata: { buildStatus, buildVerified, cveCount: cveRecords.length }
        });
        structuredAnalysisId = runRec?.analysisId || null;

        if (structuredAnalysisId) {
          for (const cve of cveRecords) {
            let recordedSiteIds = [];
            const preQueriedSites = cve.packageKey ? callSitesByCveKey.get(`${cve.cveId}::${cve.packageKey}`) : null;
            if (preQueriedSites && typeof ledger.recordAnalysisCallSites === 'function') {
              try {
                const csRec = ledger.recordAnalysisCallSites({
                  analysisId: structuredAnalysisId,
                  applicationId: effectiveAppId,
                  cveId: cve.cveId,
                  packageKey: cve.packageKey,
                  snapshotDate: referenceDate,
                  callSiteGraph: preQueriedSites
                });
                recordedSiteIds = csRec?.siteIds || [];
              } catch {
                // non-fatal
              }
            }

            if (typeof ledger.recordReachabilityDossier === 'function') {
              try {
                const sem = cve.semanticReachability || null;
                ledger.recordReachabilityDossier({
                  analysisId: structuredAnalysisId,
                  applicationId: effectiveAppId,
                  cveId: cve.cveId,
                  packageKey: cve.packageKey || 'unknown',
                  dossier: {
                    status: cve.reachability || 'POTENTIALLY_REACHABLE',
                    verdictLevel: cve.reachabilityVerdictLevel || cve.reachability || 'UNKNOWN',
                    confidence: cve.reachabilityConfidence ?? 0.6,
                    vexEligible: Boolean(cve.vexEligible),
                    deadRemovalEligible: Boolean(cve.deadRemovalEligible),
                    graphResolved: inv?.resolutionSource && inv.resolutionSource !== 'pom-static',
                    runtimeConfirmed: Boolean(cve.runtimeConfirmed),
                    failClosedReasons: cve.reachabilityFailClosedReasons || [],
                    layer35SemanticVerdict: sem?.verdict || null,
                    layer35AttackPath: sem?.attackPath || null,
                    layer35VerbatimQuotes: sem?.verifiedCitations || null
                  }
                });
              } catch {
                // non-fatal
              }
            }

            if ((cve.impactAnalysis || cve.architecturalImpact || cve.trackEBlueprint) && typeof ledger.recordImpactBlueprint === 'function') {
              try {
                const ai = cve.architecturalImpact || {};
                const imp = cve.impactAnalysis || {};
                const teb = cve.trackEBlueprint || {};
                const golden = teb.goldenReplacement || null;
                ledger.recordImpactBlueprint({
                  analysisId: structuredAnalysisId,
                  applicationId: effectiveAppId,
                  cveId: cve.cveId,
                  blueprint: {
                    track: cve.track || 'UNKNOWN',
                    structuralBlastScore: ai.structuralBlastScore ?? cve.blastScore ?? 0,
                    blastRiskTier: ai.blastRiskTier || cve.blastRiskTier || 'LOW',
                    directCallersCount: (ai.directCallers || []).length,
                    transitiveCallersCount: (ai.transitiveCallers || []).length,
                    reachingEndpointsCount: (ai.reachingEndpoints || []).length,
                    coConsumersCount: (ai.coConsumers || []).length,
                    callPaths: ai.callPaths || [],
                    fmea: ai.fmea || imp.fmea || [],
                    breakingApiDeltas: imp.breakingApiDeltas || [],
                    protocolFeatures: teb.protocolFeatures || [],
                    goldenReplacementPkg: golden?.packageKey || null,
                    goldenReplacementVer: golden?.latestVersion || null,
                    nexusVerified: Boolean(golden?.nexusVerified),
                    rejectedStaleHints: teb.rejectedStaleHints || [],
                    confluenceSopRefs: teb.confluenceSopRefs || [],
                    effortSizing: imp.effortSizing || null,
                    blueprintStatus: 'READY'
                  }
                });
              } catch {
                // non-fatal
              }
            }

            if ((cve.testSynthesis || cve.testPlan || cve.testConfidence) && typeof ledger.recordTestContract === 'function') {
              try {
                const ts = cve.testSynthesis || {};
                const conf = ts.confidence || cve.testConfidence || {};
                const mut = ts.mutationCheck || {};
                ledger.recordTestContract({
                  analysisId: structuredAnalysisId,
                  applicationId: effectiveAppId,
                  cveId: cve.cveId,
                  siteId: recordedSiteIds[0] || null,
                  snapshotDate: referenceDate,
                  contract: {
                    dimension: 'ALL',
                    principlesApplied: cve.testPlan?.principlesApplied || ['P1', 'P3', 'P10'],
                    synthesizedTestFile: ts.writtenFiles?.[0] || ts.synthesizedTestFile || null,
                    gr010V2Passed: ts.qualityAudit ? Boolean(ts.qualityAudit.passed) : true,
                    gr010Violations: ts.qualityAudit?.violations || [],
                    confidenceScore: conf.overallScore ?? cve.confidenceScore ?? null,
                    mutantCheckStatus: mut.status || (mut.killed > 0 ? 'PASSED' : 'SKIPPED'),
                    mutantsKilled: mut.killed ?? 0,
                    mutantsInjected: mut.injected ?? 0
                  }
                });
              } catch {
                // non-fatal
              }
            }

            if (typeof ledger.refreshAgentContextSnapshot === 'function') {
              try {
                ledger.refreshAgentContextSnapshot({
                  applicationId: effectiveAppId,
                  cveId: cve.cveId,
                  agentRole: 'architect',
                  analysisId: structuredAnalysisId,
                  payload: {
                    analysisId: structuredAnalysisId,
                    applicationId: effectiveAppId,
                    ecosystem: det.ecosystem,
                    cveId: cve.cveId,
                    packageKey: cve.packageKey,
                    track: cve.track,
                    reachability: cve.reachability,
                    blastRiskTier: cve.blastRiskTier || null,
                    buildStatus,
                    callSiteIds: recordedSiteIds
                  }
                });
              } catch {
                // non-fatal
              }
            }
          }
        }
      } catch {
        // Never abort report generation if structured analysis write hits transient issue
      }
    }
  };

  if (ledger && typeof ledger.withTransaction === 'function') {
    try {
      ledger.withTransaction(runLane4LedgerWrites);
    } catch {
      runLane4LedgerWrites();
    }
  } else {
    runLane4LedgerWrites();
  }

  // Release cached in-memory source buffers (3x repo text copies) & state cache promptly after Lane 4 scrutiny!
  try {
    scanContext?.clear?.();
  } catch {
    // ignore
  }
  evictStateCache(repoDir);

  const rawBuildLogForDiagnosis =
    buildLogPath && fs.existsSync(buildLogPath)
      ? fs.readFileSync(buildLogPath, 'utf8')
      : `${buildStatus}: ${buildDetail || ''}\n`;
  const buildDiagnosis = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus,
    passed: Boolean(buildVerified),
    exitCode: buildExitCode,
    logText: rawBuildLogForDiagnosis,
    buildDetail,
    buildRecovery,
    ecosystem: det.ecosystem,
    baselineBuildPassed,
    applicableCount: cveRecords.length
  });

  const buildEvidence = {
    verified: buildVerified,
    attempted: buildAttempted,
    status: buildStatus,
    exitCode: buildExitCode,
    durationMs: buildDurationMs,
    baselinePassed: baselineBuildPassed,
    logPath: buildLogPath ? toRelPosix(repoDir, buildLogPath) : null,
    buildLogPath: postCompileLogPath ? toRelPosix(repoDir, postCompileLogPath) : null,
    excerpt: buildDetail,
    diagnosis: buildDiagnosis,
    ...(buildRepairHints.length > 0 ? { repairHints: buildRepairHints } : {})
  };
  recordBuildVerification(repoDir, buildEvidence);

  progress?.appStage({ appName, stage: 'WRITE_REPORTS', detail: 'Generating HUMAN_REVIEW_REPORT.md & DEEP_DIVE.md' });

  // Automatic Before-vs-After Golden Master Parity Check (if baseline & candidate snapshots exist in repo)
  let goldenMasterParity = null;
  const gmBasePath = path.join(getStateDir(repoDir), 'golden-master', 'baseline.json');
  const gmCandPath = path.join(getStateDir(repoDir), 'golden-master', 'candidate.json');
  if (fs.existsSync(gmBasePath) && fs.existsSync(gmCandPath)) {
    try {
      const gmDiff = diffGoldenMaster(gmBasePath, gmCandPath);
      const hardBlocked = (gmDiff.diffs || [])
        .map((d) => ({ ...d, check: classifyDeterministicHardBlockDiff(d) }))
        .filter((x) => x.check.hardBlocked);
      goldenMasterParity = {
        checked: true,
        matched: gmDiff.matched,
        diffCount: (gmDiff.diffs || []).length,
        hardBlockedCount: hardBlocked.length,
        hardBlockedSummary: hardBlocked.slice(0, 5).map((h) => `${h.check.code} at ${h.path}`)
      };
      if (hardBlocked.length > 0) {
        for (const rec of cveRecords) {
          if (rec.track !== TRACKS.OPENVEX_NOT_AFFECTED) rec.prReady = false;
        }
      }
    } catch {
      goldenMasterParity = null;
    }
  }

  // GUARANTEED MARKDOWN REPORT GENERATION: always write HUMAN_REVIEW_REPORT.md + DEEP_DIVE.md regardless of build outcome!
  const review = writeHumanReviewReport(repoDir, {
    buildStatus,
    buildDetail,
    buildEvidence,
    bomSummary,
    iqSummary: iqEnriched.iqSummary,
    goldenMasterParity,
    testVerificationSummary: applyQuickWins
      ? `Best-effort non-stop mode (${buildStatus}, buildVerified=${buildVerified}, postScan=${postRemediationScan.source}): Quick Wins applied using reliable source + Nexus comparison; Track D major & Track E no-fix deep-dived with repo-grounded call-site, failure-mode & behavioral parity analysis.`
      : `Portfolio triage mode (${buildStatus}, buildVerified=${buildVerified}).`
  });

  const resolvedIqReportUrl =
    iqEnriched.iqSummary?.primaryReportUrl ||
    iqEnriched.iqSummary?.reportUrls?.[0] ||
    cveRecords.find((c) => c.sonatypeIqReport)?.sonatypeIqReport ||
    null;
  const resolvedPostIqReportUrl = postRemediationScan?.reportUrl || null;

  // Principle #14: Emit CycloneDX 1.6 CDXA + in-toto DSSE attestation into `.foss-remediator/evidence/attestations/` (non-fatal)
  let attestationSummary = null;
  try {
    const attDir = path.join(getStateDir(repoDir), 'evidence', 'attestations');
    fs.mkdirSync(attDir, { recursive: true });
    const cdx = buildCycloneDx16WithCdxaAndVex({
      appName: appName || path.basename(repoDir),
      appVersion: inv?.bomGraph?.project?.version || '1.0.0',
      gitRepoUrl: repoUrl || null,
      commitSha: commitSha || null,
      components: inv?.components || [],
      findings: cveRecords,
      buildVerified: Boolean(buildVerified),
      iqReportUrl: resolvedIqReportUrl
    });
    const cdxPath = path.join(attDir, 'cyclonedx-1.6-cdxa-vex.json');
    fs.writeFileSync(cdxPath, JSON.stringify(cdx.document, null, 2), 'utf8');
    const dssePath = path.join(attDir, 'in-toto-remediation.dsse.json');
    const dsse = emitInTotoDsseAttestation({
      outPath: dssePath,
      subjectName: appName || path.basename(repoDir),
      commitSha: commitSha || null,
      buildEvidence: buildEvidence || { verified: Boolean(buildVerified), status: buildStatus },
      iqReportUrl: resolvedIqReportUrl,
      sealedTestHashes: Object.entries(loadState(repoDir)?.sealedBaselineHashes || {}).map(([file, sha256]) => ({ file, sha256 })),
      cyclonedxSha256: cdx.sha256,
      hmacSecret: process.env.FOSS_ATTESTATION_HMAC_SECRET || null
    });
    attestationSummary = {
      cyclonedxPath: cdxPath,
      cyclonedxSha256: cdx.sha256,
      dssePath: dsse.outPath,
      dsseMode: dsse.mode,
      dsseSha256: dsse.envelopeSha256
    };
  } catch {
    // non-fatal
  }

  // Optional automatic 3-tier PR-ready packaging under `/workspace/{repoSlug}` + extreme compression
  let tieredPrPackage = null;
  if (ctx.emitTieredPrPackages || ctx.workspaceOutputRoot) {
    try {
      const baseFiles = {};
      const tier1Files = {};
      const snapFiles = ctx.prePatchSnapshot?.files || ctx.prePatchSnapshot || {};
      const snapEntries = snapFiles instanceof Map ? Array.from(snapFiles.entries()) : Object.entries(snapFiles);
      for (const [rel, beforeContent] of snapEntries) {
        if (typeof beforeContent !== 'string') continue;
        baseFiles[rel] = beforeContent;
        const abs = path.join(repoDir, rel);
        if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
          const afterContent = fs.readFileSync(abs, 'utf8');
          if (afterContent !== beforeContent) tier1Files[rel] = afterContent;
        }
      }
      // Also include any generated OpenVEX documents in Tier 1 PR package so Track A attestations travel with Tier 1
      for (const rec of cveRecords) {
        if (rec.vexPath && fs.existsSync(rec.vexPath)) {
          const relVex = normalizeRelPath(path.relative(repoDir, rec.vexPath));
          if (relVex && !relVex.startsWith('..') && !tier1Files[relVex]) {
            tier1Files[relVex] = fs.readFileSync(rec.vexPath, 'utf8');
          }
        }
      }
      const synthByCve = {};
      for (const rec of cveRecords) {
        const ctxJsonPath = path.join(getStateDir(repoDir), 'evidence', rec.cveId, 'test-synthesis-context.json');
        if (fs.existsSync(ctxJsonPath)) {
          try {
            synthByCve[rec.cveId] = JSON.parse(fs.readFileSync(ctxJsonPath, 'utf8'));
          } catch {
            // ignore
          }
        }
      }
      const rawT1Log =
        buildLogPath && fs.existsSync(buildLogPath)
          ? fs.readFileSync(buildLogPath, 'utf8')
          : `${buildStatus}: ${buildDetail || 'Tier 1 build completed'}\n`;
      // Discover any real LLM-synthesized tests recorded on disk per CVE (Principle #10: zero static templates!)
      const discoveredT1Tests = { ...(ctx.tier1Tests || {}) };
      const discoveredT2Tests = { ...(ctx.tier2Tests || {}) };
      const discoveredT3Tests = { ...(ctx.tier3Tests || {}) };
      const repoState = loadState(repoDir);
      for (const rec of cveRecords) {
        const stCve = repoState?.cves?.[rec.cveId];
        const testPaths = Array.from(new Set([...(stCve?.sealedBaselineFiles || []), ...(stCve?.generatedTests || [])]));
        for (const relT of testPaths) {
          const absT = path.isAbsolute(relT) ? relT : path.join(repoDir, relT);
          if (!fs.existsSync(absT) || !fs.statSync(absT).isFile()) continue;
          const relKey = normalizeRelPath(path.relative(repoDir, absT));
          const code = fs.readFileSync(absT, 'utf8');
          if (rec.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) discoveredT2Tests[relKey] = code;
          else if (rec.track === TRACKS.NO_FIX_REMEDIATION_PLAN) discoveredT3Tests[relKey] = code;
          else discoveredT1Tests[relKey] = code;
        }
      }
      tieredPrPackage = await buildTieredPrPackagesForRepo({
        repoUrl,
        appName,
        repoDir,
        ecosystem: det.ecosystem,
        adapter: det.adapter,
        branch,
        snapshotDate: referenceDate,
        workspaceOutputRoot: ctx.workspaceOutputRoot || null,
        findings: cveRecords,
        iqSummary: iqEnriched.iqSummary || null,
        iqReportUrl: resolvedIqReportUrl,
        postIqReportUrl: resolvedPostIqReportUrl,
        iqSourceFindings: iqEnriched.iqSummary?.sourceIqFindings || [],
        bomSummary,
        baseFiles,
        tier1Files,
        tier2Files: ctx.tier2Files || {},
        tier3Files: ctx.tier3Files || {},
        tier1Tests: discoveredT1Tests,
        tier2Tests: discoveredT2Tests,
        tier3Tests: discoveredT3Tests,
        tier1BuildLog: rawT1Log,
        tier1BuildStatus: buildStatus,
        tier1BuildExitCode: buildExitCode,
        tier1BuildDetail: buildDetail,
        tier1BuildRecovery: buildRecovery,
        baselineBuildPassed,
        tier2BuildProbe: ctx.tier2BuildProbe || null,
        tier3BuildProbe: ctx.tier3BuildProbe || null,
        trackDRemediatorCallback: ctx.trackDRemediatorCallback || null,
        tier2TestSynthesizerCallback: ctx.tier2TestSynthesizerCallback || null,
        tier3TestSynthesizerCallback: ctx.tier3TestSynthesizerCallback || null,
        testSynthesisContextByCve: synthByCve,
        sdlcContext,
        repoMap,
        ledger,
        parentReleaseContext: bomSummary?.parentReleaseContext || null,
        compress: ctx.compressTieredPackages !== false,
        removeOriginalAfterCompress: ctx.removeOriginalAfterCompress !== false
      });
    } catch (err) {
      tieredPrPackage = { error: err.message };
    }
  }

  return {
    repoUrl,
    appName,
    ecosystem: det.ecosystem,
    repoDir,
    branch,
    waveIndex,
    status: 'COMPLETED',
    buildStatus,
    buildVerified,
    buildDetail,
    buildDiagnosis,
    buildEvidence,
    buildRecovery,
    attestationSummary,
    tieredPrPackage,
    escalationPacket: buildRecovery?.packet || null,
    postRemediationScan,
    iqReportUrl: resolvedIqReportUrl,
    postIqReportUrl: resolvedPostIqReportUrl,
    parallelTelemetry: {
      ...parallelTelemetry,
      postScanWallMs: Date.now() - postScanStart
    },
    durationMs: Date.now() - startedAt,
    reviewReportPath: review.reportPath,
    deepDivePaths: review.deepDivePaths,
    quickWinCount: review.quickWinCount,
    scrutinyCount: review.scrutinyCount,
    iqSummary: iqEnriched.iqSummary,
    sdlcContextSummary: {
      agentFiles: sdlcContext.agentFiles.map((f) => f.path),
      confluencePagesLoaded: sdlcContext.confluencePages.filter((p) => p.loaded !== false).length,
      directivesCount: sdlcContext.sdlcDirectives.length
    },
    quarantineDetected: Boolean(detectedQuarantine?.quarantined),
    quarantineInfo: detectedQuarantine,
    bomSummary,
    bomGraph: inv.bomGraph || null,
    buildRepairHints,
    learnedPlaybooks,
    reachabilitySubgraph,
    structuredAnalysisId,
    codemodResults,
    appliedProactiveRecipes,
    optimalTrajectoryFastPath,
    cves: cveRecords
  };
}

/**
 * Default deterministic application-level worker (full single-call convenience wrapper combining
 * Lane 3 `runAppBuildAndPatchPhase` + Lane 4 `finalizeAppPostRemediationPhase`).
 */
export async function defaultAppWorker(params) {
  const core = await runAppBuildAndPatchPhase(params);
  return finalizeAppPostRemediationPhase(core._postScanContext);
}

/**
 * Interactive Single-Repo Computational Pipeline (`0` LLM tokens):
 * Executes Phase 0 (SDLC context) + Phase 1 (repo-map, SCA, reachability, IQ/Nexus ladder)
 * + Quick Wins (Tracks A/B/C) + optional Tier-0.5 AST codemod dry-run/apply + mandatory native build
 * + 4-stage best-effort build recovery + 5 deterministic oracles + evidence bundle in ONE deterministic pass.
 *
 * Returns a compact `escalations[]` array listing ONLY items that genuinely require inferential LLM
 * subagents (`@foss-test-architect`, `@foss-remediator`, or `@foss-review-summarizer`).
 */
export async function runSingleRepoDeterministicPipeline({
  repoDir,
  repoUrl = null,
  appName = null,
  branch = 'main',
  rows = [],
  csvPath = null,
  verifyBuild = true,
  applyQuickWins = true,
  allowAutoCodemod = false,
  enableBuildRecovery = true,
  buildRecoveryReasoner = null,
  maxRecoveryHypotheses = 3,
  ...rest
} = {}) {
  const absRepo = path.resolve(repoDir);
  const resolvedAppName = appName || path.basename(absRepo);
  const resolvedRepoUrl = repoUrl || absRepo;

  let effectiveRows = Array.isArray(rows) ? rows : [];
  if (effectiveRows.length === 0 && csvPath && fs.existsSync(csvPath)) {
    const parsed = parseCiCsvFile(csvPath);
    effectiveRows = parsed.rows || [];
  }

  const result = await defaultAppWorker({
    repoUrl: resolvedRepoUrl,
    appName: resolvedAppName,
    repoDir: absRepo,
    branch,
    rows: effectiveRows,
    verifyBuild,
    applyQuickWins,
    allowAutoCodemod,
    enableBuildRecovery,
    buildRecoveryReasoner,
    maxRecoveryHypotheses,
    ...rest
  });

  const codemodResults = Array.isArray(result.codemodResults) ? result.codemodResults : [];

  const escalations = [];
  if (!result.buildVerified) {
    escalations.push({
      kind: 'BUILD_FAILURE_RECOVERY',
      recommendedAgent: '@foss-remediator',
      buildStatus: result.buildStatus,
      reason: result.buildDetail,
      escalationPacketPath: result.escalationPacket?.packetPath || null,
      compactPromptDigest: result.escalationPacket?.compactPromptDigest || null
    });
  }

  for (const cve of result.cves || []) {
    if (cve.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE && !cve.cleared) {
      const evDir = path.join(getStateDir(absRepo), 'evidence', cve.cveId);
      escalations.push({
        kind: 'TRACK_D_TEST_AND_MIGRATION',
        cveId: cve.cveId,
        packageKey: cve.packageKey,
        installedVersion: cve.installedVersion,
        targetVersion: cve.targetVersion,
        recommendedAgent: '@foss-test-architect -> @foss-remediator',
        testSpecPath: fs.existsSync(path.join(evDir, 'test-spec.json')) ? path.join(evDir, 'test-spec.json') : null,
        testSynthesisContextPath: fs.existsSync(path.join(evDir, 'test-synthesis-context.json'))
          ? path.join(evDir, 'test-synthesis-context.json')
          : null,
        reachabilityPacketPath: fs.existsSync(path.join(evDir, 'REACHABILITY_TRIAGE_PACKET.json'))
          ? path.join(evDir, 'REACHABILITY_TRIAGE_PACKET.json')
          : null,
        testPlanPath: fs.existsSync(path.join(evDir, 'test-plan.json')) ? path.join(evDir, 'test-plan.json') : null,
        proposalPath: cve.proposalPath || null,
        codemodHint: suggestZeroTokenCodemod({
          ecosystem: result.ecosystem,
          packageKey: cve.packageKey,
          installedVersion: cve.installedVersion,
          targetVersion: cve.targetVersion
        })
      });
    } else if (cve.track === TRACKS.NO_FIX_REMEDIATION_PLAN && !cve.cleared) {
      const evDir = path.join(getStateDir(absRepo), 'evidence', cve.cveId);
      escalations.push({
        kind: 'TRACK_E_ARCHITECTURAL_DECISION',
        cveId: cve.cveId,
        packageKey: cve.packageKey,
        installedVersion: cve.installedVersion,
        recommendedAgent: '@foss-test-architect (seam tests) + Human Architect Decision',
        testSpecPath: fs.existsSync(path.join(evDir, 'test-spec.json')) ? path.join(evDir, 'test-spec.json') : null,
        testSynthesisContextPath: fs.existsSync(path.join(evDir, 'test-synthesis-context.json'))
          ? path.join(evDir, 'test-synthesis-context.json')
          : null,
        reachabilityPacketPath: fs.existsSync(path.join(evDir, 'REACHABILITY_TRIAGE_PACKET.json'))
          ? path.join(evDir, 'REACHABILITY_TRIAGE_PACKET.json')
          : null,
        trackEBlueprintPacketPath: fs.existsSync(path.join(evDir, 'TRACK_E_BLUEPRINT_PACKET.json'))
          ? path.join(evDir, 'TRACK_E_BLUEPRINT_PACKET.json')
          : null,
        proposalPath: cve.proposalPath || null
      });
    } else if (cve.status === 'ESCALATED_BUILD_FAILURE') {
      escalations.push({
        kind: 'ISOLATED_POISON_PILL_CVE',
        cveId: cve.cveId,
        packageKey: cve.packageKey,
        installedVersion: cve.installedVersion,
        targetVersion: cve.targetVersion,
        recommendedAgent: '@foss-remediator',
        escalationPacketPath: result.escalationPacket?.packetPath || null
      });
    }
  }

  const maxBlastScore = Math.max(0, ...(result.cves || []).map((c) => Number(c.blastScore || 0)));
  // Skip adversarial LLM review on untouched paused Track E proposals (0 edits made), while ALWAYS
  // reviewing edited Track D upgrades, high blast-radius changes, failed builds, OR builds that required recovery!
  const hasEditedScrutinyTrack = (result.cves || []).some(
    (c) =>
      c.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE &&
      (Boolean(c.cleared) || codemodResults.some((cm) => cm.cveId === c.cveId && cm.applied))
  );
  const wasBuildRecovered = Boolean(result.buildRecovery?.attempted);
  const needsAdversarialReview = hasEditedScrutinyTrack || wasBuildRecovered || maxBlastScore > 4 || !result.buildVerified;

  return {
    mode: 'DETERMINISTIC_SINGLE_REPO_PASS',
    tokensUsed: 0,
    allClearedWithoutLlm: escalations.length === 0 && result.buildVerified,
    skipAdversarialReview: !needsAdversarialReview,
    maxBlastScore,
    codemodResults,
    escalations,
    result
  };
}

export function getAppResultsDir(outDir) {
  return path.join(path.resolve(outDir), 'app-results');
}

export function saveAppResultManifest(outDir, appResult) {
  const dir = getAppResultsDir(outDir);
  fs.mkdirSync(dir, { recursive: true });
  const slug = slugifyRepoUrl(appResult.repoUrl || appResult.appName || 'app');
  const filePath = path.join(dir, `${slug}.json`);
  const tmp = `${filePath}.tmp`;
  fs.writeFileSync(
    tmp,
    JSON.stringify({ ...appResult, updatedAt: new Date().toISOString() }, null, 2) + '\n',
    'utf8'
  );
  fs.renameSync(tmp, filePath);
  return filePath;
}

export function loadAppResultManifests(outDir) {
  const dir = getAppResultsDir(outDir);
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const name of fs.readdirSync(dir).sort()) {
    if (!name.endsWith('.json')) continue;
    try {
      results.push(JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')));
    } catch {
      // skip corrupt temp file
    }
  }
  return results;
}

/**
 * Loads existing portfolio trend history from `<outDir>/portfolio-history.jsonl`.
 */
export function loadPortfolioHistory(outDir) {
  const historyPath = path.join(outDir, 'portfolio-history.jsonl');
  if (!fs.existsSync(historyPath)) return [];
  return fs
    .readFileSync(historyPath, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

/**
 * Aggregates application-level worker results into portfolio metrics segmented by criticality,
 * track, disposition (Cleared vs Remaining Open), and application health.
 */
export function aggregatePortfolioResults(appResults, { runId = null, durationMs = 0, concurrency = 1, executionPlan = null } = {}) {
  const allCves = [];
  for (const app of appResults) {
    for (const c of sanitizeValidFindings(app.cves || [])) {
      allCves.push({ ...c, severity: normalizeSeverity(c.severity) });
    }
  }

  const totalByCriticality = emptyCriticalityMap();
  const clearedByCriticality = emptyCriticalityMap();
  const remainingByCriticality = emptyCriticalityMap();
  const remainingBreakdownByCrit = {};
  for (const level of CRITICALITY_ORDER) {
    remainingBreakdownByCrit[level] = { majorUpgrade: 0, noFix: 0, other: 0 };
  }

  const byTrack = {
    [TRACKS.DEAD_DEPENDENCY_REMOVAL]: { total: 0, cleared: 0, remaining: 0 },
    [TRACKS.MINOR_OR_PATCH_UPGRADE]: { total: 0, cleared: 0, remaining: 0 },
    [TRACKS.OPENVEX_NOT_AFFECTED]: { total: 0, cleared: 0, remaining: 0 },
    [TRACKS.MAJOR_UPGRADE_DEEP_DIVE]: { total: 0, cleared: 0, remaining: 0 },
    [TRACKS.NO_FIX_REMEDIATION_PLAN]: { total: 0, cleared: 0, remaining: 0 },
    OTHER: { total: 0, cleared: 0, remaining: 0 }
  };

  for (const item of allCves) {
    const sev = normalizeSeverity(item.severity);
    const isCleared = Boolean(item.cleared || CLEARED_PHASES.has(item.status));
    totalByCriticality[sev] += 1;
    if (isCleared) {
      clearedByCriticality[sev] += 1;
    } else {
      remainingByCriticality[sev] += 1;
      if (item.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) remainingBreakdownByCrit[sev].majorUpgrade += 1;
      else if (item.track === TRACKS.NO_FIX_REMEDIATION_PLAN) remainingBreakdownByCrit[sev].noFix += 1;
      else remainingBreakdownByCrit[sev].other += 1;
    }

    const bucket = byTrack[item.track] || byTrack.OTHER;
    bucket.total += 1;
    if (isCleared) bucket.cleared += 1;
    else bucket.remaining += 1;
  }

  const totalCves = allCves.length;
  const clearedTotal = allCves.filter((c) => c.cleared || CLEARED_PHASES.has(c.status)).length;
  const remainingTotal = totalCves - clearedTotal;
  const clearanceRatePct = totalCves > 0 ? Math.round((clearedTotal / totalCves) * 100) : 100;

  const quickWinsTotal =
    byTrack[TRACKS.DEAD_DEPENDENCY_REMOVAL].total +
    byTrack[TRACKS.MINOR_OR_PATCH_UPGRADE].total +
    byTrack[TRACKS.OPENVEX_NOT_AFFECTED].total;
  const quickWinsCleared =
    byTrack[TRACKS.DEAD_DEPENDENCY_REMOVAL].cleared +
    byTrack[TRACKS.MINOR_OR_PATCH_UPGRADE].cleared +
    byTrack[TRACKS.OPENVEX_NOT_AFFECTED].cleared;
  const scrutinyTotal =
    byTrack[TRACKS.MAJOR_UPGRADE_DEEP_DIVE].total + byTrack[TRACKS.NO_FIX_REMEDIATION_PLAN].total;
  const scrutinyRemaining =
    byTrack[TRACKS.MAJOR_UPGRADE_DEEP_DIVE].remaining + byTrack[TRACKS.NO_FIX_REMEDIATION_PLAN].remaining;

  const priorityRemaining = allCves
    .filter((c) => !(c.cleared || CLEARED_PHASES.has(c.status)))
    .sort((a, b) => {
      if (Boolean(a.kev) !== Boolean(b.kev)) return a.kev ? -1 : 1;
      if (Boolean(a.baselineQuarantined) !== Boolean(b.baselineQuarantined)) {
        return a.baselineQuarantined ? -1 : 1;
      }
      const sa = CRITICALITY_ORDER.indexOf(normalizeSeverity(a.severity));
      const sb = CRITICALITY_ORDER.indexOf(normalizeSeverity(b.severity));
      if (sa !== sb) return sa - sb;
      return String(a.appName || '').localeCompare(String(b.appName || ''));
    });

  // Compute Shared (cross-application systemic) vs Unique (single-app) CVE analytics
  const cveMap = new Map();
  for (const item of allCves) {
    if (!cveMap.has(item.cveId)) {
      cveMap.set(item.cveId, {
        cveId: item.cveId,
        packageKey: item.packageKey,
        severity: normalizeSeverity(item.severity),
        apps: new Set(),
        clearedApps: 0,
        remainingApps: 0,
        quarantinedCount: 0
      });
    }
    const entry = cveMap.get(item.cveId);
    entry.apps.add(item.appName || item.repoUrl);
    if (item.cleared || CLEARED_PHASES.has(item.status)) entry.clearedApps += 1;
    else entry.remainingApps += 1;
    if (item.baselineQuarantined && !item.baselineQuarantineUnblocked) entry.quarantinedCount += 1;
  }

  const sharedCves = Array.from(cveMap.values())
    .filter((e) => e.apps.size >= 2)
    .map((e) => ({ ...e, apps: Array.from(e.apps).sort(), appCount: e.apps.size }))
    .sort((a, b) => {
      const sa = CRITICALITY_ORDER.indexOf(a.severity);
      const sb = CRITICALITY_ORDER.indexOf(b.severity);
      if (sa !== sb) return sa - sb;
      return b.appCount - a.appCount;
    });
  const uniqueCveIds = Array.from(cveMap.values())
    .filter((e) => e.apps.size === 1)
    .map((e) => e.cveId);

  const quarantinedItems = allCves.filter((c) => c.baselineQuarantined);
  const failedAppsList = appResults.filter((a) => a.status !== 'COMPLETED');

  // Corporate / Shared Parent BOM Escalation Rollup + Fleet Parent Leverage Cohorts across portfolio apps
  const corpParentMap = new Map();
  const fleetParentCohortsMap = new Map();
  for (const app of appResults) {
    const pInfo = app.bomSummary?.parent;
    if (pInfo?.packageKey) {
      const pRel = app.bomSummary?.parentReleaseContext || null;
      const pKey = `${pInfo.packageKey}@${pInfo.version || 'unknown'}`;
      if (!fleetParentCohortsMap.has(pKey)) {
        fleetParentCohortsMap.set(pKey, {
          parentKey: pInfo.packageKey,
          installedVersion: pInfo.version || 'unknown',
          recommendedVersion: pRel?.targetVersion || null,
          availability: pRel?.availability || (app.bomSummary?.lockedParents?.length ? 'PLATFORM_ESCALATION' : 'MONITORED'),
          scmRepoUrl: app.bomSummary?.scmRepoUrl || null,
          affectedRepos: new Set(),
          subsumedCvesCount: 0,
          criticalHighCleared: 0,
          staleOverridesCleaned: 0,
          childFixes: []
        });
      }
      const cohort = fleetParentCohortsMap.get(pKey);
      cohort.affectedRepos.add(app.appName || app.repoUrl);
      if (pRel?.targetVersion && !cohort.recommendedVersion) cohort.recommendedVersion = pRel.targetVersion;
      if (pRel?.availability && cohort.availability === 'MONITORED') cohort.availability = pRel.availability;
      cohort.subsumedCvesCount += (app.bomSummary?.subsumedCves || []).length;
      cohort.staleOverridesCleaned += (pRel?.cleanedStaleOverrides || []).length +
        (app.bomSummary?.upgradedBoms || []).reduce((s, b) => s + (b.cleanedStaleOverrides?.length || 0), 0);
      for (const c of app.cves || []) {
        const sev = normalizeSeverity(c.severity);
        if (c.cleared && (sev === 'CRITICAL' || sev === 'HIGH')) cohort.criticalHighCleared += 1;
        if (c.packageKey && c.targetVersion && c.packageKey !== pInfo.packageKey) {
          cohort.childFixes.push({
            cveId: c.cveId,
            packageKey: c.packageKey,
            installedVersion: c.installedVersion,
            targetVersion: c.targetVersion,
            findingCount: 1
          });
        }
      }
    }

    for (const esc of app.bomSummary?.corporateParentEscalations || []) {
      const key = `${esc.packageKey}@${esc.installedVersion || 'unknown'}`;
      if (!corpParentMap.has(key)) {
        corpParentMap.set(key, {
          packageKey: esc.packageKey,
          installedVersion: esc.installedVersion || 'unknown',
          role: esc.role,
          severity: normalizeSeverity(esc.severity),
          cves: new Set(),
          apps: new Set(),
          downstreamOpenCveCount: 0,
          childFixes: []
        });
      }
      const entry = corpParentMap.get(key);
      entry.cves.add(esc.cveId);
      entry.apps.add(app.appName || app.repoUrl);
      entry.downstreamOpenCveCount += (app.cves || []).filter((c) => !c.cleared && c.cveId !== esc.cveId).length;
      for (const c of app.cves || []) {
        if (c.packageKey && c.targetVersion && c.packageKey !== esc.packageKey) {
          entry.childFixes.push({
            cveId: c.cveId,
            packageKey: c.packageKey,
            installedVersion: c.installedVersion,
            targetVersion: c.targetVersion,
            findingCount: 1
          });
        }
      }
    }
  }
  const corporateParentRollup = Array.from(corpParentMap.values())
    .map((e) => {
      const appsArr = Array.from(e.apps).sort();
      const proposal = generateExternalParentPatchProposal({
        parentKey: e.packageKey,
        currentVersion: e.installedVersion,
        childFixes: e.childFixes,
        affectedRepos: appsArr,
        effectiveParentModel: e.effectiveParentModel || null
      });
      return {
        packageKey: e.packageKey,
        installedVersion: e.installedVersion,
        role: e.role,
        severity: e.severity,
        cves: Array.from(e.cves).sort(),
        apps: appsArr,
        appCount: appsArr.length,
        downstreamOpenCveCount: e.downstreamOpenCveCount,
        parentPatchProposal: proposal
      };
    })
    .sort((a, b) => b.appCount - a.appCount);

  const parentBomCohorts = Array.from(fleetParentCohortsMap.values())
    .map((c) => {
      const reposArr = Array.from(c.affectedRepos).sort();
      const patchProposal =
        c.childFixes.length > 0
          ? generateExternalParentPatchProposal({
              parentKey: c.parentKey,
              currentVersion: c.installedVersion,
              suggestedNextVersion: c.recommendedVersion,
              childFixes: c.childFixes,
              affectedRepos: reposArr
            })
          : null;
      return {
        parentKey: c.parentKey,
        installedVersion: c.installedVersion,
        recommendedVersion: c.recommendedVersion,
        availability: c.availability,
        scmRepoUrl: c.scmRepoUrl,
        affectedReposCount: reposArr.length,
        affectedRepos: reposArr,
        subsumedCvesCount: c.subsumedCvesCount,
        criticalHighCleared: c.criticalHighCleared,
        staleOverridesCleaned: c.staleOverridesCleaned,
        leverageMultiplier: Math.max(1, reposArr.length),
        proposedPomPatchXml: patchProposal?.proposedPomPatchXml || null
      };
    })
    .sort((a, b) => b.affectedReposCount - a.affectedReposCount || a.parentKey.localeCompare(b.parentKey));

  return {
    runId: runId || new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19),
    timestamp: new Date().toISOString(),
    concurrency,
    durationMs,
    totalApps: appResults.length,
    succeededApps: appResults.filter((a) => a.status === 'COMPLETED').length,
    failedApps: failedAppsList.length,
    failedAppsList: failedAppsList.map((a) => ({
      appName: a.appName,
      repoUrl: a.repoUrl,
      status: a.status,
      error: a.error || 'Worker failed'
    })),
    totalCves,
    uniqueDistinctCves: cveMap.size,
    sharedCves,
    corporateParentRollup,
    parentBomCohorts,
    uniqueOnlyCveCount: uniqueCveIds.length,
    quarantinedTotal: quarantinedItems.length,
    quarantinedUnblocked: quarantinedItems.filter((c) => c.baselineQuarantineUnblocked || c.cleared || CLEARED_PHASES.has(c.status)).length,
    quarantinedStillBlocked: quarantinedItems.filter((c) => !(c.baselineQuarantineUnblocked || c.cleared || CLEARED_PHASES.has(c.status))).length,
    clearedTotal,
    remainingTotal,
    clearanceRatePct,
    quickWinsTotal,
    quickWinsCleared,
    scrutinyTotal,
    scrutinyRemaining,
    totalByCriticality,
    clearedByCriticality,
    remainingByCriticality,
    remainingBreakdownByCrit,
    byTrack,
    priorityRemaining,
    executionPlan,
    apps: appResults,
    allCves
  };
}

/**
 * Aggregates existing application directories (e.g. after parallel OpenCode/Copilot subagent runs)
 * by reading each repo's `.foss-remediator/state.json` and evidence directory.
 */
export function collectAppResultsFromWorkspaces(repoDirs) {
  const results = [];
  for (const rawDir of repoDirs) {
    const repoDir = path.resolve(rawDir);
    const state = loadState(repoDir);
    if (!state) continue;
    const repoUrl = state.repoUrl || repoDir;
    const appName = deriveAppName(repoUrl);
    const evidenceRoot = path.join(getStateDir(repoDir), 'evidence');
    const cves = Object.values(state.cves || {}).map((c) => {
      const cveDir = path.join(evidenceRoot, c.cveId);
      const deepDivePath = path.join(cveDir, 'DEEP_DIVE.md');
      const vexPath = path.join(cveDir, `${c.cveId}.openvex.json`);
      const proposalPath = fs.existsSync(path.join(cveDir, 'REMEDIATION_PLAN_PROPOSAL.md'))
        ? path.join(cveDir, 'REMEDIATION_PLAN_PROPOSAL.md')
        : fs.existsSync(path.join(cveDir, 'COVERAGE_IMPACT_AND_TEST_PROPOSAL.md'))
          ? path.join(cveDir, 'COVERAGE_IMPACT_AND_TEST_PROPOSAL.md')
          : null;
      return {
        repoUrl,
        appName,
        ecosystem: state.ecosystem || 'unknown',
        branch: state.branch || '',
        cveId: c.cveId,
        packageKey: c.packageKey,
        installedVersion: c.installedVersion,
        targetVersion: c.targetVersion,
        severity: normalizeSeverity(c.severity),
        slaDueDate: c.slaDueDate || null,
        reachability: c.reachability,
        track: c.track,
        status: c.phase,
        cleared: CLEARED_PHASES.has(c.phase),
        prReady: CLEARED_PHASES.has(c.phase),
        recommendedAction:
          c.track === TRACKS.NO_FIX_REMEDIATION_PLAN
            ? 'Architect/AppSec decision on 5-option plan (GR-008)'
            : c.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE
              ? 'Complete major upgrade & verify confidence tests'
              : 'Review & merge',
        evidencePath: path.join(cveDir, 'SUMMARY.md'),
        deepDivePath: fs.existsSync(deepDivePath) ? deepDivePath : null,
        vexPath: fs.existsSync(vexPath) ? vexPath : null,
        proposalPath
      };
    });

    results.push({
      repoUrl,
      appName,
      ecosystem: state.ecosystem || 'unknown',
      repoDir,
      branch: state.branch || '',
      status: 'COMPLETED',
      durationMs: 0,
      reviewReportPath: path.join(evidenceRoot, 'HUMAN_REVIEW_REPORT.md'),
      cves
    });
  }
  return results;
}

/**
 * Persists trend history (`portfolio-history.jsonl`), structured JSON (`portfolio-metrics.json`),
 * CSV/summary (`portfolio-report.csv`, `PORTFOLIO_SUMMARY.md`), and the executive leadership report
 * (`EXECUTIVE_PORTFOLIO_SUMMARY.md`).
 */
export function writeExecutivePortfolioSummary(outDir, metrics, { recordHistory = true } = {}) {
  fs.mkdirSync(outDir, { recursive: true });
  const historyPath = path.join(outDir, 'portfolio-history.jsonl');
  const priorHistory = loadPortfolioHistory(outDir);

  const snapshot = {
    runId: metrics.runId,
    timestamp: metrics.timestamp,
    totalApps: metrics.totalApps,
    totalCves: metrics.totalCves,
    clearedTotal: metrics.clearedTotal,
    remainingTotal: metrics.remainingTotal,
    clearanceRatePct: metrics.clearanceRatePct,
    quickWinsCleared: metrics.quickWinsCleared,
    scrutinyRemaining: metrics.scrutinyRemaining,
    remainingByCriticality: metrics.remainingByCriticality
  };

  const fullHistory = [...priorHistory, snapshot];
  if (recordHistory) {
    fs.appendFileSync(historyPath, JSON.stringify(snapshot) + '\n', 'utf8');
  }

  const prev = priorHistory.length > 0 ? priorHistory[priorHistory.length - 1] : null;
  const deltaRemaining = prev ? snapshot.remainingTotal - prev.remainingTotal : -snapshot.clearedTotal;
  const deltaCritHigh = prev
    ? (snapshot.remainingByCriticality.CRITICAL + snapshot.remainingByCriticality.HIGH) -
      (prev.remainingByCriticality.CRITICAL + prev.remainingByCriticality.HIGH)
    : -(metrics.clearedByCriticality.CRITICAL + metrics.clearedByCriticality.HIGH);

  const formatDelta = (n) => (n === 0 ? '0' : n > 0 ? `+${n}` : `${n}`);

  const critRows = CRITICALITY_ORDER.filter(
    (level) =>
      level !== 'UNKNOWN' ||
      metrics.totalByCriticality.UNKNOWN > 0 ||
      metrics.remainingByCriticality.UNKNOWN > 0
  ).map((level) => {
    const total = metrics.totalByCriticality[level];
    const cleared = metrics.clearedByCriticality[level];
    const rem = metrics.remainingByCriticality[level];
    const pct = total > 0 ? `${Math.round((cleared / total) * 100)}%` : '-';
    const bd = metrics.remainingBreakdownByCrit[level];
    const detail =
      rem === 0
        ? 'All cleared'
        : [
            bd.majorUpgrade ? `${bd.majorUpgrade} Major Upgrade` : null,
            bd.noFix ? `${bd.noFix} No-Fix / EOL` : null,
            bd.other ? `${bd.other} Other` : null
          ]
            .filter(Boolean)
            .join(', ');
    return mdTableRow([`**${level}**`, String(total), String(cleared), `**${rem}**`, detail, pct]);
  });

  const critTotalRow = mdTableRow([
    '**TOTAL**',
    `**${metrics.totalCves}**`,
    `**${metrics.clearedTotal}**`,
    `**${metrics.remainingTotal}**`,
    `${metrics.byTrack[TRACKS.MAJOR_UPGRADE_DEEP_DIVE].remaining} Major Upgrade, ${metrics.byTrack[TRACKS.NO_FIX_REMEDIATION_PLAN].remaining} No-Fix / EOL`,
    `**${metrics.clearanceRatePct}%**`
  ]);

  // Build trend table (show Baseline -> Run progression even on Run 1, plus full multi-run history)
  const trendEntries =
    fullHistory.length === 1
      ? [
          {
            label: 'Pre-Remediation Baseline',
            totalCves: snapshot.totalCves,
            clearedTotal: 0,
            remainingTotal: snapshot.totalCves,
            remCrit: metrics.totalByCriticality.CRITICAL,
            remHigh: metrics.totalByCriticality.HIGH,
            remMedLow: metrics.totalByCriticality.MEDIUM + metrics.totalByCriticality.LOW,
            pct: '0%'
          },
          {
            label: `Run ${snapshot.runId}`,
            totalCves: snapshot.totalCves,
            clearedTotal: snapshot.clearedTotal,
            remainingTotal: snapshot.remainingTotal,
            remCrit: snapshot.remainingByCriticality.CRITICAL,
            remHigh: snapshot.remainingByCriticality.HIGH,
            remMedLow: snapshot.remainingByCriticality.MEDIUM + snapshot.remainingByCriticality.LOW,
            pct: `${snapshot.clearanceRatePct}%`
          }
        ]
      : fullHistory.slice(-10).map((h, idx) => ({
          label: `Run ${idx + 1} (${h.runId})`,
          totalCves: h.totalCves,
          clearedTotal: h.clearedTotal,
          remainingTotal: h.remainingTotal,
          remCrit: h.remainingByCriticality?.CRITICAL ?? 0,
          remHigh: h.remainingByCriticality?.HIGH ?? 0,
          remMedLow: (h.remainingByCriticality?.MEDIUM ?? 0) + (h.remainingByCriticality?.LOW ?? 0),
          pct: `${h.clearanceRatePct}%`
        }));

  const maxY = Math.max(5, ...trendEntries.map((t) => t.totalCves), ...trendEntries.map((t) => t.remainingTotal));
  const chartLabels = trendEntries.map((t, i) => `"${fullHistory.length === 1 ? (i === 0 ? 'Baseline' : 'Post-Run') : `R${i + 1}`}"`).join(', ');
  const chartRemaining = trendEntries.map((t) => t.remainingTotal).join(', ');
  const chartCritHigh = trendEntries.map((t) => t.remCrit + t.remHigh).join(', ');

  const appRollupRows = metrics.apps.map((app) => {
    const cleanCves = sanitizeValidFindings(app.cves || []);
    const total = cleanCves.length;
    const cleared = cleanCves.filter((c) => c.cleared || CLEARED_PHASES.has(c.status)).length;
    const remaining = total - cleared;
    const remCrit = cleanCves.filter(
      (c) => !(c.cleared || CLEARED_PHASES.has(c.status)) && normalizeSeverity(c.severity) === 'CRITICAL'
    ).length;
    const remHigh = cleanCves.filter(
      (c) => !(c.cleared || CLEARED_PHASES.has(c.status)) && normalizeSeverity(c.severity) === 'HIGH'
    ).length;
    const relReport = app.reviewReportPath ? toRelPosix(outDir, app.reviewReportPath) : '';
    const prPkgNote =
      total === 0
        ? 'No findings — no PR package needed'
        : app.tieredPrPackage?.emitted === false
          ? 'No PR package (0 patches applied)'
          : '';
    const link =
      total === 0
        ? 'No findings (Clean)'
        : relReport
          ? `${prPkgNote ? `${prPkgNote} · ` : ''}[Human Review Report](${relReport})`
          : prPkgNote || '-';
    const buildBadge = app.buildStatus
      ? `\`${app.buildStatus}\``
      : app.status === 'COMPLETED'
        ? '`BUILD_NOT_EXECUTED_UNVERIFIED`'
        : `**${app.status}**`;
    return mdTableRow([
      `**${app.appName}**`,
      `\`${app.ecosystem || 'unknown'}\``,
      total === 0 ? 'No findings' : String(total),
      total === 0 ? '-' : String(cleared),
      total === 0 ? '**0**' : `**${remaining}**`,
      total === 0 ? '0C / 0H' : `${remCrit}C / ${remHigh}H`,
      buildBadge,
      app.status === 'COMPLETED' ? `${app.durationMs}ms` : `**${app.status}**`,
      link
    ]);
  });

  const actionQueue = metrics.priorityRemaining.slice(0, 25).map((item) => {
    const linkTarget = item.deepDivePath || item.proposalPath || item.evidencePath;
    const relLink = linkTarget ? `[Deep Dive](${toRelPosix(outDir, linkTarget)})` : '-';
    return mdTableRow([
      `**${normalizeSeverity(item.severity)}**${item.kev ? ' (KEV)' : ''}`,
      item.appName,
      `\`${item.cveId}\``,
      `\`${item.packageKey || '-'}\``,
      `\`${item.track || '-'}\``,
      item.recommendedAction || item.status,
      item.slaDueDate || '-',
      relLink
    ]);
  });

  const buildVerifiedApps = (metrics.apps || []).filter(
    (a) =>
      a.buildVerified === true ||
      a.buildStatus === 'BUILD_PASSED' ||
      a.buildStatus === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK' ||
      a.buildStatus === 'BUILD_PASSED_AFTER_AUTO_RECOVERY' ||
      a.buildStatus === 'BUILD_PASSED_PARTIAL_QUICK_WINS' ||
      a.buildStatus === 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT'
  ).length;
  const buildVerifiedPct = metrics.totalApps > 0 ? Math.round((buildVerifiedApps / metrics.totalApps) * 100) : 100;
  const allCveList = metrics.allCves || [];
  const t1Total = allCveList.filter((c) => classifyRemediationTier(c).tierNumber === 1).length;
  const t1Cleared = allCveList.filter((c) => classifyRemediationTier(c).tierNumber === 1 && (c.cleared || CLEARED_PHASES.has(c.status))).length;
  const t2Total = allCveList.filter((c) => classifyRemediationTier(c).tierNumber === 2).length;
  const t2Cleared = allCveList.filter((c) => classifyRemediationTier(c).tierNumber === 2 && (c.cleared || CLEARED_PHASES.has(c.status))).length;
  const t3Total = allCveList.filter((c) => classifyRemediationTier(c).tierNumber === 3).length;
  const t3Cleared = allCveList.filter((c) => classifyRemediationTier(c).tierNumber === 3 && (c.cleared || CLEARED_PHASES.has(c.status))).length;
  const kevOpenCount = allCveList.filter((c) => !(c.cleared || CLEARED_PHASES.has(c.status)) && Boolean(c.kev)).length;
  const ssvcUrgentCount = allCveList.filter(
    (c) => !(c.cleared || CLEARED_PHASES.has(c.status)) && (c.ssvcDecision === 'ACT' || c.ssvcDecision === 'ATTEND')
  ).length;

  // Concise data-driven CVE ID Breakdown summary (grouped by distinct CVE ID for senior visibility; full per-repo slice in Excel)
  const cveBreakdownMap = new Map();
  for (const item of allCveList) {
    const cid = String(item.cveId || 'UNKNOWN').toUpperCase();
    if (!cveBreakdownMap.has(cid)) {
      cveBreakdownMap.set(cid, {
        cveId: cid,
        severity: normalizeSeverity(item.severity),
        kev: Boolean(item.kev),
        ssvc: item.ssvcDecision || (item.kev ? 'ACT' : '-'),
        tier: classifyRemediationTier(item).tierLabel,
        packageKey: item.packageKey || '-',
        apps: new Set(),
        cleared: 0,
        total: 0
      });
    }
    const e = cveBreakdownMap.get(cid);
    e.apps.add(item.appName || item.repoUrl || 'app');
    e.total += 1;
    if (item.cleared || CLEARED_PHASES.has(item.status)) e.cleared += 1;
    if (item.kev) e.kev = true;
  }
  const cveBreakdownSummaryRows = Array.from(cveBreakdownMap.values())
    .sort((a, b) => {
      const sa = CRITICALITY_ORDER.indexOf(a.severity);
      const sb = CRITICALITY_ORDER.indexOf(b.severity);
      if (sa !== sb) return sa - sb;
      return b.total - a.total;
    })
    .slice(0, 30)
    .map((e) =>
      mdTableRow([
        `\`${e.cveId}\``,
        `**${e.severity}**${e.kev ? ' (KEV)' : ''}`,
        `\`${e.ssvc}\``,
        e.tier,
        `\`${e.packageKey}\``,
        String(e.apps.size),
        `${e.cleared}/${e.total}`
      ])
    );

  const execMd = [
    '# Executive Portfolio Summary — FOSS Vulnerability Remediation',
    '',
    `> **Executive Headline:** **${metrics.clearanceRatePct}%** immediate vulnerability reduction (**${metrics.clearedTotal}/${metrics.totalCves}** cleared across **${metrics.totalApps}** applications; **${buildVerifiedApps}/${metrics.totalApps}** [**${buildVerifiedPct}%**] real-build verified). **${metrics.remainingTotal} open** (**${metrics.remainingByCriticality.CRITICAL} Critical**, **${metrics.remainingByCriticality.HIGH} High**, **${kevOpenCount} KEV open**) | Trend vs. ${prev ? `Run ${prev.runId}` : 'Baseline'}: **${formatDelta(deltaRemaining)} open**, **${formatDelta(deltaCritHigh)} Critical+High**. Full filterable CVE workbook: [**EXECUTIVE_CVE_BREAKDOWN.xlsx**](./EXECUTIVE_CVE_BREAKDOWN.xlsx).`,
    '',
    '## Executive KPI Scorecard',
    '',
    '| Metric | Current Value | Signal / Trend |',
    '| :--- | :---: | :--- |',
    mdTableRow(['**Applications Scanned & Completed**', `**${metrics.succeededApps}/${metrics.totalApps}**`, `Failed: ${metrics.failedApps} | Build-Verified: **${buildVerifiedApps}/${metrics.totalApps} (${buildVerifiedPct}%)**`]),
    mdTableRow(['**Total Findings (Distinct CVEs)**', `**${metrics.totalCves} (${metrics.uniqueDistinctCves ?? cveBreakdownMap.size})**`, `Shared cross-app CVEs: **${(metrics.sharedCves || []).length}** | App-unique: **${metrics.uniqueOnlyCveCount ?? 0}**`]),
    mdTableRow(['**Immediate Clearance Rate**', `**${metrics.clearanceRatePct}% (${metrics.clearedTotal}/${metrics.totalCves})**`, `Delta vs ${prev ? `Run ${prev.runId}` : 'Baseline'}: Remaining Open **${formatDelta(deltaRemaining)}**`]),
    mdTableRow(['**Open Risk Posture (Critical / High)**', `**${metrics.remainingByCriticality.CRITICAL}C / ${metrics.remainingByCriticality.HIGH}H**`, `Delta C+H: **${formatDelta(deltaCritHigh)}** | Open KEV: **${kevOpenCount}** | SSVC ACT/ATTEND: **${ssvcUrgentCount}**`]),
    mdTableRow(['**3-Tier PR-Ready Delivery Split**', `**T1: ${t1Total} · T2: ${t2Total} · T3: ${t3Total}**`, `Tier 1 Quick Wins cleared: **${t1Cleared}/${t1Total}** · Tier 2 Major: **${t2Total - t2Cleared} open** · Tier 3 No-Fix/EOL: **${t3Total - t3Cleared} open**`]),
    mdTableRow(['**Run Throughput & Metadata**', `**${metrics.durationMs}ms (x${metrics.concurrency})**`, `Run ID: \`${metrics.runId}\` | Excel: [\`EXECUTIVE_CVE_BREAKDOWN.xlsx\`](./EXECUTIVE_CVE_BREAKDOWN.xlsx)`]),
    ...((metrics.quarantinedTotal || 0) > 0
      ? [
          '',
          `- **Nexus Firewall Quarantine Impact:** **${metrics.quarantinedTotal}** quarantined baseline finding(s) (**${metrics.quarantinedUnblocked}** auto-unblocked via Quick Wins, **${metrics.quarantinedStillBlocked}** requiring Scrutiny/Decision).`
        ]
      : []),
    ...((metrics.failedAppsList || []).length > 0
      ? [
          '',
          `> **Partial Run Recovery Notice:** ${metrics.failedAppsList.length} application(s) failed (${metrics.failedAppsList.map((f) => `\`${f.appName}\``).join(', ')}). Re-run failed apps via \`portfolio-retry\` and re-aggregate via \`portfolio-aggregate\`.`
        ]
      : []),
    '',
    '## 1. Remaining Open Items by Criticality',
    '',
    '| Criticality | Total Scanned | Cleared (Quick Wins / Fixed) | Remaining Open | Open Breakdown | Reduction % |',
    '| :--- | :---: | :---: | :---: | :--- | :---: |',
    ...critRows,
    critTotalRow,
    '',
    '## 2. Remediation Burn-Down Trend',
    '',
    '| Milestone / Run | Total CVEs | Cleared | Remaining Open | Remaining Critical | Remaining High | Remaining Med/Low | Reduction % |',
    '| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |',
    ...trendEntries.map((t) =>
      mdTableRow([
        t.label,
        String(t.totalCves),
        String(t.clearedTotal),
        `**${t.remainingTotal}**`,
        String(t.remCrit),
        String(t.remHigh),
        String(t.remMedLow),
        t.pct
      ])
    ),
    '',
    '```mermaid',
    'xychart-beta',
    '  title "Remaining Vulnerabilities Trend (Total Open vs Critical+High)"',
    `  x-axis [${chartLabels}]`,
    `  y-axis "Open CVEs" 0 --> ${maxY}`,
    `  bar [${chartRemaining}]`,
    `  line [${chartCritHigh}]`,
    '```',
    '',
    '## 3. Quick Wins Delivered vs. Scrutiny Backlog',
    '',
    '| Category | Remediation Track | Total | Cleared | Remaining | Executive Interpretation |',
    '| :--- | :--- | :---: | :---: | :---: | :--- |',
    mdTableRow([
      '**Quick Win**',
      'Track B — Unused Dependencies Removed',
      String(metrics.byTrack[TRACKS.DEAD_DEPENDENCY_REMOVAL].total),
      String(metrics.byTrack[TRACKS.DEAD_DEPENDENCY_REMOVAL].cleared),
      String(metrics.byTrack[TRACKS.DEAD_DEPENDENCY_REMOVAL].remaining),
      'Zero code imports — immediate attack-surface reduction.'
    ]),
    mdTableRow([
      '**Quick Win**',
      'Track C — Safe Minor / Patch Upgrades',
      String(metrics.byTrack[TRACKS.MINOR_OR_PATCH_UPGRADE].total),
      String(metrics.byTrack[TRACKS.MINOR_OR_PATCH_UPGRADE].cleared),
      String(metrics.byTrack[TRACKS.MINOR_OR_PATCH_UPGRADE].remaining),
      'Non-breaking upgrades with >= 3 months OSS support.'
    ]),
    mdTableRow([
      '**Quick Win**',
      'Track A — Unreachable (OpenVEX)',
      String(metrics.byTrack[TRACKS.OPENVEX_NOT_AFFECTED].total),
      String(metrics.byTrack[TRACKS.OPENVEX_NOT_AFFECTED].cleared),
      String(metrics.byTrack[TRACKS.OPENVEX_NOT_AFFECTED].remaining),
      '0 code edits; machine-readable OpenVEX v0.2.0 attestation.'
    ]),
    mdTableRow([
      '**Scrutiny**',
      'Track D — Major Version Upgrades',
      String(metrics.byTrack[TRACKS.MAJOR_UPGRADE_DEEP_DIVE].total),
      String(metrics.byTrack[TRACKS.MAJOR_UPGRADE_DEEP_DIVE].cleared),
      String(metrics.byTrack[TRACKS.MAJOR_UPGRADE_DEEP_DIVE].remaining),
      'Breaking API changes — confidence test suite & review required.'
    ]),
    mdTableRow([
      '**Scrutiny**',
      'Track E — No Upstream Fix / EOL',
      String(metrics.byTrack[TRACKS.NO_FIX_REMEDIATION_PLAN].total),
      String(metrics.byTrack[TRACKS.NO_FIX_REMEDIATION_PLAN].cleared),
      String(metrics.byTrack[TRACKS.NO_FIX_REMEDIATION_PLAN].remaining),
      'Paused by GR-008 — Architect & AppSec choose Option 1-5.'
    ]),
    '',
    '## 4. Application Portfolio Rollup (Divide & Conquer Results)',
    '',
    '| Application | Ecosystem | Total CVEs | Cleared | Remaining | Remaining (C/H) | Build Status | Worker Status | App Review Report |',
    '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |',
    ...appRollupRows,
    ...((metrics.sharedCves || []).length > 0
      ? [
          '',
          '### Shared Cross-Application CVEs (Systemic Exposure)',
          '',
          '| CVE | Criticality | Package | Affected Applications | Cleared / Total | Systemic Action Note |',
          '| :--- | :---: | :--- | :--- | :---: | :--- |',
          ...metrics.sharedCves.map((s) =>
            mdTableRow([
              `\`${s.cveId}\``,
              `**${s.severity}**`,
              `\`${s.packageKey || '-'}\``,
              s.apps.join(', '),
              `${s.clearedApps}/${s.appCount}`,
              s.remainingApps === 0
                ? 'Cleared across all affected apps (Quick Win)'
                : s.quarantinedCount > 0
                  ? `${s.remainingApps} app(s) open — includes Nexus Firewall quarantine blocker`
                  : `${s.remainingApps} app(s) open — reuse confidence test template across apps`
            ])
          )
        ]
      : []),
    ...((metrics.corporateParentRollup || []).length > 0
      ? [
          '',
          '### Corporate / Shared Parent BOM Escalation Rollup (Platform Engineering Leverage)',
          '',
          '| Corporate Parent BOM | Installed Version | CVE(s) | Impacted Applications | Downstream Open CVEs | Platform Engineering Action |',
          '| :--- | :--- | :--- | :--- | :---: | :--- |',
          ...metrics.corporateParentRollup.map((p) =>
            mdTableRow([
              `\`${p.packageKey}\``,
              `\`${p.installedVersion}\``,
              p.cves.map((c) => `\`${c}\``).join(', '),
              `${p.appCount} app(s): ${p.apps.join(', ')}`,
              String(p.downstreamOpenCveCount),
              'Release patched corporate parent BOM in internal Nexus (do NOT detach app repos from corporate parent)'
            ])
          )
        ]
      : []),
    ...((metrics.parentBomCohorts || []).length > 0
      ? [
          '',
          '### High-Leverage Shared Maven Parent POM Cohorts',
          '',
          '| Shared Parent POM | Change (From -> To) | Availability / Gate | Affected Repos | Leverage | Subsumed CVEs | Stale Scrubbed |',
          '| :--- | :--- | :--- | :---: | :---: | :---: | :---: |',
          ...metrics.parentBomCohorts.map((c) =>
            mdTableRow([
              `\`${c.parentKey}\``,
              `\`${c.installedVersion} -> ${c.recommendedVersion || 'Pending Platform Release'}\``,
              `\`${c.availability}\``,
              String(c.affectedReposCount),
              `**${c.leverageMultiplier}x**`,
              String(c.subsumedCvesCount),
              String(c.staleOverridesCleaned)
            ])
          )
        ]
      : []),
    ...(metrics.executionPlan &&
    (metrics.executionPlan.totalWaves > 1 ||
      (metrics.executionPlan.edges?.length || 0) > 0 ||
      (metrics.executionPlan.concurrencyControl?.throttleDownCount || 0) > 0)
      ? [
          '',
          '### Adaptive DAG Wave Execution Plan (Dynamic Parallelism)',
          '',
          `- **Scheduling Strategy:** \`${metrics.executionPlan.strategy}\` (**${metrics.executionPlan.totalWaves}** wave(s), **${metrics.executionPlan.totalDependencyEdges}** intra-portfolio parent/BOM dependency edge(s))`,
          ...(metrics.executionPlan.concurrencyControl
            ? [
                `- **Adaptive CPU/Memory & AIMD Concurrency Governor:** Mode \`${metrics.executionPlan.concurrencyControl.mode || 'AUTO_HEADROOM'}\` | Scheduler \`${metrics.executionPlan.schedulingMode || 'EVENT_DRIVEN_DAG'}\` | Max \`${metrics.executionPlan.concurrencyControl.maxConcurrency}\` | Final \`${metrics.executionPlan.concurrencyControl.finalConcurrency}\`${metrics.executionPlan.headroom ? ` (CPU: ${metrics.executionPlan.headroom.cpuCount} cores, Free RAM: ${metrics.executionPlan.headroom.freeMemMb}/${metrics.executionPlan.headroom.totalMemMb} MB, ${metrics.executionPlan.headroom.perWorkerMb} MB/worker)` : ''} | Throttle-Down Events: **${metrics.executionPlan.concurrencyControl.throttleDownCount}** | Ramp-Up Events: **${metrics.executionPlan.concurrencyControl.rampUpCount}**${metrics.executionPlan.barrierStallsAvoided ? ` | Barrier Stalls Avoided: **${metrics.executionPlan.barrierStallsAvoided}**` : ''}${metrics.executionPlan.speculativePrefetchedCount ? ` | Speculative Pre-Clones: **${metrics.executionPlan.speculativePrefetchedCount}**` : ''}${metrics.executionPlan.casCacheHits ? ` | CAS Cache Hits: **${metrics.executionPlan.casCacheHits}**` : ''}`
              ]
            : []),
          ...((metrics.executionPlan.cycleWarnings || []).length > 0
            ? metrics.executionPlan.cycleWarnings.map((w) => `- **Cycle Guard Warning:** ${w}`)
            : []),
          '',
          '| Wave | Stage | Applications | Concurrency Cap | Completed / Total | Upstream Artifacts Propagated |',
          '| :---: | :--- | :--- | :---: | :---: | :--- |',
          ...(metrics.executionPlan.waveTelemetry || metrics.executionPlan.waves || []).map((w) =>
            mdTableRow([
              `Wave ${w.waveIndex}`,
              w.label || '-',
              (w.apps || (w.repos || []).map((r) => r.appName)).join(', '),
              String(w.effectiveConcurrency ?? w.recommendedConcurrency ?? '-'),
              w.succeeded != null ? `${w.succeeded}/${w.repoCount}` : `${(w.repos || []).length}/${(w.repos || []).length}`,
              (w.propagatedArtifacts || []).length > 0
                ? w.propagatedArtifacts.map((p) => `\`${p}\``).join(', ')
                : '-'
            ])
          ),
          ...((metrics.executionPlan.edges || []).length > 0
            ? [
                '',
                '```mermaid',
                'flowchart LR',
                ...metrics.executionPlan.edges.map((e, i) => {
                  const uId = `U${i}_${String(e.upstreamAppName).replace(/[^a-zA-Z0-9]/g, '')}`;
                  const dId = `D${i}_${String(e.downstreamAppName).replace(/[^a-zA-Z0-9]/g, '')}`;
                  return `  ${uId}["${e.upstreamAppName}"] -->|"${e.edgeType}"| ${dId}["${e.downstreamAppName}"]`;
                }),
                '```'
              ]
            : [])
        ]
      : []),
    '',
    '## 5. CVE ID Breakdown & Priority Action Queue',
    '',
    ...(cveBreakdownSummaryRows.length > 0
      ? [
          '### Portfolio CVE ID Breakdown (Top 30 Distinct CVEs — Full Data in `EXECUTIVE_CVE_BREAKDOWN.xlsx`)',
          '',
          '| CVE ID | Severity | SSVC | Remediation Tier | Package | Affected Apps | Cleared / Total |',
          '| :--- | :---: | :---: | :--- | :--- | :---: | :---: |',
          ...cveBreakdownSummaryRows,
          ''
        ]
      : []),
    ...(actionQueue.length > 0
      ? [
          '### Priority Remaining Open Items',
          '',
          '| Criticality | Application | CVE | Package | Track | Recommended Next Step | SLA Due | Deep Dive |',
          '| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |',
          ...actionQueue
        ]
      : ['- All portfolio vulnerabilities have been cleared or attested.']),
    '',
    '## 6. Governance & Compliance Posture (HKMA TM-G-1 / C-RAF)',
    '- **3-Tier PR-Ready Isolation:** Tier 1 (Quick Wins) ships immediately; Tier 2 (Major Upgrades) includes Tier 1; Tier 3 (No-Fix/EOL) includes Tier 1 ONLY (isolated from Tier 2) under `GR-008` governance.',
    '- **Machine-Readable & Executive Outputs:** Interactive Dashboard [`EXECUTIVE_DASHBOARD.html`](./EXECUTIVE_DASHBOARD.html), Excel workbook [`EXECUTIVE_CVE_BREAKDOWN.xlsx`](./EXECUTIVE_CVE_BREAKDOWN.xlsx), CSV [`portfolio-report.csv`](./portfolio-report.csv), JSON [`portfolio-metrics.json`](./portfolio-metrics.json), and trend ledger [`portfolio-history.jsonl`](./portfolio-history.jsonl).',
    ''
  ].join('\n');

  const executiveSummaryPath = path.join(outDir, 'EXECUTIVE_PORTFOLIO_SUMMARY.md');
  const normalizedExecMd = normalizeMarkdown(execMd);
  fs.writeFileSync(executiveSummaryPath, normalizedExecMd, 'utf8');

  const executiveExcelPath = path.join(outDir, 'EXECUTIVE_CVE_BREAKDOWN.xlsx');
  exportExecutivePortfolioExcel(executiveExcelPath, metrics);

  const executiveDashboardPath = path.join(outDir, 'EXECUTIVE_DASHBOARD.html');
  const dashboardModel = buildExecutiveDashboardDataFromPortfolio(metrics, { history: fullHistory });
  exportExecutiveDashboardHtml(executiveDashboardPath, dashboardModel);

  const metricsJsonPath = path.join(outDir, 'portfolio-metrics.json');
  const metricsJsonText = JSON.stringify({ ...metrics, historyLength: fullHistory.length }, null, 2) + '\n';
  fs.writeFileSync(metricsJsonPath, metricsJsonText, 'utf8');

  // Immutable per-run executive archive for CAB / HKMA point-in-time auditability
  const safeRunSlug = String(metrics.runId || 'run').replace(/[^a-zA-Z0-9._-]+/g, '-');
  const runArchiveDir = path.join(outDir, 'runs', safeRunSlug);
  fs.mkdirSync(runArchiveDir, { recursive: true });
  const archivedExecutiveSummaryPath = path.join(runArchiveDir, 'EXECUTIVE_PORTFOLIO_SUMMARY.md');
  fs.writeFileSync(archivedExecutiveSummaryPath, normalizedExecMd, 'utf8');
  const archivedExecutiveExcelPath = path.join(runArchiveDir, 'EXECUTIVE_CVE_BREAKDOWN.xlsx');
  fs.copyFileSync(executiveExcelPath, archivedExecutiveExcelPath);
  const archivedExecutiveDashboardPath = path.join(runArchiveDir, 'EXECUTIVE_DASHBOARD.html');
  fs.copyFileSync(executiveDashboardPath, archivedExecutiveDashboardPath);
  fs.writeFileSync(path.join(runArchiveDir, 'portfolio-metrics.json'), metricsJsonText, 'utf8');

  // Ready-to-import Jira / ServiceNow ticket export (1 Quick-Win bundle per app + 1 Scrutiny ticket per Track D/E or KEV/Quarantine blocker)
  const tickets = buildChangeTickets(metrics, outDir);
  const ticketsJsonPath = path.join(outDir, 'tickets-export.json');
  fs.writeFileSync(ticketsJsonPath, JSON.stringify({ runId: metrics.runId, generatedAt: metrics.timestamp, tickets }, null, 2) + '\n', 'utf8');
  const ticketsCsvPath = path.join(outDir, 'tickets-export.csv');
  const ticketCsvLines = [
    'ticket_type,priority,application,ecosystem,cves,summary,sla_due_date,report_path',
    ...tickets.map((t) =>
      [
        t.ticketType,
        t.priority,
        t.application,
        t.ecosystem,
        t.cves.join(';'),
        t.summary,
        t.slaDueDate || '',
        t.reportPath || ''
      ]
        .map((v) => {
          const s = String(v ?? '');
          return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
        })
        .join(',')
    )
  ];
  fs.writeFileSync(ticketsCsvPath, ticketCsvLines.join('\n') + '\n', 'utf8');

  const { csvPath, summaryPath } = writePortfolioReport(outDir, metrics.allCves);

  return {
    executiveSummaryPath,
    archivedExecutiveSummaryPath,
    executiveExcelPath,
    archivedExecutiveExcelPath,
    executiveDashboardPath,
    archivedExecutiveDashboardPath,
    metricsJsonPath,
    ticketsJsonPath,
    ticketsCsvPath,
    historyPath,
    csvPath,
    summaryPath,
    historyCount: fullHistory.length
  };
}

function buildChangeTickets(metrics, outDir) {
  const tickets = [];
  // Deduplicated Platform Engineering tickets for shared Corporate Parent BOM escalations
  const escalatedParentCveAppPairs = new Set();
  for (const parentEsc of metrics.corporateParentRollup || []) {
    tickets.push({
      ticketType: 'PLATFORM_PARENT_BOM_ESCALATION',
      priority: parentEsc.severity === 'CRITICAL' ? 'URGENT' : 'HIGH',
      application: `PLATFORM-BOM (${parentEsc.appCount} apps: ${parentEsc.apps.join(', ')})`,
      ecosystem: 'java-maven',
      cves: parentEsc.cves,
      summary: `[Platform Parent BOM] Release patched ${parentEsc.packageKey} (currently ${parentEsc.installedVersion}) to unblock ${parentEsc.appCount} application(s) and ${parentEsc.downstreamOpenCveCount} downstream CVE(s)`,
      slaDueDate: null,
      reportPath: 'EXECUTIVE_PORTFOLIO_SUMMARY.md'
    });
    for (const appName of parentEsc.apps) {
      for (const cveId of parentEsc.cves) {
        escalatedParentCveAppPairs.add(`${appName}::${cveId}`);
      }
    }
  }
  for (const app of metrics.apps || []) {
    const quickWins = (app.cves || []).filter((c) => c.cleared || CLEARED_PHASES.has(c.status));
    if (quickWins.length > 0) {
      tickets.push({
        ticketType: 'QUICK_WIN_BATCH',
        priority: quickWins.some((c) => c.kev || c.severity === 'CRITICAL') ? 'HIGH' : 'MEDIUM',
        application: app.appName,
        ecosystem: app.ecosystem || 'unknown',
        cves: quickWins.map((c) => c.cveId),
        summary: `[FOSS Quick Wins] Merge ${quickWins.length} low-risk remediation(s) in ${app.appName}`,
        slaDueDate: quickWins.map((c) => c.slaDueDate).filter(Boolean).sort()[0] || null,
        reportPath: app.reviewReportPath ? toRelPosix(outDir, app.reviewReportPath) : null
      });
    }
    const openItems = (app.cves || []).filter((c) => !(c.cleared || CLEARED_PHASES.has(c.status)));
    for (const item of openItems) {
      if (escalatedParentCveAppPairs.has(`${app.appName}::${item.cveId}`)) {
        // Rolled up into the deduplicated PLATFORM_PARENT_BOM_ESCALATION ticket above
        continue;
      }
      const activeQuarantineBlock = Boolean(item.baselineQuarantined && !item.baselineQuarantineUnblocked);
      const urgent = Boolean(item.kev || activeQuarantineBlock || item.severity === 'CRITICAL');
      tickets.push({
        ticketType: activeQuarantineBlock
          ? 'URGENT_QUARANTINE_BLOCKER'
          : item.track === TRACKS.NO_FIX_REMEDIATION_PLAN
            ? 'ARCHITECT_DECISION_NO_FIX'
            : 'MAJOR_UPGRADE_SCRUTINY',
        priority: urgent ? 'URGENT' : item.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
        application: app.appName,
        ecosystem: app.ecosystem || 'unknown',
        cves: [item.cveId],
        summary: `[FOSS ${item.track}] ${item.cveId} (${item.packageKey}) in ${app.appName} — ${item.recommendedAction}`,
        slaDueDate: item.slaDueDate || null,
        reportPath: item.deepDivePath ? toRelPosix(outDir, item.deepDivePath) : null
      });
    }
  }
  return tickets;
}

function readGitHeadFastLocal(repoDir) {
  try {
    const gitEntry = path.join(repoDir, '.git');
    if (!fs.existsSync(gitEntry)) return null;
    let gitDir = gitEntry;
    if (fs.statSync(gitEntry).isFile()) {
      const ptr = fs.readFileSync(gitEntry, 'utf8').trim();
      const m = ptr.match(/^gitdir:\s*(.+)$/i);
      if (!m) return null;
      gitDir = path.resolve(repoDir, m[1].trim());
    }
    const headRaw = fs.readFileSync(path.join(gitDir, 'HEAD'), 'utf8').trim();
    if (/^[0-9a-f]{40}$/i.test(headRaw)) return headRaw;
    const refMatch = headRaw.match(/^ref:\s*(.+)$/);
    if (!refMatch) return null;
    const refName = refMatch[1].trim();
    const looseRef = path.join(gitDir, refName);
    if (fs.existsSync(looseRef)) {
      const sha = fs.readFileSync(looseRef, 'utf8').trim();
      if (/^[0-9a-f]{40}$/i.test(sha)) return sha;
    }
    const packedRefs = path.join(gitDir, 'packed-refs');
    if (fs.existsSync(packedRefs)) {
      for (const line of fs.readFileSync(packedRefs, 'utf8').split(/\r?\n/)) {
        if (!line || line.startsWith('#') || line.startsWith('^')) continue;
        const [sha, name] = line.trim().split(/\s+/);
        if (name === refName && /^[0-9a-f]{40}$/i.test(sha)) return sha;
      }
    }
    return null;
  } catch {
    return null;
  }
}

export async function computeRepoFingerprintAsync(repoDir) {
  if (!repoDir || !fs.existsSync(repoDir)) return null;
  // Zero-spawn fast path: read .git/HEAD directly (<0.2ms instead of spawning git rev-parse!)
  const fastSha = readGitHeadFastLocal(repoDir);
  if (fastSha) return `git:${fastSha}`;
  if (fs.existsSync(path.join(repoDir, '.git'))) {
    try {
      const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoDir });
      const sha = stdout.trim();
      if (sha) return `git:${sha}`;
    } catch {
      // Fallback to manifest hash
    }
  }
  const manifestNames = [
    'pom.xml',
    'build.gradle',
    'build.gradle.kts',
    'package.json',
    'package-lock.json',
    'pnpm-lock.yaml',
    'yarn.lock',
    'requirements.txt',
    'pyproject.toml',
    'go.mod',
    'Cargo.toml',
    'Gemfile',
    'composer.json'
  ];
  const buffers = await Promise.all(
    manifestNames.map((name) => fs.promises.readFile(path.join(repoDir, name)).catch(() => null))
  );
  const h = crypto.createHash('sha256');
  let hashedAny = false;
  for (let i = 0; i < manifestNames.length; i++) {
    if (buffers[i]) {
      h.update(manifestNames[i]).update(buffers[i]);
      hashedAny = true;
    }
  }
  return hashedAny ? `manifest:${h.digest('hex').slice(0, 16)}` : null;
}

/**
 * Divide-and-Conquer parallel application-level portfolio orchestrator.
 * Splits a multi-application CI CSV by `repoUrl`, executes isolated per-application
 * workers concurrently using the Event-Driven Ready-Queue DAG Scheduler, single-flight
 * coalesced intel prefetching, non-blocking async repo acquisition & builds, optional
 * CAS unchanged-app skipping, and shared-CVE migration playbook memoization.
 */
export async function runParallelPortfolio({
  csvPath,
  repoMap = {},
  iqReportMap = {},
  iqBaseUrl = process.env.SONATYPE_IQ_URL || null,
  iqFetchImpl = undefined,
  confluenceMap = {},
  confluenceFetchImpl = undefined,
  advisoryMap = {},
  allowLiveAdvisory = false,
  advisoryFetchImpl = undefined,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  pomMap = null,
  m2RepoDir = undefined,
  parentOnlyStrict = false,
  enforceCooldown = true,
  enableNativeReachability = false,
  preferMinorOverVex = false,
  runtimeTrace = null,
  externalReachabilityByCve = {},
  verifyBuild = true,
  buildTimeoutMs = null,
  allowAutoCodemod = false,
  enableBuildRecovery = true,
  enableDynamicOodaLoop = false,
  architectCallback = null,
  remediatorCallback = null,
  buildRecoveryReasoner = null,
  maxRecoveryHypotheses = 3,
  maxBisectRounds = undefined,
  maxBisectDurationMs = undefined,
  testSynthesizer = null,
  reachabilityReasoner = null,
  trackEBlueprintReasoner = null,
  useWorktree = false,
  mirrorDir = process.env.FOSS_GIT_MIRROR_DIR || null,
  diskCacheDir = process.env.FOSS_DISK_CACHE_DIR || null,
  enableCasCache = process.env.FOSS_ENABLE_CAS_CACHE === 'true',
  speculativePrefetch = true,
  showProgress = false,
  heartbeatIntervalMs = 5000,
  onProgress = null,
  progressStream = process.stderr,
  baselineProbe = null,
  postBuildProbe = null,
  postRemediationScanFn = null,
  postScanIq = false,
  iqCoordinator = null,
  iqScanExecutor = null,
  postScanConcurrency = null,
  appTimeoutMs = 1_800_000,
  maxAppRetries = 2,
  retryBackoffMs = 2000,
  enableWatchdog = true,
  watchdogOptions = null,
  watchdogSupervisor = null,
  watchdogDiskProbe = null,
  watchdogHealthProbe = null,
  onWatchdogEvent = null,
  evidenceDir = null,
  notifyWebhookUrl = process.env.FOSS_NOTIFY_WEBHOOK_URL || null,
  notifyFormat = process.env.FOSS_NOTIFY_FORMAT || 'auto',
  notifyEvents = null,
  notifyFetchImpl = globalThis.fetch,
  onNotifyEvent = null,
  wakeDir = process.env.FOSS_WAKE_DIR || process.env.OPENCODE_WAKE_DIR || null,
  opencodeServerUrl = process.env.OPENCODE_SERVER_URL || null,
  opencodeSessionId = process.env.OPENCODE_SESSION_ID || null,
  wakeFetchImpl = globalThis.fetch,
  workRoot,
  outDir,
  concurrency = 'auto',
  reserveRatio = null,
  baseBranch = 'main',
  systemProbe = null,
  minEolMonths = 3,
  referenceDate = new Date().toISOString().slice(0, 10),
  runId = null,
  applyQuickWins = true,
  skipBuildExec = true,
  executeAppWorker = null,
  recordHistory = true,
  skipAggregate = false,
  appFilter = null,
  offline = false,
  intelDir = null,
  iqTimeoutMs = undefined,
  dataDir = null,
  dbPath = null,
  ontologyDir = null,
  workspaceOutputRoot = null,
  emitTieredPrPackages = false,
  compressTieredPackages = true,
  removeOriginalAfterCompress = true,
  rsiOverlayDir = null,
  enableAutonomousRsi = true
}) {
  if (!csvPath) throw new Error('csvPath is required');
  const resolvedCsvPath = path.resolve(csvPath);
  const resolvedOutDir = path.resolve(outDir || '.foss-remediator/portfolio');
  const resolvedEvidenceRoot = path.resolve(evidenceDir || path.join(resolvedOutDir, 'evidence-bundles'));
  const runtimePaths = resolveContextAwarePaths({
    explicitWorkRoot: workRoot || null,
    fallbackWorkRoot: path.join(resolvedOutDir, 'workspaces'),
    persistentDir: dataDir || resolvedOutDir,
    dbPath: dbPath || null
  });
  const resolvedWorkRoot = runtimePaths.workRoot;
  const resolvedPlaybookDir = path.join(resolvedOutDir, 'playbooks');
  const resolvedRunId = runId || new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const requestedConcurrency =
    concurrency === 'auto' || concurrency === null || concurrency === undefined || concurrency === ''
      ? 'auto'
      : Math.max(1, Number(concurrency) || 1);
  const effectiveBaseBranch = String(baseBranch || 'main').trim() || 'main';

  // Auto-load portable host-to-sandbox intel bundle (--intel-dir, FOSS_INTEL_DIR, or <csv-dir>/.foss-intel)
  const intelBundle = loadIntelBundle(intelDir, { baseDir: path.dirname(resolvedCsvPath) });
  const mergedIqMap = { ...intelBundle.iqReportMap, ...iqReportMap };
  const mergedAdvisoryMap = { ...intelBundle.advisoryMap, ...advisoryMap };
  const mergedNexusMap = { ...intelBundle.nexusVersionMap, ...nexusVersionMap };
  const effectiveOffline = Boolean(offline || process.env.FOSS_OFFLINE_MODE === 'true');
  const iqUnreachableOrigins = new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 1,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000
  });
  const networkCircuitBreaker = new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 1,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000
  });
  const sharedAdvisoryCache = new BoundedLruMap(2000);
  const sharedNexusCache = new BoundedLruMap(2000);
  const sharedExternalCache = new BoundedLruMap(2000);
  const sharedIqCache = new BoundedLruMap(2000);
  const sharedConfluenceCache = new BoundedLruMap(500);
  const sharedParentDiscoveryCache = new BoundedLruMap(500);
  const quarantineRegistry = new SharedQuarantineRegistry();
  const effectiveIqCoordinator =
    iqCoordinator ||
    (iqBaseUrl || postScanIq || typeof iqScanExecutor === 'function'
      ? createIqDiscoveryCoordinator({ quarantineRegistry })
      : null);
  const effectiveAdvisoryCacheDir = intelBundle.advisoryCacheDir || diskCacheDir || null;
  const effectiveNexusCacheDir = diskCacheDir || process.env.NEXUS_VERSION_CACHE_DIR || null;

  const startedAt = Date.now();
  const { rows, warnings } = parseCiCsvFile(resolvedCsvPath);
  const grouped = groupByRepo(rows);
  let queue = Array.from(grouped.entries()).map(([repoUrl, repoRows]) => ({
    repoUrl,
    appName: deriveAppName(repoUrl, repoRows),
    rows: repoRows
  }));
  if (Array.isArray(appFilter) && appFilter.length > 0) {
    const allowSet = new Set(appFilter.map((s) => String(s).trim().toLowerCase()));
    queue = queue.filter(
      (j) => allowSet.has(j.appName.toLowerCase()) || allowSet.has(j.repoUrl.toLowerCase())
    );
  }

  const useFiveLanePipeline = !executeAppWorker;

  const portfolioLedger =
    dbPath || dataDir
      ? openCyberLedger(dataDir || null, { dbPath: dbPath || null, ontologyDir: ontologyDir || null })
      : null;

  // Seed scheduler DAG & critical-path risk priorities from persisted SQLite Knowledge Graph (0ms warm start!)
  let graphSeed = null;
  if (portfolioLedger) {
    try {
      const seed = seedSchedulerFromGraph(portfolioLedger, queue, { snapshotDate: referenceDate });
      if (seed && (seed.seededEdgeCount > 0 || Object.keys(seed.priorityByApp || {}).length > 0)) {
        graphSeed = seed;
      }
    } catch {
      graphSeed = null;
    }
  }

  // Pre-resolve local N-level Maven parent chains (0-token sync lookup via ~/.m2 / pomMap) so
  // `MAVEN_GRANDPARENT_POM` edges wire into the DAG even when an intermediate corporate parent is external!
  const preResolvedParentModels = {};
  for (const job of queue) {
    const localSrc = repoMap[job.repoUrl] || (fs.existsSync(job.repoUrl) ? job.repoUrl : null);
    if (!localSrc || !fs.existsSync(path.join(localSrc, 'pom.xml'))) continue;
    try {
      const m = resolveEffectivePomChain(fs.readFileSync(path.join(localSrc, 'pom.xml'), 'utf8'), {
        repoDir: localSrc,
        pomPath: 'pom.xml',
        pomMap,
        ...(m2RepoDir ? { m2RepoDir } : {})
      });
      if (m && (m.grandparents?.length > 0 || m.parent)) {
        preResolvedParentModels[job.repoUrl] = m;
      }
    } catch {
      // non-fatal
    }
  }

  // Phase 0.5: Pre-scan manifests to build an intra-portfolio Producer -> Consumer DAG
  // and compute critical-path priorities + CPU/memory headroom concurrency!
  const executionPlan = buildPortfolioExecutionPlan(queue, {
    repoMap,
    maxConcurrency: requestedConcurrency,
    verifyBuild,
    reserveRatio,
    systemProbe,
    graphSeed,
    effectiveParentModels: preResolvedParentModels
  });
  const jobByRepoUrl = new Map(queue.map((j) => [j.repoUrl, j]));
  const hasAnyJvm = executionPlan.waves.some((w) => w.repos.some((r) => r.ecosystem === 'java-maven' || r.ecosystem === 'java-gradle'));
  const hasAnyLightweight = executionPlan.waves.some((w) => w.repos.some((r) => r.ecosystem !== 'java-maven' && r.ecosystem !== 'java-gradle'));

  // Real-time parallel progress logger & periodic [ALIVE] liveness heartbeat (stderr + <outDir>/portfolio-run.log)
  const progress = createPortfolioProgressTracker({
    runId: resolvedRunId,
    totalApps: queue.length,
    outDir: resolvedOutDir,
    enabled: Boolean(showProgress),
    stream: progressStream,
    heartbeatIntervalMs,
    onProgress
  });

  // Zero-Polling Push Notifier & Atomic Run-Status / Completion Sentinel Manager
  const notifier = createRunNotifier({
    runId: resolvedRunId,
    taskType: 'foss-remediation',
    totalApps: queue.length,
    outDir: resolvedOutDir,
    webhookUrl: notifyWebhookUrl,
    notifyFormat,
    notifyEvents,
    fetchImpl: notifyFetchImpl,
    onEvent: onNotifyEvent
  });
  const exportedRepoBundles = new Map();
  const effectiveWakeDir = wakeDir || (opencodeServerUrl ? path.join(resolvedOutDir, 'wake-bus') : null);
  const pendingWakePromises = new Set();
  const dispatchPortfolioWake = (ev) => {
    if (!effectiveWakeDir && !opencodeServerUrl) return null;
    const p = emitWakeUpEvent({
      wakeDir: effectiveWakeDir || path.join(resolvedOutDir, 'wake-bus'),
      ledger: portfolioLedger,
      workflowId: resolvedRunId,
      targetSessionId: opencodeSessionId,
      opencodeServerUrl,
      httpCoalesceMs: 150,
      fetchImpl: wakeFetchImpl,
      ...ev
    }).catch(() => null);
    pendingWakePromises.add(p);
    p.finally(() => pendingWakePromises.delete(p));
    return p;
  };

  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: requestedConcurrency,
    verifyBuild,
    hasJvmRepos: hasAnyJvm,
    hasLightweightRepos: hasAnyLightweight,
    reserveRatio,
    systemProbe,
    onEvent: (ev) => progress.concurrencyAdjusted(ev)
  });

  progress.start({
    totalCves: queue.reduce((acc, j) => acc + (j.rows || []).length, 0),
    baseBranch: effectiveBaseBranch,
    verifyBuild,
    schedulingStrategy: executionPlan.strategy,
    totalWaves: executionPlan.totalWaves,
    dependencyEdges: executionPlan.totalDependencyEdges,
    headroom: executionPlan.headroom,
    maxConcurrency: controller.maxConcurrency
  });
  notifier.notifyStart({ maxConcurrency: controller.maxConcurrency, schedulingStrategy: executionPlan.strategy });

  // Phase 0.25: Portfolio-Wide Overlapped Advisory + Batch EPSS + Multi-Nexus Prefetch
  // Hydrate each row with its detected ecosystem from executionPlan (or coordinate shape) so prefetch cache keys
  // match worker lookup keys 100% (`CVE::pkg::ecosystem` & `ecosystem::pkg`), with run-scoped AbortController!
  const ecoByRepoUrl = new Map();
  for (const w of executionPlan.waves || []) {
    for (const r of w.repos || []) {
      if (r.repoUrl && r.ecosystem && r.ecosystem !== 'unknown') ecoByRepoUrl.set(r.repoUrl, r.ecosystem);
    }
  }
  const inferRowEco = (row, repoUrl) => {
    if (row.ecosystem) return row.ecosystem;
    const planEco = ecoByRepoUrl.get(repoUrl);
    if (planEco) return planEco;
    if (row.packageKey && String(row.packageKey).includes(':')) return 'java-maven';
    return null;
  };
  const allPortfolioRows = queue.flatMap((j) =>
    (j.rows || []).map((r) => ({ ...r, ecosystem: inferRowEco(r, j.repoUrl) }))
  );
  const prefetchAbortController = new AbortController();
  const uniquePrefetchCves = new Set(allPortfolioRows.map((r) => r.cveId).filter(Boolean));
  if (!effectiveOffline && (allowLiveAdvisory || Object.keys(mergedAdvisoryMap).length > 0)) {
    progress.prefetchStart(uniquePrefetchCves.size);
  }
  const hasPrefetchNexus = Boolean(!effectiveOffline && (nexusUrl || nexusUrls || Object.keys(mergedNexusMap).length > 0));
  const portfolioPrefetchPromise = Promise.all([
    !effectiveOffline && (allowLiveAdvisory || Object.keys(mergedAdvisoryMap).length > 0)
      ? lookupReliableCveFixesBatch(allPortfolioRows, {
          concurrency: 16,
          advisoryMap: mergedAdvisoryMap,
          kevFile: intelBundle.kevFile || process.env.FOSS_KEV_FILE || null,
          cacheDir: effectiveAdvisoryCacheDir,
          baseDir: path.dirname(resolvedCsvPath),
          allowNetwork: allowLiveAdvisory,
          circuitBreaker: networkCircuitBreaker,
          signal: prefetchAbortController.signal,
          ...(advisoryFetchImpl ? { fetchImpl: advisoryFetchImpl } : {}),
          cache: sharedAdvisoryCache
        }).catch(() => null)
      : Promise.resolve(null),
    hasPrefetchNexus
      ? queryNexusAvailableVersionsBatch(
          allPortfolioRows.filter((r) => r.packageKey),
          {
            concurrency: 16,
            nexusUrl,
            nexusUrls,
            nexusVersionMap: mergedNexusMap,
            cacheDir: effectiveNexusCacheDir,
            baseDir: path.dirname(resolvedCsvPath),
            circuitBreaker: networkCircuitBreaker,
            signal: prefetchAbortController.signal,
            ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {}),
            cache: sharedNexusCache
          }
        ).catch(() => null)
      : Promise.resolve(null)
  ]);

  const nexusSignature = [nexusUrl, ...(Array.isArray(nexusUrls) ? nexusUrls : nexusUrls ? [nexusUrls] : [])]
    .filter(Boolean)
    .join(',');
  let casCacheHits = 0;

  const acquireForJob = async (job, signal = null) => {
    const jobBaseBranch = job.rows.find((r) => r.branch)?.branch || effectiveBaseBranch;
    return acquireRepoAsync(job.repoUrl, {
      workRoot: resolvedWorkRoot,
      repoMap,
      runId: resolvedRunId,
      baseBranch: jobBaseBranch,
      useWorktree,
      mirrorDir,
      signal
    });
  };

  const persistAppFinal = async (job, waveIndex, res, casInfo = null) => {
    res.waveIndex = waveIndex;
    if (enableCasCache && res?.status === 'COMPLETED' && casInfo?.repoDir) {
      let casKey = casInfo.casKey || null;
      if (!casKey) {
        const fp = await computeRepoFingerprintAsync(casInfo.repoDir);
        if (fp) {
          casKey = computeAppCasKey({
            repoUrl: job.repoUrl,
            commitSha: fp,
            rows: job.rows,
            minEolMonths,
            applyQuickWins,
            verifyBuild,
            preferMinorOverVex,
            nexusSignature
          });
        }
      }
      if (casKey) saveCasAppResult(resolvedOutDir, casKey, res);
    }
    if (!casInfo?.alreadyPersisted) {
      // Export self-contained per-Git-repo persistent evidence package bundle (reports + deep dives + build logs + SHA-256 manifest)
      if (res.repoDir && fs.existsSync(res.repoDir)) {
        const bundleEntry = await exportRepoEvidencePackage({
          gitRepoUrl: job.repoUrl,
          applicationId: job.appName,
          appName: job.appName,
          workDir: res.repoDir,
          repoDir: res.repoDir,
          appResult: res,
          evidenceRootDir: resolvedEvidenceRoot,
          snapshotDate: referenceDate,
          runId: resolvedRunId,
          taskType: 'foss-remediation'
        });
        if (bundleEntry) {
          exportedRepoBundles.set(bundleEntry.repoSlug, bundleEntry);
          if (portfolioLedger) {
            portfolioLedger.upsertRepoEvidenceBundle({
              snapshotDate: referenceDate,
              taskType: 'foss-remediation',
              bundle: bundleEntry
            });
          }
        }
      }
      if (portfolioLedger) {
        const csvIqUrl =
          res.iqReportUrl ||
          res.iqSummary?.primaryReportUrl ||
          res.iqSummary?.reportUrls?.[0] ||
          (job.rows || []).find((r) => r.sonatypeIqReport)?.sonatypeIqReport ||
          null;
        portfolioLedger.upsertAppResult({
          runId: resolvedRunId,
          snapshotDate: referenceDate,
          taskType: 'foss-remediation',
          app: {
            ...res,
            applicationId: res.applicationId || job.appName,
            gitRepoUrl: job.repoUrl,
            iqServerUrl: iqBaseUrl || null,
            iqReportUrl: csvIqUrl,
            discoverySource: res.discoverySource || 'CI_CSV_PORTFOLIO',
            findings: (res.cves || []).map((c) => ({
              ...c,
              findingId: c.cveId,
              resourceKey: c.packageUrl || c.packageKey || 'unknown',
              iqReportUrl: c.sonatypeIqReport || csvIqUrl || null
            }))
          }
        });
      }
      saveAppResultManifest(resolvedOutDir, res);
      progress.appDone({
        appName: job.appName,
        status: res.status,
        clearedCount: (res.cves || []).filter((c) => c.cleared).length,
        totalCves: (res.cves || []).length,
        buildStatus: res.buildStatus,
        buildVerified: Boolean(res.buildVerified),
        durationMs: res.durationMs ?? 0,
        error: res.error || null
      });
      notifier.notifyAppResult({
        appName: job.appName,
        status: res.status,
        buildStatus: res.buildStatus,
        buildVerified: Boolean(res.buildVerified),
        clearedCount: (res.cves || []).filter((c) => c.cleared).length,
        totalCves: (res.cves || []).length,
        error: res.error || null
      });
    } else {
      if (portfolioLedger) {
        const csvIqUrl =
          res.iqReportUrl ||
          res.iqSummary?.primaryReportUrl ||
          res.iqSummary?.reportUrls?.[0] ||
          (job.rows || []).find((r) => r.sonatypeIqReport)?.sonatypeIqReport ||
          null;
        portfolioLedger.upsertAppResult({
          runId: resolvedRunId,
          snapshotDate: referenceDate,
          taskType: 'foss-remediation',
          app: {
            ...res,
            casCacheHit: true,
            applicationId: res.applicationId || job.appName,
            gitRepoUrl: job.repoUrl,
            iqServerUrl: iqBaseUrl || null,
            iqReportUrl: csvIqUrl,
            discoverySource: res.discoverySource || 'CI_CSV_PORTFOLIO_CAS',
            findings: (res.cves || []).map((c) => ({
              ...c,
              findingId: c.cveId,
              resourceKey: c.packageUrl || c.packageKey || 'unknown',
              iqReportUrl: c.sonatypeIqReport || csvIqUrl || null
            }))
          }
        });
      }
      notifier.notifyAppResult({
        appName: job.appName,
        status: res.status,
        buildStatus: res.buildStatus,
        buildVerified: Boolean(res.buildVerified),
        clearedCount: (res.cves || []).filter((c) => c.cleared).length,
        totalCves: (res.cves || []).length
      });
    }
    return res;
  };

  let dagExec;
  try {
    // Phase 1: 5-Lane Out-of-Order Pipelined Event-Driven DAG Execution
    // Lane 1 (IO_ACQUIRE lookahead) -> Lane 3 (CPU_BUILD_PATCH) -> Lane 4 (POST_REMEDIATION_SCAN) -> Lane 5 (PERSIST)
    dagExec = await executeDagWithAdaptiveConcurrency({
      executionPlan,
      itemsByRepoUrl: jobByRepoUrl,
      controller,
      verifyBuild,
      progress,
      compactResultFn: slimAppResultForPortfolio,
      appTimeoutMs,
      maxAppRetries,
      retryBackoffMs,
      postScanConcurrency,
      watchdogLedger: portfolioLedger,
      watchdogWorkflowId: resolvedRunId,
      enableWatchdog,
      watchdogOptions,
      watchdogSupervisor,
      watchdogDiskProbe,
      watchdogDiskProbePath: resolvedWorkRoot,
      watchdogHealthProbe,
      onWatchdogEvent,
      onDeadLetter: ({ job, result, dlqRecord }) => {
        if (portfolioLedger?.durable) {
          portfolioLedger.durable.enqueueDeadLetter({
            workflowId: resolvedRunId,
            runId: resolvedRunId,
            snapshotDate: referenceDate,
            taskType: 'foss-remediation',
            applicationId: dlqRecord.applicationId || job.appName,
            appName: job.appName,
            gitRepoUrl: job.repoUrl,
            stepName: 'BUILD_PATCH',
            failurePattern: dlqRecord.failurePattern,
            failureCategory: dlqRecord.failureCategory,
            attempts: dlqRecord.attempts,
            budgetExhausted: dlqRecord.budgetExhausted,
            reason: dlqRecord.reason,
            decisionReason: dlqRecord.decisionReason,
            suggestedAction: dlqRecord.suggestedAction,
            retryHistory: dlqRecord.retryHistory,
            payload: {
              buildStatus: result.buildStatus || null,
              reviewReportPath: result.reviewReportPath || null,
              escalationPacketPath: result.escalationPacket?.packetPath || result.buildRecovery?.packet?.packetPath || null,
              compactPromptDigest: result.escalationPacket?.compactPromptDigest || result.buildRecovery?.packet?.compactPromptDigest || null
            }
          });
        }
      },
      onAgentWakeEvent: (ev) => {
        const isAppFailure =
          Boolean(ev.applicationId) &&
          /DLQ|FAILURE|RECOVERY/i.test(String(ev.eventType || ''));
        const canonicalDedup = isAppFailure
          ? `${resolvedRunId}:APP_FAILURE:${ev.applicationId}`
          : `${resolvedRunId}:${ev.eventType}:${ev.applicationId || ''}`;
        dispatchPortfolioWake({
          ...ev,
          dedupKey: ev.dedupKey || canonicalDedup
        });
      },
      speculativeAcquireFn:
        speculativePrefetch && !executeAppWorker
          ? ({ job }) => acquireForJob(job)
          : null,
      workerFn: async ({ job, planNode, waveIndex, upstreamOutcomes: liveUpstreamOutcomes, preAcquired, activeWorkers, onEarlyUpstreamOutcome, signal }) => {
        const jobStart = Date.now();
        const jobBaseBranch = job.rows.find((r) => r.branch)?.branch || effectiveBaseBranch;
        progress.appStart({
          appName: job.appName,
          ecosystem: planNode?.ecosystem || 'unknown',
          waveIndex,
          baseBranch: jobBaseBranch,
          cveCount: (job.rows || []).length
        });
        let res;
        let casKey = null;
        let acquired = null;
        try {
          // CAS Unchanged-App Fast-Skip (when enabled and repo has no upstream wave changes)
          if (enableCasCache && Object.keys(liveUpstreamOutcomes || {}).length === 0) {
            const localSrc = repoMap[job.repoUrl] || (fs.existsSync(job.repoUrl) ? job.repoUrl : null);
            const fp = await computeRepoFingerprintAsync(localSrc);
            if (fp) {
              casKey = computeAppCasKey({
                repoUrl: job.repoUrl,
                commitSha: fp,
                rows: job.rows,
                minEolMonths,
                applyQuickWins,
                verifyBuild,
                preferMinorOverVex,
                nexusSignature
              });
              const casHit = loadCasAppResult(resolvedOutDir, casKey);
              if (casHit) {
                casCacheHits += 1;
                res = { ...casHit, waveIndex, durationMs: Date.now() - jobStart, _casAlreadyPersisted: true };
                saveAppResultManifest(resolvedOutDir, res);
                progress.appCasHit({ appName: job.appName, durationMs: res.durationMs });
                return res;
              }
            }
          }

          acquired = preAcquired || (await acquireForJob(job, signal));
          const commonWorkerParams = {
            repoUrl: job.repoUrl,
            appName: job.appName,
            repoDir: acquired.repoDir,
            branch: acquired.branch,
            rows: job.rows,
            minEolMonths,
            referenceDate,
            applyQuickWins,
            skipBuildExec,
            iqReportMap: mergedIqMap,
            iqBaseUrl,
            iqBaseDir: path.dirname(resolvedCsvPath),
            iqFetchImpl,
            confluenceMap,
            confluenceFetchImpl,
            advisoryMap: mergedAdvisoryMap,
            allowLiveAdvisory: effectiveOffline ? false : allowLiveAdvisory,
            advisoryFetchImpl,
            nexusUrl: effectiveOffline ? null : nexusUrl,
            nexusUrls: effectiveOffline ? null : nexusUrls,
            nexusVersionMap: mergedNexusMap,
            nexusFetchImpl,
            pomMap,
            m2RepoDir,
            parentOnlyStrict,
            sharedAdvisoryCache,
            sharedNexusCache,
            sharedExternalCache,
            sharedIqCache,
            sharedConfluenceCache,
            sharedParentDiscoveryCache,
            quarantineRegistry,
            networkCircuitBreaker,
            hasDownstreamDependents: (planNode?.downstreamCount || 0) > 0,
            onEarlyUpstreamOutcome,
            activeWorkers: Math.max(1, Number(activeWorkers) || 1),
            localRepoPrefix: `foss-run/${resolvedRunId}`,
            enforceCooldown,
            enableNativeReachability,
            preferMinorOverVex,
            runtimeTrace,
            externalReachabilityByCve,
            verifyBuild,
            buildTimeoutMs,
            allowAutoCodemod,
            enableBuildRecovery,
            enableDynamicOodaLoop,
            architectCallback,
            remediatorCallback,
            buildRecoveryReasoner,
            maxRecoveryHypotheses,
            maxBisectRounds,
            maxBisectDurationMs,
            testSynthesizer,
            reachabilityReasoner,
            trackEBlueprintReasoner,
            baselineProbe,
            postBuildProbe,
            postRemediationScanFn,
            postScanIq,
            iqCoordinator: effectiveIqCoordinator,
            iqScanExecutor,
            workspaceOutputRoot,
            emitTieredPrPackages,
            compressTieredPackages,
            removeOriginalAfterCompress,
            upstreamOutcomes: { ...liveUpstreamOutcomes },
            waveIndex,
            offline: effectiveOffline,
            intelDir: intelBundle.intelDir,
            kevFile: intelBundle.kevFile,
            advisoryCacheDir: effectiveAdvisoryCacheDir,
            nexusCacheDir: effectiveNexusCacheDir,
            playbookDir: resolvedPlaybookDir,
            ledger: portfolioLedger,
            runId: resolvedRunId,
            iqUnreachableOrigins,
            iqTimeoutMs,
            signal,
            progress
          };

          if (useFiveLanePipeline) {
            res = await runAppBuildAndPatchPhase(commonWorkerParams);
            if (res._postScanContext) {
              res._postScanContext._casInfo = { casKey, repoDir: acquired.repoDir };
            }
          } else {
            res = await executeAppWorker(commonWorkerParams);
            res._casInfo = { casKey, repoDir: acquired.repoDir };
          }
        } catch (err) {
          const cls = classifyFailureKind({ status: 'FAILED', error: err.message, timedOut: Boolean(err?.timedOut) });
          res = {
            repoUrl: job.repoUrl,
            appName: job.appName,
            ecosystem: 'unknown',
            repoDir: acquired?.repoDir || null,
            branch: acquired?.branch || null,
            waveIndex,
            status: cls.category === 'INFRA_PRESSURE' ? 'INFRA_ERROR_RETRYABLE' : 'FAILED',
            buildStatus: cls.category === 'INFRA_PRESSURE' ? 'INFRA_ERROR_RETRYABLE' : 'BUILD_FAILED',
            buildVerified: false,
            failureCategory: cls.category,
            error: err.message,
            durationMs: Date.now() - jobStart,
            reviewReportPath: null,
            cves: job.rows.map((r) => ({
              repoUrl: job.repoUrl,
              appName: job.appName,
              ecosystem: 'unknown',
              cveId: r.cveId,
              packageKey: r.packageKey || 'unknown',
              installedVersion: r.installedVersion || null,
              targetVersion: null,
              severity: normalizeSeverity(r.severity),
              slaDueDate: r.slaDueDate || null,
              track: 'OTHER',
              status: 'FAILED',
              cleared: false,
              prReady: false,
              recommendedAction: `Resolve repo acquisition/worker error: ${err.message}`
            }))
          };
        }
        return res;
      },
      postScanFn: useFiveLanePipeline
        ? async ({ postScanContext }) => {
            const finalRes = await finalizeAppPostRemediationPhase(postScanContext);
            finalRes._casInfo = postScanContext._casInfo || null;
            return finalRes;
          }
        : null,
      persistFn: async ({ job, waveIndex, result }) => {
        const casInfo = result._casInfo || (result._casAlreadyPersisted ? { alreadyPersisted: true } : null);
        delete result._casInfo;
        delete result._casAlreadyPersisted;
        delete result._postScanContext;
        await persistAppFinal(job, waveIndex, result, casInfo);
        if (result.escalationPacket && !result.buildVerified) {
          dispatchPortfolioWake({
            eventType: 'AGENT_BUILD_RECOVERY_NEEDED',
            priority: 'HIGH',
            applicationId: job.appName,
            appName: job.appName,
            failurePattern: result.escalationPacket.archetype || 'BUILD_FAILED',
            errorSignatureId: result.escalationPacket.signatureId || null,
            ecosystem: result.ecosystem || null,
            // Share the exact same per-app canonical dedupKey as onAgentWakeEvent so 1 failed app emits 1 wake (never 2!)
            dedupKey: `${resolvedRunId}:APP_FAILURE:${job.appName}`,
            summary: `${job.appName} build failed (${result.buildStatus}); pre-assembled BuildFailurePacket ready for Turn-1 inferential minor-version/companion recovery.`,
            suggestedAction: `Inspect BUILD_FAILURE_PACKET.json and apply a verified non-quarantined minor-version alignment or companion fix (<= 3 hypotheses).`,
            escalationPacket: result.escalationPacket,
            evidencePaths: [result.reviewReportPath, result.escalationPacket.packetPath].filter(Boolean)
          });
        }
      }
    });
  } catch (err) {
    prefetchAbortController.abort();
    progress.stop();
    portfolioLedger?.close();
    throw err;
  }
  prefetchAbortController.abort();

  let ledgerSnapshotPaths = null;
  let rsiEvolution = null;
  if (portfolioLedger) {
    try {
      const fin = portfolioLedger.finalizeDailySnapshot({
        runId: resolvedRunId,
        snapshotDate: referenceDate,
        taskType: 'foss-remediation',
        startedAt: new Date(startedAt).toISOString(),
        schedulerMode: dagExec.schedulingMode
      });
      ledgerSnapshotPaths = fin.paths;
      try {
        if (enableAutonomousRsi) {
          const resolvedAutoRsiOverlayDir =
            rsiOverlayDir ||
            process.env.FOSS_RSI_OVERLAY_DIR ||
            path.join(path.dirname(fin.paths?.dbPath || path.join(resolvedOutDir, 'foss-ledger.sqlite')), 'rsi-overlays');
          rsiEvolution = await runAutonomousRsiCycle({
            ledger: portfolioLedger,
            overlayDir: resolvedAutoRsiOverlayDir,
            maxEpisodes: 100
          });
        } else {
          await runSleepConsolidation(portfolioLedger, { maxEpisodes: 100 });
        }
      } catch {
        // non-fatal post-run autonomous RSI cycle
      }
    } finally {
      portfolioLedger.close();
    }
  }

  const appResults = dagExec.results;
  const waveTelemetry = dagExec.waveTelemetry;
  const playbooksReused = appResults.reduce(
    (acc, a) => acc + (a.cves || []).filter((c) => c.playbook?.reused).length,
    0
  );
  const playbooksCreated = appResults.reduce(
    (acc, a) => acc + (a.cves || []).filter((c) => c.playbook && !c.playbook.reused).length,
    0
  );

  const enrichedExecutionPlan = {
    ...executionPlan,
    schedulingMode: dagExec.schedulingMode,
    workStealingMode: dagExec.workStealingMode || 'MULTI_LANE_WORK_STEALING',
    workStealingSummary: dagExec.workStealingSummary || null,
    runtimeDagEdgesDiscovered: dagExec.runtimeDagEdgesDiscovered || 0,
    splitPhasePreWarmedCount: dagExec.splitPhasePreWarmedCount || 0,
    cohortGateSummary: dagExec.cohortGateSummary || null,
    elasticLaneAdjustments: dagExec.elasticLaneAdjustments || 0,
    watchdogSummary: dagExec.watchdogSummary || null,
    pipelineMode: dagExec.pipelineMode,
    barrierStallsAvoided: dagExec.barrierStallsAvoided,
    speculativePrefetchedCount: dagExec.speculativePrefetchedCount,
    postScanOverlaps: dagExec.postScanOverlaps || 0,
    peakPostScans: dagExec.peakPostScans || 0,
    deferredRetriesAttempted: dagExec.deferredRetriesAttempted || 0,
    deferredRetriesRecovered: dagExec.deferredRetriesRecovered || 0,
    appTimeouts: dagExec.appTimeouts || 0,
    circuitBreakerSummary: {
      sonatypeIq: iqUnreachableOrigins.getSummary(),
      network: networkCircuitBreaker.getSummary()
    },
    casCacheHits,
    playbooksCreated,
    playbooksReused,
    waveTelemetry,
    concurrencyControl: controller.getSummary()
  };
  fs.mkdirSync(resolvedOutDir, { recursive: true });
  fs.writeFileSync(
    path.join(resolvedOutDir, 'execution-plan.json'),
    JSON.stringify(enrichedExecutionPlan, null, 2) + '\n',
    'utf8'
  );

  const perRepoEvidenceBundles = Array.from(exportedRepoBundles.values());
  if (skipAggregate) {
    progress.finish({
      clearedTotal: appResults.reduce((acc, a) => acc + (a.cves || []).filter((c) => c.cleared).length, 0),
      totalCves: appResults.reduce((acc, a) => acc + (a.cves || []).length, 0),
      playbooksCreated,
      playbooksReused
    });
    await notifier.notifyComplete({
      status: 'COMPLETED',
      summary: {
        totalApps: appResults.length,
        clearedTotal: appResults.reduce((acc, a) => acc + (a.cves || []).filter((c) => c.cleared).length, 0),
        totalCves: appResults.reduce((acc, a) => acc + (a.cves || []).length, 0)
      },
      paths: { appResultsDir: getAppResultsDir(resolvedOutDir), evidenceBundlesDir: resolvedEvidenceRoot },
      perRepoEvidenceBundles
    });
    return {
      runId: resolvedRunId,
      warnings,
      aggregated: false,
      appResultsDir: getAppResultsDir(resolvedOutDir),
      evidenceBundlesDir: resolvedEvidenceRoot,
      perRepoEvidenceBundles,
      notifierStats: notifier.getStats(),
      rsiEvolution,
      ...(ledgerSnapshotPaths ? { ledgerDbPath: ledgerSnapshotPaths.dbPath, ledgerPaths: ledgerSnapshotPaths } : {}),
      runLogPath: progress.logPath,
      executionPlan: enrichedExecutionPlan,
      apps: appResults
    };
  }

  // Merge with any previously persisted manifests (useful when appFilter ran a subset)
  const mergedResults =
    Array.isArray(appFilter) && appFilter.length > 0 ? loadAppResultManifests(resolvedOutDir) : appResults;

  const metrics = aggregatePortfolioResults(mergedResults, {
    runId: resolvedRunId,
    durationMs: Date.now() - startedAt,
    concurrency: controller.getSummary().finalConcurrency,
    executionPlan: enrichedExecutionPlan
  });

  const outputs = writeExecutivePortfolioSummary(resolvedOutDir, metrics, { recordHistory });
  progress.finish({
    clearedTotal: metrics.clearedTotal,
    totalCves: metrics.totalCves,
    executiveSummaryPath: outputs.executiveSummaryPath,
    playbooksCreated,
    playbooksReused
  });
  await notifier.notifyComplete({
    status: 'COMPLETED',
    summary: {
      totalApps: metrics.totalApps,
      succeededApps: metrics.succeededApps,
      failedApps: metrics.failedApps,
      clearedTotal: metrics.clearedTotal,
      totalCves: metrics.totalCves,
      remainingByCriticality: metrics.remainingByCriticality
    },
    paths: { ...outputs, evidenceBundlesDir: resolvedEvidenceRoot },
    perRepoEvidenceBundles
  });
  dispatchPortfolioWake({
    eventType: 'RUN_COMPLETE',
    priority: (dagExec.deadLetterCount || 0) > 0 ? 'HIGH' : 'NORMAL',
    dedupKey: `${resolvedRunId}:RUN_COMPLETE`,
    summary: `Portfolio run ${resolvedRunId} completed: ${metrics.succeededApps}/${metrics.totalApps} apps succeeded, ${metrics.clearedTotal}/${metrics.totalCves} CVEs cleared, ${dagExec.deadLetterCount || 0} DLQ item(s).`,
    evidencePaths: [outputs.executiveSummaryPath, resolvedEvidenceRoot].filter(Boolean)
  });
  await flushCoalescedHttpWakes({ wakeDir: effectiveWakeDir || path.join(resolvedOutDir, 'wake-bus') });
  await Promise.allSettled(pendingWakePromises);

  return {
    runId: resolvedRunId,
    warnings,
    aggregated: true,
    appResultsDir: getAppResultsDir(resolvedOutDir),
    evidenceBundlesDir: resolvedEvidenceRoot,
    perRepoEvidenceBundles,
    notifierStats: notifier.getStats(),
    watchdogSummary: dagExec.watchdogSummary || null,
    rsiEvolution,
    runLogPath: progress.logPath,
    executionPlan: enrichedExecutionPlan,
    metrics,
    outputs: {
      ...outputs,
      evidenceBundlesDir: resolvedEvidenceRoot,
      runStatusPath: notifier.paths.statusJsonPath,
      completionSentinelPath: notifier.paths.completionSentinelPath
    }
  };
}

/**
 * Standalone aggregation run — can be executed separately at any time after parallel app runs
 * (or after retrying previously failed apps) by loading persisted `<outDir>/app-results/*.json`
 * and/or explicit `repoDirs`.
 */
export function aggregateSavedPortfolio({
  outDir,
  repoDirs = [],
  runId = null,
  recordHistory = true
}) {
  const resolvedOutDir = path.resolve(outDir || '.foss-remediator/portfolio');
  const saved = loadAppResultManifests(resolvedOutDir);
  const fromWorkspaces = repoDirs.length > 0 ? collectAppResultsFromWorkspaces(repoDirs) : [];

  const byKey = new Map();
  for (const app of saved) {
    byKey.set(app.repoUrl || app.appName, app);
  }
  for (const app of fromWorkspaces) {
    byKey.set(app.repoUrl || app.appName, app);
  }

  const merged = Array.from(byKey.values());
  const planPath = path.join(resolvedOutDir, 'execution-plan.json');
  const savedPlan = fs.existsSync(planPath) ? JSON.parse(fs.readFileSync(planPath, 'utf8')) : null;
  const metrics = aggregatePortfolioResults(merged, {
    runId: runId || new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19),
    concurrency: savedPlan?.concurrencyControl?.finalConcurrency || merged.length,
    executionPlan: savedPlan
  });
  const outputs = writeExecutivePortfolioSummary(resolvedOutDir, metrics, { recordHistory });
  return {
    runId: metrics.runId,
    appResultsDir: getAppResultsDir(resolvedOutDir),
    metrics,
    outputs
  };
}

/**
 * Targeted recovery runner: reads `<outDir>/app-results/*.json` and re-runs ONLY applications
 * whose status is not `COMPLETED` (e.g. FAILED), updating their manifests in place.
 * Set `skipAggregate: true` to run aggregation as a separate step afterward.
 */
export async function retryFailedPortfolioApps(options) {
  const resolvedOutDir = path.resolve(options.outDir || '.foss-remediator/portfolio');
  const saved = loadAppResultManifests(resolvedOutDir);
  const failed = saved.filter((a) => a.status !== 'COMPLETED');
  if (failed.length === 0) {
    return {
      retriedApps: [],
      message: 'No failed applications found in app-results.',
      ...(options.skipAggregate ? { aggregated: false } : aggregateSavedPortfolio({ outDir: resolvedOutDir, runId: options.runId }))
    };
  }

  const failedNames = failed.map((f) => f.repoUrl || f.appName);
  const res = await runParallelPortfolio({
    ...options,
    appFilter: failedNames
  });
  return {
    retriedApps: failed.map((f) => f.appName),
    ...res
  };
}
