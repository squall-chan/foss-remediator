import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { detectAdapter } from './adapter-loader.mjs';
import { parseOrgRepoCatalogFile } from './csv-intake.mjs';
import { execFileAsync } from './exec-async.mjs';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import { openCyberLedger, resolveLedgerPaths } from './ledger-store.mjs';
import { runSleepConsolidation } from '../core/intelligence/memory-consolidator.mjs';
import { runAutonomousRsiCycle } from '../core/intelligence/rsi-evolver.mjs';
import { buildExecutiveDashboardData, exportExecutiveDashboardHtml } from './executive-dashboard.mjs';
import { exportExecutivePortfolioExcel } from './excel-exporter.mjs';
import { resolveEffectivePomChain } from './maven-bom-resolver.mjs';
import { compareVersions, loadCatalogData } from './sca-normalizer.mjs';
import { parseOsvAdvisory, queryOsvPackageBatch } from './advisory-lookup.mjs';
import { seedSchedulerFromGraph } from '../core/intelligence/graph-advisor.mjs';
import { SharedQuarantineRegistry } from './nexus-quarantine.mjs';
import { createRunNotifier } from './notifier.mjs';
import { emitWakeUpEvent, flushCoalescedHttpWakes } from './opencode-v1-wakeup.mjs';
import {
  computeRepoFingerprintAsync,
  defaultAppWorker,
  finalizeAppPostRemediationPhase,
  runAppBuildAndPatchPhase
} from './portfolio-orchestrator.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  executeDagWithAdaptiveConcurrency,
  slimAppResultForPortfolio
} from './portfolio-scheduler.mjs';
import {
  classifyEntryLane,
  normalizeDynamicWorkerSpec
} from './work-stealing-scheduler.mjs';
import {
  BoundedLruMap,
  computeAppCasKey,
  loadCasAppResult,
  saveCasAppResult
} from './perf-cache.mjs';
import { createPortfolioProgressTracker } from './progress-logger.mjs';
import { exportRepoEvidencePackage } from './repo-evidence-packager.mjs';
import { acquireRepoAsync, cleanupWorkspaceAsync, slugifyRepoUrl } from './repo-manager.mjs';
import { classifyFailureKind, OriginCircuitBreaker } from './resilience.mjs';
import { resolveContextAwarePaths } from './runtime-context.mjs';
import { resolveSonatypeIqServerUrl } from './sdlc-context.mjs';
import { createIqDiscoveryCoordinator } from './sonatype-iq-scanner.mjs';
import { normalizeRelPath } from './state-machine.mjs';

const CYBER_TASKS = new Map();

/**
 * Parses a pure-Markdown Skill (`SKILL.md`) YAML frontmatter so the private Cyber Core Harness
 * can equip external Markdown-only skills without bundling any proprietary JS inside the skill.
 */
export function parseMarkdownSkill(skillMdPath) {
  const abs = path.resolve(skillMdPath);
  if (!fs.existsSync(abs)) return null;
  const raw = fs.readFileSync(abs, 'utf8');
  const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  const meta = {};
  if (fmMatch) {
    for (const line of fmMatch[1].split(/\r?\n/)) {
      const m = line.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/);
      if (m) {
        meta[m[1].trim()] = m[2].trim().replace(/^["']|["']$/g, '');
      }
    }
  }
  const skillDir = path.dirname(abs);
  const refsDir = path.join(skillDir, 'references');
  const references = fs.existsSync(refsDir)
    ? fs
        .readdirSync(refsDir)
        .filter((f) => f.endsWith('.md'))
        .sort()
    : [];

  return {
    name: meta.name || path.basename(skillDir),
    description: meta.description || '',
    cyberTask: meta.cyber_task || meta.task || (meta.name === 'foss-remediator' ? 'foss-remediation' : meta.name || 'custom'),
    version: meta.version || '1.0.0',
    guardrails: meta.guardrails ? meta.guardrails.split(/[,\s]+/).filter(Boolean) : [],
    skillMdPath: abs,
    skillDir,
    references,
    pureMarkdown: !hasCodeFiles(skillDir)
  };
}

function hasCodeFiles(dir) {
  if (!fs.existsSync(dir)) return false;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (hasCodeFiles(full)) return true;
    } else if (/\.(mjs|cjs|js|ts|py|sh|ps1)$/i.test(entry.name)) {
      return true;
    }
  }
  return false;
}

/**
 * Discovers pure-Markdown skills across one or more skill directories.
 */
export function discoverMarkdownSkills(skillDirs = []) {
  const found = [];
  const seen = new Set();
  for (const dir of skillDirs.filter(Boolean)) {
    const abs = path.resolve(dir);
    if (!fs.existsSync(abs)) continue;
    const directSkill = path.join(abs, 'SKILL.md');
    if (fs.existsSync(directSkill)) {
      const parsed = parseMarkdownSkill(directSkill);
      if (parsed && !seen.has(parsed.name)) {
        seen.add(parsed.name);
        found.push(parsed);
      }
      continue;
    }
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const candidate = path.join(abs, entry.name, 'SKILL.md');
      if (fs.existsSync(candidate)) {
        const parsed = parseMarkdownSkill(candidate);
        if (parsed && !seen.has(parsed.name)) {
          seen.add(parsed.name);
          found.push(parsed);
        }
      }
    }
  }
  return found;
}

/**
 * Registers a pluggable Cyber Task driver onto the reusable Core Cyber Harness.
 */
export function registerCyberTask(taskId, driver) {
  const id = String(taskId || '').trim().toLowerCase();
  if (!id) throw new Error('taskId is required');
  CYBER_TASKS.set(id, { id, ...driver });
  return CYBER_TASKS.get(id);
}

export function listCyberTasks() {
  return Array.from(CYBER_TASKS.values()).map((t) => ({
    id: t.id,
    name: t.name,
    description: t.description,
    defaultSkill: t.defaultSkill || null
  }));
}

export function getCyberTask(taskId) {
  return CYBER_TASKS.get(String(taskId || 'foss-remediation').trim().toLowerCase()) || null;
}

function readGitHeadFast(repoDir) {
  try {
    let gitDir = path.join(repoDir, '.git');
    if (!fs.existsSync(gitDir)) return null;
    const st = fs.statSync(gitDir);
    if (st.isFile()) {
      // git worktree `.git` pointer file: `gitdir: /path/to/actual/gitdir`
      const ptr = fs.readFileSync(gitDir, 'utf8').trim();
      const m = ptr.match(/^gitdir:\s*(.+)$/i);
      if (!m) return null;
      gitDir = path.resolve(repoDir, m[1].trim());
    }
    const headPath = path.join(gitDir, 'HEAD');
    if (!fs.existsSync(headPath)) return null;
    const headRaw = fs.readFileSync(headPath, 'utf8').trim();
    if (/^[0-9a-f]{40,64}$/i.test(headRaw)) return headRaw;
    const refMatch = headRaw.match(/^ref:\s*(.+)$/i);
    if (!refMatch) return null;
    const refName = refMatch[1].trim();
    const refFile = path.join(gitDir, ...refName.split('/'));
    if (fs.existsSync(refFile)) {
      const sha = fs.readFileSync(refFile, 'utf8').trim();
      if (/^[0-9a-f]{40,64}$/i.test(sha)) return sha;
    }
    // Check commondir for worktrees / packed-refs
    let commonDir = gitDir;
    const commonFile = path.join(gitDir, 'commondir');
    if (fs.existsSync(commonFile)) {
      commonDir = path.resolve(gitDir, fs.readFileSync(commonFile, 'utf8').trim());
      const commonRef = path.join(commonDir, ...refName.split('/'));
      if (fs.existsSync(commonRef)) {
        const sha = fs.readFileSync(commonRef, 'utf8').trim();
        if (/^[0-9a-f]{40,64}$/i.test(sha)) return sha;
      }
    }
    const packedPath = path.join(commonDir, 'packed-refs');
    if (fs.existsSync(packedPath)) {
      const lines = fs.readFileSync(packedPath, 'utf8').split(/\r?\n/);
      for (const line of lines) {
        if (!line || line.startsWith('#') || line.startsWith('^')) continue;
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 2 && parts[1] === refName && /^[0-9a-f]{40,64}$/i.test(parts[0])) {
          return parts[0];
        }
      }
    }
  } catch {
    // Fall back to git rev-parse
  }
  return null;
}

async function resolveCommitShaAsync(repoDir) {
  if (!repoDir || !fs.existsSync(repoDir)) return null;
  if (fs.existsSync(path.join(repoDir, '.git'))) {
    const fastSha = readGitHeadFast(repoDir);
    if (fastSha) return fastSha;
    try {
      const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoDir });
      if (stdout.trim()) return stdout.trim();
    } catch {
      // Fallback to manifest/source hash
    }
  }
  const h = crypto.createHash('sha256');
  let hashed = false;
  for (const name of ['pom.xml', 'package.json', 'requirements.txt', 'pyproject.toml', 'go.mod', 'Cargo.toml']) {
    const p = path.join(repoDir, name);
    if (fs.existsSync(p)) {
      h.update(name).update(fs.readFileSync(p));
      hashed = true;
    }
  }
  return hashed ? `manifest:${h.digest('hex').slice(0, 16)}` : null;
}

// ============================================================================
// Built-in Cyber Task #1: `foss-remediation`
// Zero-CVE-input build-time Sonatype IQ discovery -> 5-track best-effort remediation
// ============================================================================
function decorateFossAppResult(workerRes, { appEntry, iqResolved, discovery, commitSha, startedAt, discoveredRows }) {
  const resolvedIqReportUrl =
    discovery.reportUrl ||
    workerRes.iqReportUrl ||
    workerRes.iqSummary?.primaryReportUrl ||
    workerRes.iqSummary?.reportUrls?.[0] ||
    (discoveredRows || []).find((r) => r.sonatypeIqReport)?.sonatypeIqReport ||
    (workerRes.cves || []).find((c) => c.sonatypeIqReport)?.sonatypeIqReport ||
    null;
  const resolvedPostIqReportUrl = workerRes.postRemediationScan?.reportUrl || workerRes.postIqReportUrl || null;

  return {
    ...workerRes,
    applicationId: appEntry.applicationId,
    appName: appEntry.appName || appEntry.applicationId,
    gitRepoUrl: appEntry.repoUrl,
    subpath: appEntry.subpath || null,
    defaultBranch: appEntry.branch || 'main',
    orgUnit: appEntry.orgUnit || null,
    ownerTeam: appEntry.ownerTeam || null,
    region: appEntry.region || 'HK',
    legalEntity: appEntry.legalEntity || null,
    jurisdictions: appEntry.jurisdictions || ['GLOBAL-CORE', 'HK-HKMA'],
    tier: appEntry.tier ?? 2,
    parentBoms: appEntry.parentBoms || workerRes.parentBoms || [],
    bomGraph: workerRes.bomGraph || null,
    iqServerUrl: iqResolved.url,
    iqUrlSource: iqResolved.source,
    iqSecretHygieneWarnings: iqResolved.warnings || [],
    commitSha,
    discoverySource: discovery.discoverySource,
    iqReportId: discovery.reportId || null,
    iqReportUrl: resolvedIqReportUrl,
    postIqReportUrl: resolvedPostIqReportUrl,
    iqPolicyAction: discovery.policyAction,
    discoveryWarnings: discovery.warnings || [],
    durationMs: Date.now() - startedAt,
    findings: (workerRes.cves || []).map((c) => {
      const matchedRow =
        (discoveredRows || []).find(
          (r) =>
            r.cveId === c.cveId &&
            r.packageKey &&
            c.packageKey &&
            String(r.packageKey).toLowerCase() === String(c.packageKey).toLowerCase()
        ) || (discoveredRows || []).find((r) => r.cveId === c.cveId);
      return {
        ...c,
        findingId: c.cveId,
        resourceKey: c.packageUrl || c.packageKey || 'unknown',
        iqPolicyAction: matchedRow?.iqPolicyAction || null,
        iqReportUrl: c.sonatypeIqReport || matchedRow?.sonatypeIqReport || resolvedIqReportUrl || null,
        iqMinFixVersion: c.iqMinFixVersion || matchedRow?.iqMinFixVersion || c.detail?.nexusReconciliation?.iqMinFixVersion || null,
        iqMinSameMajorFixVersion: c.iqMinSameMajorFixVersion || matchedRow?.iqMinSameMajorFixVersion || c.detail?.nexusReconciliation?.iqMinSameMajorFixVersion || null,
        iqRecommendedVersions: c.iqRecommendedVersions || matchedRow?.iqDetail?.recommendedVersions || matchedRow?.iqDetail?.remediationVersions || null,
        iqAdvisory: c.iqAdvisory || matchedRow?.iqAdvisory || matchedRow?.iqDetail?.advisory || c.detail?.nexusReconciliation?.iqAdvisory || null,
        internalLatestVersion: c.internalLatestVersion || c.detail?.nexusReconciliation?.latestInternalVersion || null,
        internalMeetsAdvisoryMin:
          c.internalMeetsAdvisoryMin != null
            ? Boolean(c.internalMeetsAdvisoryMin)
            : c.detail?.nexusReconciliation?.internalMeetsAdvisoryRequirement != null
              ? Boolean(c.detail.nexusReconciliation.internalMeetsAdvisoryRequirement)
              : null,
        externalLookupTriggered: Boolean(c.externalLookupTriggered || c.detail?.nexusReconciliation?.externalLookupTriggered),
        externalLookupReason: c.externalLookupReason || c.detail?.nexusReconciliation?.externalLookupReason || null,
        externalFixVersion: c.externalFixVersion || null,
        externalFixUrl: c.externalFixUrl || null,
        externalFixRecordOnly: Boolean(c.externalFixRecordOnly),
        internalNexusExhaustion: c.internalNexusExhaustion || c.detail?.nexusReconciliation?.internalNexusExhaustion || null
      };
    })
  };
}

async function discoverDegradedFallbackRows(
  inv,
  {
    repoDir = null,
    ecosystem = null,
    repoUrl,
    applicationId,
    appName,
    overlayDir = null,
    offline = true,
    pomMap = null,
    m2RepoDir = null,
    fetchImpl = undefined,
    signal = null
  } = {}
) {
  const { cveCatalog } = loadCatalogData(overlayDir);
  const cves = cveCatalog?.cves || {};
  const rows = [];
  const seen = new Set();

  // Backfill parent-managed Maven versions (`installedVersion: 'managed'`) before catalog/OSV lookup!
  const managedVersionsLower = new Map();
  if (repoDir && fs.existsSync(path.join(repoDir, 'pom.xml'))) {
    try {
      const eff = resolveEffectivePomChain(fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8'), {
        repoDir,
        pomPath: 'pom.xml',
        pomMap: pomMap || {},
        ...(m2RepoDir ? { m2RepoDir } : {})
      });
      for (const [k, v] of Object.entries(eff?.effectiveManagedVersions || {})) {
        if (v && v !== 'managed' && v !== 'unknown') {
          managedVersionsLower.set(String(k).toLowerCase(), String(v).trim());
        }
      }
    } catch {
      // ignore malformed pom
    }
  }

  const resolvedComponents = [];
  for (const comp of inv?.components || []) {
    const pkgKey = comp.group ? `${comp.group}:${comp.name}` : comp.name;
    let ver = comp.version;
    if ((!ver || ver === 'managed' || ver === 'unknown') && pkgKey) {
      ver = managedVersionsLower.get(String(pkgKey).toLowerCase()) || ver;
    }
    if (!pkgKey || !ver || ver === 'managed' || ver === 'unknown') continue;
    resolvedComponents.push({ packageKey: pkgKey, version: ver, ecosystem });
    for (const [cveId, entry] of Object.entries(cves)) {
      if (!entry?.packageKey || String(entry.packageKey).toLowerCase() !== pkgKey.toLowerCase()) continue;
      const fixes = Array.isArray(entry.fixedVersions) ? entry.fixedVersions : [];
      const minFix = fixes.length > 0 ? [...fixes].sort(compareVersions)[0] : null;
      const affected = minFix ? compareVersions(ver, minFix) < 0 : Boolean(entry.eol);
      if (!affected) continue;
      const key = `${cveId}::${pkgKey.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({
        repoUrl,
        applicationId,
        appName: appName || applicationId,
        cveId,
        packageKey: pkgKey,
        installedVersion: ver,
        fixedVersions: fixes,
        severity: entry.severity || 'HIGH',
        cvss: entry.cvss ?? null,
        kev: Boolean(entry.kev),
        epss: entry.epss ?? null,
        scanner: 'FALLBACK_CATALOG_DEGRADED',
        triageSource: 'FALLBACK_CATALOG_DEGRADED'
      });
    }
  }

  // When online (`!offline`), ALSO query live OSV.dev batch API so CVEs beyond the static catalog are discovered!
  if (!offline && resolvedComponents.length > 0) {
    try {
      const osvResults = await queryOsvPackageBatch(resolvedComponents, {
        ...(fetchImpl ? { fetchImpl } : {}),
        signal
      });
      for (let i = 0; i < resolvedComponents.length; i++) {
        const comp = resolvedComponents[i];
        const osvHits = Array.isArray(osvResults) ? osvResults[i]?.vulns || [] : [];
        for (const v of osvHits) {
          const parsed = parseOsvAdvisory(v, { packageKey: comp.packageKey, ecosystem: comp.ecosystem });
          const cveAlias = (v.aliases || []).find((a) => /^CVE-\d{4}-\d+$/i.test(String(a || '')));
          const cveId = String(cveAlias || v.cveId || v.id || '').toUpperCase();
          if (!cveId) continue;
          const key = `${cveId}::${comp.packageKey.toLowerCase()}`;
          if (seen.has(key)) continue;
          seen.add(key);
          const fixedVersions =
            Array.isArray(v.fixedVersions) && v.fixedVersions.length > 0
              ? v.fixedVersions
              : parsed?.fixedVersions || [];
          rows.push({
            repoUrl,
            applicationId,
            appName: appName || applicationId,
            cveId,
            packageKey: comp.packageKey,
            installedVersion: comp.version,
            fixedVersions,
            severity: v.severity && typeof v.severity === 'string' ? v.severity : 'HIGH',
            cvss: v.cvss ?? null,
            kev: false,
            epss: null,
            scanner: 'FALLBACK_OSV_DEGRADED',
            triageSource: 'FALLBACK_OSV_DEGRADED'
          });
        }
      }
    } catch {
      // non-fatal degraded lookup
    }
  }
  return rows;
}

registerCyberTask('foss-remediation', {
  name: 'FOSS Vulnerability Discovery & Minimal-Impact Remediation',
  description:
    'Reads only (git_repo_url, application_id), resolves Sonatype IQ URL from Agent.md, discovers CVEs via language-adapted build-time IQ scans, applies best-effort remediation with mandatory real build verification, and persists daily snapshots & diffs.',
  defaultSkill: 'foss-remediator',
  async executeAppCore({
    appEntry,
    workDir,
    branch,
    commitSha,
    iqCoordinator,
    signal,
    options,
    progress,
    preDetectedAdapter = null,
    activeWorkers = 1,
    onEarlyUpstreamOutcome = null
  }) {
    const startedAt = Date.now();
    const det = preDetectedAdapter || (await detectAdapter(workDir));
    const iqResolved = resolveSonatypeIqServerUrl({
      cliIqUrl: options.iqBaseUrl || null,
      repoDir: workDir,
      orgAgentMdPath: options.orgAgentMdPath || null
    });

    progress?.appStage({
      appName: appEntry.applicationId,
      stage: 'INTEL_TRIAGE',
      detail: `Sonatype IQ discovery (${det.ecosystem}, mode=${options.iqRestDiscoveryFirst === false ? 'live-build' : 'rest-first'}, server=${iqResolved.url || 'fallback'})`
    });

    const discovery = await iqCoordinator.discoverForApplication({
      repoDir: workDir,
      repoUrl: appEntry.repoUrl,
      ecosystem: det.ecosystem,
      applicationId: appEntry.applicationId,
      appName: appEntry.appName,
      iqServerUrl: iqResolved.url,
      stage: iqResolved.stage || 'build',
      mode: 'discovery',
      commitSha,
      preferRestDiscovery: options.iqRestDiscoveryFirst !== false,
      iqRestMaxAgeHours: options.iqRestMaxAgeHours,
      iqRestRequireCommitMatch: options.iqRestRequireCommitMatch,
      iqEvalMap: options.iqEvalMap || {},
      iqScanExecutor: options.iqScanExecutor || null,
      iqFetchImpl: options.iqFetchImpl,
      signal,
      offline: Boolean(options.offline)
    });

    let discoveredRows = discovery.discoveredRows || [];
    if (discovery.discoverySource === 'FALLBACK_OSV_DEGRADED' && discoveredRows.length === 0) {
      try {
        const fallbackInv = await det.adapter.inventory(workDir, { skipMavenExec: true });
        const fallbackRows = await discoverDegradedFallbackRows(fallbackInv, {
          repoDir: workDir,
          ecosystem: det.ecosystem,
          repoUrl: appEntry.repoUrl,
          applicationId: appEntry.applicationId,
          appName: appEntry.appName,
          offline: Boolean(options.offline),
          pomMap: options.pomMap || null,
          m2RepoDir: options.m2RepoDir || null,
          fetchImpl: options.advisoryFetchImpl,
          signal
        });
        if (fallbackRows.length > 0) discoveredRows = fallbackRows;
      } catch {
        // best-effort fallback
      }
    }

    // Lane 3 (`CPU_BUILD_PATCH`): Stage A overlap + Stage B parallel reachability + minimal patches + single post-build
    const coreRes = await runAppBuildAndPatchPhase({
      repoUrl: appEntry.repoUrl,
      appName: appEntry.appName || appEntry.applicationId,
      repoDir: workDir,
      branch,
      rows: discoveredRows,
      minEolMonths: options.minEolMonths ?? 3,
      referenceDate: options.snapshotDate,
      applyQuickWins: options.applyQuickWins !== false,
      skipBuildExec: options.skipBuildExec !== false,
      iqBaseUrl: iqResolved.url,
      iqFetchImpl: options.iqFetchImpl,
      iqUnreachableOrigins: iqCoordinator?.restCircuitBreaker || null,
      confluenceMap: options.confluenceMap || {},
      advisoryMap: options.advisoryMap || {},
      allowLiveAdvisory: Boolean(!options.offline && options.allowLiveAdvisory),
      advisoryFetchImpl: options.advisoryFetchImpl,
      nexusUrl: options.offline ? null : options.nexusUrl || null,
      nexusUrls: options.offline ? null : options.nexusUrls || null,
      nexusVersionMap: options.nexusVersionMap || {},
      nexusFetchImpl: options.nexusFetchImpl,
      pomMap: options.pomMap || null,
      m2RepoDir: options.m2RepoDir,
      parentOnlyStrict: Boolean(options.parentOnlyStrict),
      enforceCooldown: options.enforceCooldown !== false,
      enableNativeReachability: Boolean(options.enableNativeReachability),
      runtimeTrace: options.runtimeTrace || null,
      externalReachabilityByCve: options.externalReachabilityByCve || {},
      preferMinorOverVex: Boolean(options.preferMinorOverVex),
      workspaceOutputRoot: options.workspaceOutputRoot || null,
      emitTieredPrPackages: Boolean(options.emitTieredPrPackages),
      compressTieredPackages: options.compressTieredPackages !== false,
      removeOriginalAfterCompress: options.removeOriginalAfterCompress !== false,
      sharedAdvisoryCache: options.sharedAdvisoryCache,
      sharedNexusCache: options.sharedNexusCache,
      sharedExternalCache: options.sharedExternalCache,
      sharedIqCache: options.sharedIqCache,
      sharedConfluenceCache: options.sharedConfluenceCache,
      sharedParentDiscoveryCache: options.sharedParentDiscoveryCache,
      quarantineRegistry: options.quarantineRegistry || iqCoordinator?.quarantineRegistry || null,
      networkCircuitBreaker: options.networkCircuitBreaker || null,
      verifyBuild: options.verifyBuild !== false,
      buildTimeoutMs: options.buildTimeoutMs ?? null,
      maxBisectRounds: options.maxBisectRounds,
      maxBisectDurationMs: options.maxBisectDurationMs,
      allowAutoCodemod: Boolean(options.allowAutoCodemod),
      enableDynamicOodaLoop: Boolean(options.enableDynamicOodaLoop),
      architectCallback: options.architectCallback || null,
      remediatorCallback: options.remediatorCallback || null,
      baselineProbe: options.baselineProbe || null,
      postBuildProbe: options.postBuildProbe || null,
      postRemediationScanFn: options.postRemediationScanFn || null,
      postScanIq: Boolean(options.postScanIq),
      iqCoordinator,
      iqScanExecutor: options.iqScanExecutor || null,
      upstreamOutcomes: options.upstreamOutcomes || {},
      waveIndex: options.waveIndex || 0,
      hasDownstreamDependents: Boolean(options.hasDownstreamDependents),
      onEarlyUpstreamOutcome,
      preDetectedAdapter: det,
      activeWorkers,
      localRepoPrefix: options.localRepoPrefix || null,
      offline: Boolean(options.offline),
      advisoryCacheDir: options.diskCacheDir || null,
      nexusCacheDir: options.diskCacheDir || null,
      playbookDir: options.playbookDir || null,
      testSynthesizer: options.testSynthesizer || null,
      reachabilityReasoner: options.reachabilityReasoner || null,
      buildRecoveryReasoner: options.buildRecoveryReasoner || null,
      trackEBlueprintReasoner: options.trackEBlueprintReasoner || null,
      ledger: options.ledger || null,
      applicationId: appEntry.applicationId,
      tier: appEntry.tier ?? 2,
      commitSha,
      signal,
      progress
    });

    const decorated = decorateFossAppResult(coreRes, {
      appEntry,
      iqResolved,
      discovery,
      commitSha,
      startedAt,
      discoveredRows
    });
    decorated._postScanContext = {
      innerContext: coreRes._postScanContext,
      meta: { appEntry, iqResolved, discovery, commitSha, startedAt, discoveredRows }
    };
    return decorated;
  },
  async finalizeAppPostScan(postScanContext) {
    const finalized = await finalizeAppPostRemediationPhase(postScanContext.innerContext);
    return decorateFossAppResult(finalized, postScanContext.meta);
  },
  async executeApp(args) {
    const core = await this.executeAppCore(args);
    const ctx = core._postScanContext;
    delete core._postScanContext;
    return this.finalizeAppPostScan(ctx);
  }
});

// ============================================================================
// Built-in Cyber Task #2: `secret-hygiene`
// Demonstrates equipping a second pure-Markdown Cyber Skill onto the EXACT same Core Harness!
// ============================================================================
const SECRET_RULES = [
  { id: 'SEC-AWS-KEY', severity: 'CRITICAL', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, title: 'Hardcoded AWS Access Key ID' },
  { id: 'SEC-PRIVATE-KEY', severity: 'CRITICAL', re: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY-----/, title: 'Committed Private Key Material' },
  { id: 'SEC-HARDCODED-TOKEN', severity: 'HIGH', re: /\b(?:ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})\b/, title: 'Hardcoded API / Platform Token' },
  { id: 'SEC-PASSWORD-LITERAL', severity: 'HIGH', re: /\b(?:db_password|jdbc_password|api_secret|sonatype_iq_password)\s*[:=]\s*["'][^"'$\s]{8,}["']/i, title: 'Hardcoded Credential Literal' }
];

const SECRET_IGNORE_DIRS = new Set(['.git', 'node_modules', 'target', 'build', 'dist', '.venv', 'venv', '.foss-remediator']);

registerCyberTask('secret-hygiene', {
  name: 'Secret & Credential Hygiene Scanner',
  description:
    'Equipped via pure-Markdown secret-hygiene skill; scans org repositories on main for hardcoded credentials, private keys, and tokens, persisting daily snapshots and diffs into the shared Cyber Ledger.',
  defaultSkill: 'secret-hygiene',
  async executeApp({ appEntry, workDir, commitSha, progress }) {
    const startedAt = Date.now();
    progress?.appStage({ appName: appEntry.applicationId, stage: 'INTEL_TRIAGE', detail: 'Scanning repo for exposed secrets' });
    const findings = [];
    const walk = (dir) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SECRET_IGNORE_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile() && /\.(java|kt|js|jsx|ts|tsx|mjs|py|yml|yaml|properties|json|env|md|xml|tf|go|cs|rb|php)$/i.test(entry.name)) {
          const rel = normalizeRelPath(path.relative(workDir, full));
          let lines;
          try {
            lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
          } catch {
            continue;
          }
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (/example|placeholder|changeme|dummy|test_only/i.test(line)) continue;
            for (const rule of SECRET_RULES) {
              if (rule.re.test(line)) {
                findings.push({
                  findingId: rule.id,
                  cveId: rule.id,
                  resourceKey: `${rel}:${i + 1}`,
                  packageKey: rel,
                  installedVersion: `L${i + 1}`,
                  targetVersion: 'MOVE_TO_VAULT',
                  severity: rule.severity,
                  kev: false,
                  reachability: 'DIRECT_IN_REPO',
                  track: 'SECRET_ROTATION_REQUIRED',
                  status: 'OPEN',
                  cleared: false,
                  prReady: false
                });
              }
            }
          }
        }
      }
    };
    walk(workDir);

    return {
      applicationId: appEntry.applicationId,
      appName: appEntry.appName || appEntry.applicationId,
      gitRepoUrl: appEntry.repoUrl,
      subpath: appEntry.subpath || null,
      defaultBranch: appEntry.branch || 'main',
      ecosystem: 'polyglot',
      orgUnit: appEntry.orgUnit || null,
      ownerTeam: appEntry.ownerTeam || null,
      region: appEntry.region || 'HK',
      legalEntity: appEntry.legalEntity || null,
      jurisdictions: appEntry.jurisdictions || ['GLOBAL-CORE', 'HK-HKMA'],
      tier: appEntry.tier ?? 2,
      parentBoms: appEntry.parentBoms || [],
      bomGraph: null,
      commitSha,
      status: 'COMPLETED',
      discoverySource: 'SECRET_HYGIENE_SKILL',
      buildStatus: 'SCAN_COMPLETED',
      buildVerified: true,
      durationMs: Date.now() - startedAt,
      findings,
      cves: findings
    };
  }
});

/**
 * GR-004 Deterministic Secret Redaction Sensor (Wave 4 C->I #10a):
 * Strips any raw credential/key/token value from a code line before it can ever be sent
 * to an inferential classifier — preserving only surrounding context and token length.
 */
export function maskSecretSnippet(line = '', rawSecret = null) {
  let out = String(line || '');
  if (rawSecret && String(rawSecret).length >= 4) {
    out = out.split(String(rawSecret)).join(`***REDACTED<len=${String(rawSecret).length}>***`);
  }
  out = out
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '***REDACTED_AWS_KEY***')
    .replace(/\bghp_[A-Za-z0-9]{20,}\b/g, '***REDACTED_GH_TOKEN***')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '***REDACTED_PRIVATE_KEY***')
    .replace(/((?:password|passwd|secret|api[_-]?key|token|bearer)\s*[:=]\s*["']?)([^\s"'`,;]{6,})(["']?)/gi, (_, p1, val, p3) => {
      return `${p1}***REDACTED<len=${val.length}>***${p3}`;
    });
  return out.slice(0, 260);
}

/**
 * Redacted `secret-hygiene` False-Positive Triage (Wave 4 C->I #10a):
 *   - High-confidence live keys (PEM private keys / AWS AKIA in non-test code) -> CONFIRMED_SECRET (0 tokens)
 *   - Obvious placeholder/mock fixtures -> LIKELY_FALSE_POSITIVE (0 tokens)
 *   - Ambiguous findings -> masked strictly via `maskSecretSnippet` (GR-004 verified: 0 raw secrets
 *     in prompt!) before optional Tier-1 Flash `triageCallback`.
 */
export async function triageAmbiguousSecretsRedacted({
  findings = [],
  ledger = null,
  triageCallback = null
} = {}) {
  const results = [];
  const ambiguous = [];

  for (let i = 0; i < (findings || []).length; i++) {
    const f = findings[i];
    const id = f.id || f.resourceKey || `sec-${i + 1}`;
    const rawLine = String(f.lineText || '');
    const rawSecret = f.rawSecret || null;
    const file = String(f.file || f.packageKey || '');
    const isTestOrDocs = /(?:^|\/)(?:tests?|__tests__|fixtures?|mocks?|docs?)\//i.test(file) || /\.(?:test|spec)\.[^.]+$/i.test(file);

    if (/BEGIN [A-Z ]*PRIVATE KEY/i.test(rawLine) && !isTestOrDocs) {
      results.push({ id, file, verdict: 'CONFIRMED_SECRET', deterministic: true, rationale: 'Live PEM private key block in non-test file.' });
      continue;
    }
    if (/(?:example|placeholder|changeme|dummy|your[_-]?api[_-]?key|mock[_-]?token|xxx{3,}|000000)/i.test(rawLine)) {
      results.push({ id, file, verdict: 'LIKELY_FALSE_POSITIVE', deterministic: true, rationale: 'Deterministic placeholder/fixture pattern.' });
      continue;
    }

    const maskedLine = maskSecretSnippet(rawLine, rawSecret);
    // Hard GR-004 safety assertion: rawSecret MUST NEVER survive into the redacted payload!
    if (rawSecret && String(rawSecret).length >= 6 && maskedLine.includes(String(rawSecret))) {
      results.push({ id, file, verdict: 'CONFIRMED_SECRET', deterministic: true, rationale: 'GR-004 fail-closed: could not guarantee secret redaction; escalated without LLM.' });
      continue;
    }
    ambiguous.push({
      id,
      file,
      ruleId: f.ruleId || f.findingId || 'SECRET_GENERIC',
      isTestOrDocs,
      maskedLine
    });
  }

  let llmUsed = false;
  let modelRouting = null;
  let compactPromptDigest = null;

  if (ambiguous.length > 0) {
    modelRouting = selectModelForTask({ component: 'secret_fp_triage' });
    compactPromptDigest = [
      `[REDACTED SECRET-HYGIENE FP TRIAGE — STATIC PREFIX]`,
      `Role: Tier-1 AppSec analyst classifying ambiguous redacted secret-scanner hits (GR-004 compliant: all raw values are masked).`,
      `Allowed Verdicts: CONFIRMED_SECRET | LIKELY_FALSE_POSITIVE | NEEDS_HUMAN_REVIEW`,
      `Rule: When in doubt, fail closed to NEEDS_HUMAN_REVIEW or CONFIRMED_SECRET.`,
      `Output Contract: Return strict JSON { "verdicts": [{ "id": "...", "verdict": "...", "rationale": "..." }] }.`,
      `--- VOLATILE REDACTED CANDIDATES (${ambiguous.length}) ---`,
      ...ambiguous.map((a) => `  - [${a.id}] file=${a.file} (testOrDocs=${a.isTestOrDocs}, rule=${a.ruleId}): ${a.maskedLine}`)
    ].join('\n');

    if (typeof triageCallback === 'function') {
      llmUsed = true;
      const t0 = Date.now();
      const raw = await triageCallback({ candidates: ambiguous, compactPromptDigest }, { modelRouting });
      const latencyMs = Date.now() - t0;
      const allowed = new Set(['CONFIRMED_SECRET', 'LIKELY_FALSE_POSITIVE', 'NEEDS_HUMAN_REVIEW']);
      const byId = new Map((raw?.verdicts || []).map((v) => [String(v.id), v]));

      for (const a of ambiguous) {
        const v = byId.get(String(a.id));
        const verdict = v && allowed.has(String(v.verdict || '').toUpperCase())
          ? String(v.verdict).toUpperCase()
          : 'NEEDS_HUMAN_REVIEW';
        results.push({
          id: a.id,
          file: a.file,
          verdict,
          deterministic: false,
          rationale: String(v?.rationale || 'Classified from redacted context').slice(0, 240)
        });
      }

      if (ledger && typeof ledger.recordLlmInvocation === 'function') {
        try {
          ledger.recordLlmInvocation({
            component: 'secret_fp_triage',
            modelTier: modelRouting.tier,
            modelName: modelRouting.model,
            promptTokens: raw?.usage?.promptTokens ?? estimateTokensFromText(compactPromptDigest),
            cachedTokens: raw?.usage?.cachedTokens ?? 0,
            completionTokens: raw?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(raw || {})),
            latencyMs,
            succeeded: true,
            outcomeCode: `TRIAGED_${ambiguous.length}`
          });
        } catch {
          // non-fatal
        }
      }
    } else {
      for (const a of ambiguous) {
        results.push({ id: a.id, file: a.file, verdict: 'NEEDS_HUMAN_REVIEW', deterministic: false, needsClassifier: true });
      }
    }
  }

  return {
    gr004Redacted: true,
    llmUsed,
    modelRouting,
    ambiguousCount: ambiguous.length,
    results,
    compactPromptDigest
  };
}

/**
 * Organization-Wide Daily Cyber Orchestrator (v3 Core Harness):
 * - Consumes minimal `(git_repo_url, application_id)` catalog (ZERO CVE IDs in input!)
 * - Supports ANY equipped Cyber Task / pure-Markdown skill (`foss-remediation`, `secret-hygiene`, custom)
 * - Runs Multi-Lane Work-Stealing Event-Driven DAG (and Distributed SQLite Pull-Based Work-Stealing — ZERO static sharding!)
 *   + Always-On Periodic Optimization Watchdog + CPU/RAM Headroom + Bounded IQ Semaphore + Per-Mirror Mutex + Live Heartbeat
 * - Streams every app result into `foss-ledger.sqlite` (WAL) + immutable `snapshots/YYYY-MM-DD/` + `latest/`
 * - Computes Day T vs Day T-1 Diff (`NEW_DISCLOSURE`, `NEW_DEPENDENCY_COMMIT`, `RESOLVED`, `ESCALATED`, `BUILD_REGRESSED`)
 * - Optionally prunes temporary workspaces immediately (`pruneWorkspaces: true`) for 500+ repo scale.
 */
export async function runDailyCyberOrgScan({
  catalogPath,
  apps = null,
  taskId = 'foss-remediation',
  skillDirs = [],
  dataDir = null,
  dbPath = null,
  ontologyDir = null,
  workRoot = null,
  repoMap = {},
  iqBaseUrl = process.env.SONATYPE_IQ_URL || null,
  orgAgentMdPath = null,
  iqEvalMap = {},
  iqScanExecutor = null,
  iqFetchImpl = undefined,
  maxIqConcurrency = 12,
  iqRestDiscoveryFirst = true,
  iqRestMaxAgeHours = Number(process.env.SONATYPE_IQ_REST_MAX_AGE_HOURS || 72),
  iqRestRequireCommitMatch = process.env.SONATYPE_IQ_REST_REQUIRE_COMMIT_MATCH === 'true',
  enableHyperVStorageOpt = true,
  advisoryMap = {},
  allowLiveAdvisory = false,
  advisoryFetchImpl = undefined,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  pomMap = null,
  m2RepoDir = undefined,
  enforceCooldown = true,
  parentOnlyStrict = false,
  enableNativeReachability = false,
  runtimeTrace = null,
  externalReachabilityByCve = {},
  preferMinorOverVex = false,
  buildTimeoutMs = null,
  allowAutoCodemod = false,
  enableDynamicOodaLoop = false,
  architectCallback = null,
  remediatorCallback = null,
  workspaceOutputRoot = null,
  emitTieredPrPackages = false,
  compressTieredPackages = true,
  removeOriginalAfterCompress = true,
  confluenceMap = {},
  verifyBuild = true,
  baselineProbe = null,
  postBuildProbe = null,
  postRemediationScanFn = null,
  postScanIq = false,
  postScanConcurrency = null,
  appTimeoutMs = 1_800_000,
  maxAppRetries = 2,
  retryBackoffMs = 2000,
  resume = false,
  enableCasCache = process.env.FOSS_ENABLE_CAS_CACHE === 'true',
  maxBisectRounds = undefined,
  maxBisectDurationMs = undefined,
  speculativePrefetch = true,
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
  workflowId = null,
  applyQuickWins = true,
  skipBuildExec = true,
  useWorktree = false,
  mirrorDir = process.env.FOSS_GIT_MIRROR_DIR || null,
  diskCacheDir = process.env.FOSS_DISK_CACHE_DIR || null,
  pruneWorkspaces = false,
  concurrency = 'auto',
  reserveRatio = null,
  baseBranch = 'main',
  snapshotDate = new Date().toISOString().slice(0, 10),
  runId = null,
  shard = null,
  workerId = null,
  distributedWorkStealing = false,
  dynamicLeaseMs = 120_000,
  dynamicPollIntervalMs = 40,
  offline = false,
  showProgress = false,
  heartbeatIntervalMs = 5000,
  onProgress = null,
  progressStream = process.stderr,
  systemProbe = null,
  enableWatchdog = true,
  watchdogOptions = null,
  watchdogSupervisor = null,
  watchdogDiskProbe = null,
  watchdogHealthProbe = null,
  onWatchdogEvent = null,
  rsiOverlayDir = null,
  enableAutonomousRsi = true
}) {
  const driver = getCyberTask(taskId);
  if (!driver) {
    throw new Error(`Unknown cyber task '${taskId}'. Registered tasks: ${listCyberTasks().map((t) => t.id).join(', ')}`);
  }

  const equippedSkills = discoverMarkdownSkills(skillDirs);
  const ledgerPaths = resolveLedgerPaths({ dataDir, dbPath, ontologyDir });
  const resolvedDataDir = ledgerPaths.dataDir;
  const resolvedDbPath = ledgerPaths.dbPath;
  const resolvedOntologyDir = ledgerPaths.ontologyDir;
  const runtimePaths = resolveContextAwarePaths({
    explicitWorkRoot: workRoot || null,
    fallbackWorkRoot: path.join(resolvedDataDir, 'workspaces'),
    persistentDir: resolvedDataDir,
    dbPath: resolvedDbPath,
    env: enableHyperVStorageOpt ? process.env : { ...process.env, FOSS_DISABLE_AUTO_SCRATCH: 'true' }
  });
  const resolvedWorkRoot = runtimePaths.workRoot;
  const resolvedPlaybookDir = path.join(resolvedDataDir, 'playbooks');
  const resolvedRunId = runId || `daily-${snapshotDate}-${Date.now().toString(36)}`;
  const startedAtIso = new Date().toISOString();

  let catalogApps = [];
  const warnings = [];
  if (Array.isArray(apps) && apps.length > 0) {
    catalogApps = apps.map((a, idx) => ({
      rowNumber: idx + 1,
      repoUrl: a.repoUrl || a.git_repo_url,
      applicationId: a.applicationId || a.application_id || a.appName,
      appName: a.appName || a.applicationId || a.application_id,
      branch: a.branch || baseBranch || 'main',
      subpath: a.subpath || null,
      orgUnit: a.orgUnit || a.org_unit || null,
      ownerTeam: a.ownerTeam || a.owner_team || null,
      region: a.region || 'HK',
      legalEntity: a.legalEntity || a.legal_entity || null,
      jurisdictions: a.jurisdictions || null,
      tier: a.tier ?? 2,
      parentBoms: a.parentBoms || []
    }));
  } else if (catalogPath) {
    const parsed = parseOrgRepoCatalogFile(catalogPath);
    catalogApps = parsed.apps;
    warnings.push(...parsed.warnings);
  } else {
    throw new Error('Either catalogPath or apps array is required');
  }

  // Dynamic Work-Stealing Worker Enrollment (NEVER static upfront modulo sharding!)
  // Legacy `--shard i/N` flags are automatically migrated to dynamic pull-based SQLite work-stealing.
  const dynamicWorkerSpec = normalizeDynamicWorkerSpec({
    shard,
    workerId,
    distributedWorkStealing
  });
  if (dynamicWorkerSpec.warning) {
    warnings.push(dynamicWorkerSpec.warning);
  }

  // Build DAG plan keyed uniquely by applicationId (using synthetic repoUrl key `appId::repoUrl` when monorepo shares repoUrl)
  const planEntries = catalogApps.map((a) => ({
    repoUrl: a.applicationId,
    actualRepoUrl: a.repoUrl,
    appName: a.applicationId,
    repoDir: (() => {
      const baseLocal = repoMap[a.applicationId] || repoMap[a.repoUrl] || (fs.existsSync(a.repoUrl) ? a.repoUrl : null);
      return baseLocal && a.subpath ? path.join(baseLocal, a.subpath) : baseLocal;
    })(),
    rows: [],
    appEntry: a
  }));

  const ledger = openCyberLedger(resolvedDataDir, {
    dbPath: resolvedDbPath,
    ontologyDir: resolvedOntologyDir,
    sqliteStrategy: runtimePaths.sqliteStrategy
  });
  let executionPlan;
  let graphSeed;
  let entryById;
  let hasAnyJvm;
  let progress;
  let controller;
  let iqCoordinator;
  const sharedAdvisoryCache = new BoundedLruMap(2000);
  const sharedNexusCache = new BoundedLruMap(2000);
  const sharedExternalCache = new BoundedLruMap(2000);
  const sharedIqCache = new BoundedLruMap(2000);
  const sharedConfluenceCache = new BoundedLruMap(500);
  const sharedParentDiscoveryCache = new BoundedLruMap(500);
  const quarantineRegistry = new SharedQuarantineRegistry();
  const networkCircuitBreaker = new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 1,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000
  });
  let resumedSkippedAppIds = [];

  const resolvedWorkflowId = workflowId || `daily:${snapshotDate}:${driver.id}`;
  const effectiveWakeDir = wakeDir || path.join(resolvedDataDir, 'wake-bus');
  const pendingWakePromises = new Set();
  const dispatchWake = (ev) => {
    const p = emitWakeUpEvent({
      wakeDir: effectiveWakeDir,
      ledger,
      workflowId: resolvedWorkflowId,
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

  try {
    // Durable Workflow start + crashed-worker lease reclamation
    const reclaimedLeases = ledger.durable.reclaimExpiredLeases({ workflowId: resolvedWorkflowId });
    ledger.durable.startWorkflow({
      workflowId: resolvedWorkflowId,
      runId: resolvedRunId,
      snapshotDate,
      taskType: driver.id,
      totalApps: planEntries.length,
      metadata: { resume: Boolean(resume), reclaimedLeases }
    });

    // Crash-Safe `--resume` via SQLite WAL: skip apps already persisted cleanly for (snapshotDate, taskType) in <5ms!
    let activePlanEntries = planEntries;
    if (resume) {
      const alreadyDone = ledger.getCompletedAppIdsForDate({ snapshotDate, taskType: driver.id });
      if (alreadyDone.size > 0) {
        resumedSkippedAppIds = planEntries
          .filter((e) => alreadyDone.has(e.appEntry.applicationId))
          .map((e) => e.appEntry.applicationId);
        activePlanEntries = planEntries.filter((e) => !alreadyDone.has(e.appEntry.applicationId));
      }
    }

    // Pre-resolve N-level local Maven parent chains so multi-level MAVEN_GRANDPARENT_POM DAG edges
    // wire cleanly even when intermediate corporate parents are external to the catalog!
    const preResolvedParentModels = {};
    for (const entry of activePlanEntries) {
      if (entry.repoDir && fs.existsSync(path.join(entry.repoDir, 'pom.xml'))) {
        try {
          const pomXml = fs.readFileSync(path.join(entry.repoDir, 'pom.xml'), 'utf8');
          preResolvedParentModels[entry.repoUrl] = resolveEffectivePomChain(pomXml, {
            repoDir: entry.repoDir,
            pomPath: 'pom.xml',
            pomMap: pomMap || {},
            ...(m2RepoDir ? { m2RepoDir } : {})
          });
        } catch {
          // ignore malformed pom during pre-scan
        }
      }
    }

    // Closed-Loop Graph Opportunity #4: seed DAG & Tier-1/Toxic-Combo priority from persisted SQLite graph BEFORE cloning!
    graphSeed = seedSchedulerFromGraph(ledger, activePlanEntries, { snapshotDate });
    executionPlan = buildPortfolioExecutionPlan(activePlanEntries, {
      repoMap: {},
      effectiveParentModels: preResolvedParentModels,
      maxConcurrency: concurrency,
      verifyBuild,
      reserveRatio,
      systemProbe,
      graphSeed
    });
    entryById = new Map(activePlanEntries.map((e) => [e.repoUrl, e]));
    hasAnyJvm = executionPlan.waves.some((w) =>
      w.repos.some((r) => r.ecosystem === 'java-maven' || r.ecosystem === 'java-gradle')
    );
    const hasAnyLightweight = executionPlan.waves.some((w) =>
      w.repos.some((r) => r.ecosystem !== 'java-maven' && r.ecosystem !== 'java-gradle')
    );

    const runLogDir = path.join(resolvedDataDir, 'runs', resolvedRunId);
    const evidenceBundlesRoot = path.resolve(
      evidenceDir || path.join(resolvedDataDir, 'snapshots', snapshotDate, 'evidence-bundles')
    );
    const latestEvidenceBundlesRoot = path.join(resolvedDataDir, 'latest', 'evidence-bundles');

    progress = createPortfolioProgressTracker({
      runId: resolvedRunId,
      totalApps: activePlanEntries.length,
      outDir: runLogDir,
      enabled: Boolean(showProgress),
      stream: progressStream,
      heartbeatIntervalMs,
      onProgress
    });

    // Zero-Polling Push Notifier & Atomic Completion Sentinel (`run-status.json`, `events.ndjson`, `RUN_COMPLETE.json`)
    const notifier = createRunNotifier({
      runId: resolvedRunId,
      taskType: driver.id,
      totalApps: activePlanEntries.length,
      outDir: runLogDir,
      latestDir: path.join(resolvedDataDir, 'latest'),
      webhookUrl: notifyWebhookUrl,
      notifyFormat,
      notifyEvents,
      fetchImpl: notifyFetchImpl,
      onEvent: onNotifyEvent
    });
    const exportedRepoBundles = new Map();

    controller = new AdaptiveConcurrencyController({
      maxConcurrency: concurrency,
      verifyBuild,
      hasJvmRepos: hasAnyJvm,
      hasLightweightRepos: hasAnyLightweight,
      reserveRatio,
      systemProbe,
      onEvent: (ev) => progress.concurrencyAdjusted(ev)
    });

    progress.start({
      totalCves: 0,
      baseBranch,
      verifyBuild,
      schedulingStrategy: executionPlan.strategy,
      totalWaves: executionPlan.totalWaves,
      dependencyEdges: executionPlan.totalDependencyEdges,
      headroom: executionPlan.headroom,
      maxConcurrency: controller.maxConcurrency
    });
    notifier.notifyStart({ maxConcurrency: controller.maxConcurrency, schedulingStrategy: executionPlan.strategy });

    iqCoordinator = createIqDiscoveryCoordinator({
      maxIqConcurrency,
      quarantineRegistry,
      restDiscoveryFirst: Boolean(iqRestDiscoveryFirst),
      restMaxAgeHours: iqRestMaxAgeHours,
      restRequireCommitMatch: Boolean(iqRestRequireCommitMatch)
    });
    // Non-blocking t=0 portfolio-wide bootstrap: 1 call to /api/v2/applications + 1 call to /reports/components/quarantined
    if (!offline && iqBaseUrl && iqRestDiscoveryFirst && (typeof iqFetchImpl === 'function' || typeof iqScanExecutor !== 'function')) {
      const effectiveIqFetch = iqFetchImpl || globalThis.fetch;
      void iqCoordinator.prefetchApplicationIndex({ iqServerUrl: iqBaseUrl, fetchImpl: effectiveIqFetch }).catch(() => {});
      void iqCoordinator.prefetchQuarantineRegistry({ iqServerUrl: iqBaseUrl, fetchImpl: effectiveIqFetch }).catch(() => {});
    }
    const supportsDecoupledPostScan =
      typeof driver.executeAppCore === 'function' && typeof driver.finalizeAppPostScan === 'function';
    const dailyNexusSignature = [nexusUrl, ...(Array.isArray(nexusUrls) ? nexusUrls : nexusUrls ? [nexusUrls] : [])]
      .filter(Boolean)
      .join(',');
    let casCacheHits = 0;

    const computeDailyAppCasKey = (appEntry, commitShaOrFp) => {
      if (!commitShaOrFp) return null;
      const iqEntry =
        iqEvalMap?.[appEntry.applicationId] ||
        iqEvalMap?.[appEntry.appName] ||
        iqEvalMap?.[appEntry.repoUrl] ||
        null;
      const iqSig = iqEntry
        ? crypto.createHash('sha256').update(JSON.stringify(iqEntry)).digest('hex').slice(0, 16)
        : '';
      return computeAppCasKey({
        repoUrl: `${driver.id}::${appEntry.applicationId}::${appEntry.repoUrl}${appEntry.subpath ? `::${appEntry.subpath}` : ''}`,
        commitSha: `${commitShaOrFp}::iq=${iqSig}::postIq=${Boolean(postScanIq)}::tier=${Boolean(emitTieredPrPackages)}`,
        rows: [],
        applyQuickWins,
        verifyBuild,
        preferMinorOverVex,
        nexusSignature: dailyNexusSignature
      });
    };

    const acquireAppForDaily = async (appEntry, signal = null) => {
      const perAppRepoMap = {
        ...repoMap,
        ...(repoMap[appEntry.applicationId] ? { [appEntry.repoUrl]: repoMap[appEntry.applicationId] } : {})
      };
      const acquired = await acquireRepoAsync(appEntry.repoUrl, {
        workRoot: path.join(resolvedWorkRoot, slugifyRepoUrl(appEntry.applicationId)),
        repoMap: perAppRepoMap,
        runId: resolvedRunId,
        baseBranch: appEntry.branch || baseBranch || 'main',
        useWorktree,
        mirrorDir,
        signal
      });
      const commitSha = await resolveCommitShaAsync(acquired.repoDir);
      return { ...acquired, commitSha };
    };

    let distributedQueue = null;
    if (dynamicWorkerSpec.enabled && activePlanEntries.length > 0) {
      const queueSeedItems = [];
      for (const w of executionPlan.waves || []) {
        for (const node of w.repos || []) {
          const priorityScore =
            (Number(node.criticalPathDepth) || 0) * 10_000 +
            (Number(node.downstreamCount) || 0) * 1_000 +
            (Number(node.graphPriorityScore) || 0) * 10 +
            Math.min(999, Math.round((Number(node.heftRankMs) || 0) / 1000));
          queueSeedItems.push({
            workKey: node.repoUrl,
            priorityScore,
            lane: classifyEntryLane({ planNode: node }),
            dependsOn: (node.upstreamDeps || []).map((u) => u.upstreamRepoUrl).filter(Boolean),
            payload: { appName: node.appName, ecosystem: node.ecosystem }
          });
        }
      }
      ledger.seedDynamicWorkQueue(resolvedWorkflowId, queueSeedItems);
      const effectiveWorkerId = dynamicWorkerSpec.workerId;
      distributedQueue = {
        workflowId: resolvedWorkflowId,
        workerId: effectiveWorkerId,
        leaseMs: dynamicLeaseMs,
        pollIntervalMs: dynamicPollIntervalMs,
        claimNext: ({ preferredLane = null } = {}) =>
          ledger.claimNextDynamicWorkItem(resolvedWorkflowId, {
            workerId: effectiveWorkerId,
            leaseMs: dynamicLeaseMs,
            preferredLane
          }),
        renewLease: (workKey) =>
          ledger.renewDynamicWorkLease(resolvedWorkflowId, workKey, {
            workerId: effectiveWorkerId,
            leaseMs: dynamicLeaseMs
          }),
        complete: (workKey, { status = 'COMPLETED' } = {}) =>
          ledger.completeDynamicWorkItem(resolvedWorkflowId, workKey, {
            workerId: effectiveWorkerId,
            status
          }),
        release: (workKey) =>
          ledger.releaseDynamicWorkItem(resolvedWorkflowId, workKey, {
            workerId: effectiveWorkerId
          }),
        reclaimExpired: () => ledger.reclaimExpiredDynamicWorkLeases(resolvedWorkflowId),
        getStats: () => ledger.getDynamicWorkQueueStats(resolvedWorkflowId)
      };
    }

    const dagExec = await executeDagWithAdaptiveConcurrency({
      executionPlan,
      itemsByRepoUrl: entryById,
      controller,
      verifyBuild,
      progress,
      appTimeoutMs,
      maxAppRetries,
      retryBackoffMs,
      postScanConcurrency,
      distributedQueue,
      watchdogLedger: ledger,
      watchdogWorkflowId: resolvedWorkflowId,
      enableWatchdog,
      watchdogOptions,
      watchdogSupervisor,
      watchdogDiskProbe,
      watchdogDiskProbePath: resolvedWorkRoot,
      watchdogHealthProbe,
      onWatchdogEvent,
      onDeadLetter: ({ job, result, dlqRecord }) => {
        const appEntry = job.appEntry;
        ledger.durable.recordStepCheckpoint({
          workflowId: resolvedWorkflowId,
          applicationId: appEntry.applicationId,
          stepName: 'BUILD_PATCH',
          status: 'DEAD_LETTERED',
          attempt: dlqRecord.attempts,
          failurePattern: dlqRecord.failurePattern,
          lastError: dlqRecord.reason
        });
        ledger.durable.enqueueDeadLetter({
          workflowId: resolvedWorkflowId,
          runId: resolvedRunId,
          snapshotDate,
          taskType: driver.id,
          applicationId: appEntry.applicationId,
          appName: appEntry.appName || appEntry.applicationId,
          gitRepoUrl: appEntry.repoUrl,
          subpath: appEntry.subpath || null,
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
            iqReportUrl: result.iqReportUrl || null
          }
        });
      },
      onAgentWakeEvent: (ev) => {
        const isAppFailure =
          Boolean(ev.applicationId) &&
          /DLQ|FAILURE|RECOVERY/i.test(String(ev.eventType || ''));
        dispatchWake({
          ...ev,
          dedupKey:
            ev.dedupKey ||
            (isAppFailure
              ? `${resolvedWorkflowId}:APP_FAILURE:${ev.applicationId}`
              : `${resolvedWorkflowId}:${ev.eventType}:${ev.applicationId || ev.failurePattern || ''}`),
          actionPrompt:
            ev.actionPrompt ||
            (ev.applicationId
              ? `Inspect DLQ item via \`cli.mjs dlq inspect --id ${ev.applicationId} --db-path ${resolvedDbPath}\` and triage or redrive immediately.`
              : ev.suggestedAction || null)
        });
      },
      speculativeAcquireFn: speculativePrefetch
        ? ({ job }) => acquireAppForDaily(job.appEntry)
        : null,
      workerFn: async ({ job, planNode, waveIndex, upstreamOutcomes, preAcquired, activeWorkers, onEarlyUpstreamOutcome, signal }) => {
        const appEntry = job.appEntry;
        const jobStart = Date.now();
        progress.appStart({
          appName: appEntry.applicationId,
          ecosystem: planNode?.ecosystem || 'unknown',
          waveIndex,
          baseBranch: appEntry.branch || baseBranch,
          cveCount: 0
        });

        let acquired = null;
        let casKey = null;
        let res;
        try {
          // Fast-path `< 5ms` CAS Cache hit check BEFORE cloning/building when local repo path is known!
          if (enableCasCache && job.repoDir && fs.existsSync(job.repoDir)) {
            const localFp = await computeRepoFingerprintAsync(job.repoDir);
            casKey = computeDailyAppCasKey(appEntry, localFp);
            const cachedHit = casKey ? loadCasAppResult(resolvedDataDir, casKey) : null;
            if (cachedHit) {
              casCacheHits += 1;
              progress.appStage({
                appName: appEntry.applicationId,
                stage: 'CAS_CACHE_HIT',
                detail: `Unchanged repo skipped in <5ms (${String(casKey).slice(0, 12)})`
              });
              return {
                ...cachedHit,
                applicationId: appEntry.applicationId,
                appName: appEntry.appName || appEntry.applicationId,
                gitRepoUrl: appEntry.repoUrl,
                casCacheHit: true,
                casKey,
                durationMs: Date.now() - jobStart,
                _casSkipped: true
              };
            }
          }

          acquired = preAcquired || (await acquireAppForDaily(appEntry, signal));
          const targetDir = appEntry.subpath ? path.join(acquired.repoDir, appEntry.subpath) : acquired.repoDir;
          const commitSha = acquired.commitSha || (await resolveCommitShaAsync(acquired.repoDir));

          if (enableCasCache && !casKey) {
            const acquiredFp = commitSha || (await computeRepoFingerprintAsync(targetDir));
            casKey = computeDailyAppCasKey(appEntry, acquiredFp);
            const cachedHit = casKey ? loadCasAppResult(resolvedDataDir, casKey) : null;
            if (cachedHit) {
              casCacheHits += 1;
              progress.appStage({
                appName: appEntry.applicationId,
                stage: 'CAS_CACHE_HIT',
                detail: `Unchanged repo skipped in <5ms (${String(casKey).slice(0, 12)})`
              });
              return {
                ...cachedHit,
                applicationId: appEntry.applicationId,
                appName: appEntry.appName || appEntry.applicationId,
                gitRepoUrl: appEntry.repoUrl,
                casCacheHit: true,
                casKey,
                durationMs: Date.now() - jobStart,
                _casSkipped: true,
                ...(pruneWorkspaces && acquired?.repoDir
                  ? { _cleanupPayload: { repoDir: acquired.repoDir, mirrorPath: acquired.mirrorPath || null } }
                  : {})
              };
            }
          }

          const hasDownstreamDependents = (planNode?.downstreamCount || 0) > 0;
          const localRepoPrefix = `foss-run/${resolvedRunId}`;

          const execPayload = {
            appEntry,
            repoDir: acquired.repoDir,
            workDir: targetDir,
            branch: acquired.branch,
            commitSha,
            iqCoordinator,
            signal,
            progress,
            activeWorkers: Math.max(1, Number(activeWorkers) || 1),
            onEarlyUpstreamOutcome,
            options: {
              iqBaseUrl,
              orgAgentMdPath,
              iqEvalMap,
              iqScanExecutor,
              iqFetchImpl,
              iqRestDiscoveryFirst,
              iqRestMaxAgeHours,
              iqRestRequireCommitMatch,
              advisoryMap,
              allowLiveAdvisory,
              advisoryFetchImpl,
              nexusUrl,
              nexusUrls,
              nexusVersionMap,
              nexusFetchImpl,
              pomMap,
              m2RepoDir,
              enforceCooldown,
              parentOnlyStrict,
              enableNativeReachability,
              runtimeTrace,
              externalReachabilityByCve,
              preferMinorOverVex,
              buildTimeoutMs,
              maxBisectRounds,
              maxBisectDurationMs,
              allowAutoCodemod,
              enableDynamicOodaLoop,
              architectCallback,
              remediatorCallback,
              workspaceOutputRoot,
              emitTieredPrPackages,
              compressTieredPackages,
              removeOriginalAfterCompress,
              confluenceMap,
              sharedAdvisoryCache,
              sharedNexusCache,
              sharedExternalCache,
              sharedIqCache,
              sharedConfluenceCache,
              sharedParentDiscoveryCache,
              quarantineRegistry,
              networkCircuitBreaker,
              verifyBuild,
              baselineProbe,
              postBuildProbe,
              postRemediationScanFn,
              postScanIq,
              applyQuickWins,
              skipBuildExec,
              upstreamOutcomes,
              waveIndex,
              hasDownstreamDependents,
              localRepoPrefix,
              snapshotDate,
              offline,
              diskCacheDir,
              playbookDir: resolvedPlaybookDir,
              ledger
            }
          };

          res = supportsDecoupledPostScan
            ? await driver.executeAppCore(execPayload)
            : await driver.executeApp(execPayload);
          if (casKey) {
            res._casKey = casKey;
            if (res._postScanContext) res._postScanContext._casKey = casKey;
          }
          if (pruneWorkspaces && acquired?.repoDir) {
            res._cleanupPayload = { repoDir: acquired.repoDir, mirrorPath: acquired.mirrorPath || null };
          }
        } catch (err) {
          const cls = classifyFailureKind({ status: 'FAILED', error: err.message, timedOut: Boolean(err?.timedOut) });
          res = {
            applicationId: appEntry.applicationId,
            appName: appEntry.appName || appEntry.applicationId,
            gitRepoUrl: appEntry.repoUrl,
            subpath: appEntry.subpath || null,
            orgUnit: appEntry.orgUnit || null,
            ownerTeam: appEntry.ownerTeam || null,
            status: cls.category === 'INFRA_PRESSURE' ? 'INFRA_ERROR_RETRYABLE' : 'FAILED',
            buildStatus: cls.category === 'INFRA_PRESSURE' ? 'INFRA_ERROR_RETRYABLE' : 'BUILD_FAILED',
            buildVerified: false,
            failureCategory: cls.category,
            error: err.message,
            durationMs: Date.now() - jobStart,
            findings: [],
            cves: [],
            ...(pruneWorkspaces && acquired?.repoDir
              ? { _cleanupPayload: { repoDir: acquired.repoDir, mirrorPath: acquired.mirrorPath || null } }
              : {})
          };
        }
        return res;
      },
      postScanFn: supportsDecoupledPostScan
        ? async ({ postScanContext }) => {
            const finalizedRes = await driver.finalizeAppPostScan(postScanContext);
            if (postScanContext?._casKey) finalizedRes._casKey = postScanContext._casKey;
            return finalizedRes;
          }
        : null,
      compactResultFn: slimAppResultForPortfolio,
      persistFn: async ({ job, result }) => {
        const cleanupInfo = result._cleanupPayload || null;
        const casKeyForSave = result._casKey || null;
        const wasCasSkipped = Boolean(result._casSkipped);
        delete result._postScanContext;
        delete result._cleanupPayload;
        delete result._casKey;
        delete result._casSkipped;
        const appEntry = job.appEntry;

        if (enableCasCache && !wasCasSkipped && casKeyForSave && result?.status === 'COMPLETED' && !result.deadLettered) {
          saveCasAppResult(resolvedDataDir, casKeyForSave, result);
        }

        // Export permanent per-Git-repo evidence package bundle BEFORE workspace pruning runs!
        const sourceWorkDir = result.repoDir || cleanupInfo?.repoDir || null;
        const bundleEntry =
          !wasCasSkipped && sourceWorkDir && fs.existsSync(sourceWorkDir)
            ? await exportRepoEvidencePackage({
                gitRepoUrl: appEntry.repoUrl,
                applicationId: appEntry.applicationId,
                appName: appEntry.appName || appEntry.applicationId,
                subpath: appEntry.subpath || null,
                workDir: sourceWorkDir,
                repoDir: cleanupInfo?.repoDir || sourceWorkDir,
                appResult: result,
                evidenceRootDir: evidenceBundlesRoot,
                latestEvidenceRootDir: latestEvidenceBundlesRoot,
                snapshotDate,
                runId: resolvedRunId,
                taskType: driver.id
              })
            : null;
        if (bundleEntry) {
          exportedRepoBundles.set(bundleEntry.repoSlug, bundleEntry);
          ledger.upsertRepoEvidenceBundle({
            snapshotDate,
            taskType: driver.id,
            bundle: bundleEntry
          });
        }

        // Stream directly into SQLite WAL ledger (idempotent UPSERT with full structured report data!)
        ledger.upsertAppResult({
          runId: resolvedRunId,
          snapshotDate,
          taskType: driver.id,
          app: {
            ...result,
            ...(appEntry.valueStream ? { valueStream: appEntry.valueStream } : {})
          }
        });
        ledger.durable.recordStepCheckpoint({
          workflowId: resolvedWorkflowId,
          applicationId: appEntry.applicationId,
          stepName: 'PERSIST',
          status: result.deadLettered ? 'DEAD_LETTERED' : 'COMPLETED',
          attempt: (result.retryAttempts || 0) + 1,
          failurePattern: result.failurePattern && result.failurePattern !== 'HEALTHY' ? result.failurePattern : null,
          lastError: result.error || null,
          output: {
            buildStatus: result.buildStatus || null,
            buildVerified: Boolean(result.buildVerified),
            evidenceBundleDir: result.evidenceBundleDir || null
          }
        });
        if (
          !result.deadLettered &&
          result.status === 'COMPLETED' &&
          result.buildStatus !== 'BUILD_FAILED' &&
          result.buildStatus !== 'BUILD_BLOCKED_QUARANTINE'
        ) {
          // If this app was previously in DLQ (e.g., redrive succeeded), auto-resolve its DLQ entry!
          const existingDlq = ledger.durable.inspectDeadLetter(appEntry.applicationId);
          if (existingDlq && (existingDlq.status === 'PENDING_TRIAGE' || existingDlq.status === 'REDRIVING')) {
            ledger.durable.resolveDeadLetter(existingDlq.dlqId, {
              note: `Auto-resolved on clean completion in run ${resolvedRunId}`
            });
          }
        }
        const findings = result.findings || result.cves || [];
        progress.appDone({
          appName: appEntry.applicationId,
          status: result.status || 'COMPLETED',
          clearedCount: findings.filter((f) => f.cleared).length,
          totalCves: findings.length,
          buildStatus: result.buildStatus,
          buildVerified: Boolean(result.buildVerified),
          durationMs: result.durationMs ?? 0,
          error: result.error || null
        });
        notifier.notifyAppResult({
          appName: appEntry.applicationId,
          status: result.status || 'COMPLETED',
          buildStatus: result.buildStatus,
          buildVerified: Boolean(result.buildVerified),
          clearedCount: findings.filter((f) => f.cleared).length,
          totalCves: findings.length,
          error: result.error || null
        });
      },
      cleanupFn: pruneWorkspaces
        ? async ({ repoDir, mirrorPath }) => cleanupWorkspaceAsync(repoDir, { mirrorPath: mirrorPath || null })
        : null
    });

    const finalized = ledger.finalizeDailySnapshot({
      runId: resolvedRunId,
      snapshotDate,
      taskType: driver.id,
      startedAt: startedAtIso,
      schedulerMode: dagExec.schedulingMode,
      catalogTotalApps: planEntries.length,
      casSkippedApps: resumedSkippedAppIds.length + casCacheHits,
      wallClockDurationMs: Math.max(0, Date.now() - Date.parse(startedAtIso)),
      peakConcurrency: controller?.maxConcurrency || 1
    });

    // Persist shared Maven Parent POM cohort leverage metrics to SQLite before Dashboard export
    try {
      const cohortAgg = new Map();
      for (const appRes of dagExec.results || []) {
        const pInfo = appRes?.bomSummary?.parent;
        if (!pInfo?.packageKey) continue;
        const pRel = appRes.bomSummary?.parentReleaseContext || null;
        const cKey = `${pInfo.packageKey}@${pInfo.version || 'unknown'}`;
        if (!cohortAgg.has(cKey)) {
          cohortAgg.set(cKey, {
            parentKey: pInfo.packageKey,
            installedVersion: pInfo.version || 'unknown',
            recommendedVersion: pRel?.targetVersion || null,
            availability: pRel?.availability || (appRes.bomSummary?.lockedParents?.length ? 'PLATFORM_ESCALATION' : 'MONITORED'),
            scmRepoUrl: appRes.bomSummary?.scmRepoUrl || null,
            affectedRepos: new Set(),
            subsumedCvesCount: 0,
            criticalHighCleared: 0,
            staleOverridesCleaned: 0
          });
        }
        const entry = cohortAgg.get(cKey);
        entry.affectedRepos.add(appRes.appName || appRes.applicationId || appRes.repoUrl || 'app');
        if (pRel?.targetVersion && !entry.recommendedVersion) entry.recommendedVersion = pRel.targetVersion;
        if (pRel?.availability && entry.availability === 'MONITORED') entry.availability = pRel.availability;
        entry.subsumedCvesCount += (appRes.bomSummary?.subsumedCves || []).length;
        entry.staleOverridesCleaned += (pRel?.cleanedStaleOverrides || []).length;
        for (const f of appRes.findings || appRes.cves || []) {
          const sev = String(f.severity || '').toUpperCase();
          if (f.cleared && (sev === 'CRITICAL' || sev === 'HIGH')) entry.criticalHighCleared += 1;
        }
      }
      if (cohortAgg.size > 0 && typeof ledger.recordParentBomCohorts === 'function') {
        ledger.recordParentBomCohorts({
          runId: resolvedRunId,
          snapshotDate,
          cohorts: Array.from(cohortAgg.values()).map((c) => {
            const repos = Array.from(c.affectedRepos).sort();
            return {
              parentKey: c.parentKey,
              installedVersion: c.installedVersion,
              recommendedVersion: c.recommendedVersion,
              availability: c.availability,
              scmRepoUrl: c.scmRepoUrl,
              affectedReposCount: repos.length,
              affectedRepos: repos,
              subsumedCvesCount: c.subsumedCvesCount,
              criticalHighCleared: c.criticalHighCleared,
              staleOverridesCleaned: c.staleOverridesCleaned,
              leverageMultiplier: Math.max(1, repos.length)
            };
          })
        });
      }
    } catch {
      // Non-fatal
    }

    progress.finish({
      clearedTotal: finalized.snapshotDoc.summary.clearedFindings,
      totalCves: finalized.snapshotDoc.summary.totalFindings,
      executiveSummaryPath: finalized.paths.dailyDiffMdPath
    });

    const perRepoEvidenceBundles = Array.from(exportedRepoBundles.values());
    const dlqStats = ledger.durable.getDeadLetterStats({ taskType: driver.id });
    const completedCleanCount = (dagExec.results || []).filter((a) => !a.deadLettered).length + resumedSkippedAppIds.length;
    ledger.durable.completeWorkflow({
      workflowId: resolvedWorkflowId,
      status: 'COMPLETED',
      completedApps: completedCleanCount,
      deadLetteredApps: dagExec.deadLetterCount || 0,
      metadata: {
        retryStrategySummary: dagExec.retryStrategySummary || null,
        dlqPending: dlqStats.pendingTriage
      }
    });

    // Auto-export self-contained offline Executive Dashboard HTML + EXECUTIVE_CVE_BREAKDOWN.xlsx alongside snapshot & latest/
    let executiveDashboardPath = null;
    let latestExecutiveDashboardPath = null;
    let executiveExcelPath = null;
    let latestExecutiveExcelPath = null;
    try {
      const dashData = await buildExecutiveDashboardData(resolvedDbPath, {
        snapshotDate,
        taskType: driver.id
      });
      const snapDir = path.dirname(finalized.paths.snapshotPath || path.join(resolvedDataDir, 'snapshots', snapshotDate, 'snapshot.json'));
      executiveDashboardPath = path.join(snapDir, 'EXECUTIVE_DASHBOARD.html');
      latestExecutiveDashboardPath = path.join(resolvedDataDir, 'latest', 'EXECUTIVE_DASHBOARD.html');
      exportExecutiveDashboardHtml(executiveDashboardPath, dashData);
      fs.mkdirSync(path.dirname(latestExecutiveDashboardPath), { recursive: true });
      fs.copyFileSync(executiveDashboardPath, latestExecutiveDashboardPath);

      const excelMetrics = {
        runId: resolvedRunId,
        timestamp: new Date().toISOString(),
        totalApps: (dagExec.results || []).length,
        succeededApps: completedCleanCount,
        failedApps: Math.max(0, (dagExec.results || []).length - completedCleanCount),
        totalCves: finalized.snapshotDoc.summary.totalFindings,
        clearedTotal: finalized.snapshotDoc.summary.clearedFindings,
        remainingTotal: finalized.snapshotDoc.summary.openFindings,
        clearanceRatePct:
          finalized.snapshotDoc.summary.totalFindings > 0
            ? Math.round((finalized.snapshotDoc.summary.clearedFindings / finalized.snapshotDoc.summary.totalFindings) * 100)
            : 100,
        apps: (dagExec.results || []).map((a) => ({
          ...a,
          cves: a.cves || a.findings || []
        }))
      };
      executiveExcelPath = path.join(snapDir, 'EXECUTIVE_CVE_BREAKDOWN.xlsx');
      latestExecutiveExcelPath = path.join(resolvedDataDir, 'latest', 'EXECUTIVE_CVE_BREAKDOWN.xlsx');
      exportExecutivePortfolioExcel(executiveExcelPath, excelMetrics);
      fs.mkdirSync(path.dirname(latestExecutiveExcelPath), { recursive: true });
      fs.copyFileSync(executiveExcelPath, latestExecutiveExcelPath);
    } catch {
      // non-fatal
    }

    const fullPaths = {
      ...finalized.paths,
      executiveDashboardPath,
      latestExecutiveDashboardPath,
      executiveExcelPath,
      latestExecutiveExcelPath,
      evidenceBundlesDir: evidenceBundlesRoot,
      latestEvidenceBundlesDir: latestEvidenceBundlesRoot,
      runStatusPath: notifier.paths.statusJsonPath,
      eventsNdjsonPath: notifier.paths.eventsNdjsonPath,
      completionSentinelPath: notifier.paths.completionSentinelPath,
      wakeBusDir: effectiveWakeDir
    };
    await notifier.notifyComplete({
      status: 'COMPLETED',
      summary: finalized.snapshotDoc.summary,
      paths: fullPaths,
      perRepoEvidenceBundles
    });

    // Emit RUN_COMPLETE automatic wake-up event for OpenCode v1.19.x sessions (0 idle wait!)
    dispatchWake({
      eventType: 'RUN_COMPLETE',
      priority: (dagExec.deadLetterCount || 0) > 0 ? 'HIGH' : 'NORMAL',
      dedupKey: `${resolvedWorkflowId}:RUN_COMPLETE:${resolvedRunId}`,
      summary: `Daily scan ${resolvedRunId} finished: ${completedCleanCount}/${planEntries.length} apps completed, ${finalized.snapshotDoc.summary.clearedFindings}/${finalized.snapshotDoc.summary.totalFindings} CVEs cleared, ${dagExec.deadLetterCount || 0} DLQ item(s).`,
      suggestedAction:
        (dagExec.deadLetterCount || 0) > 0
          ? `Run \`cli.mjs dlq list --db-path ${resolvedDbPath}\` and \`cli.mjs query app-breakdown --db-path ${resolvedDbPath} --format markdown\`.`
          : `Run \`cli.mjs query app-breakdown --db-path ${resolvedDbPath} --format markdown\` to review results.`,
      evidencePaths: [fullPaths.dailyDiffMdPath, fullPaths.evidenceBundlesDir].filter(Boolean)
    });
    await flushCoalescedHttpWakes({ wakeDir: effectiveWakeDir });
    await Promise.allSettled(pendingWakePromises);

    // Zero-HITL Autonomous Post-Session RSI Cycle (Level-2 Sleep Consolidation + Level-3 Bounded Auto-Promotion & Rollback)
    let memoryConsolidation = null;
    let rsiEvolution = null;
    const resolvedAutoRsiOverlayDir =
      rsiOverlayDir || process.env.FOSS_RSI_OVERLAY_DIR || path.join(resolvedDataDir, 'rsi-overlays');
    try {
      if (enableAutonomousRsi) {
        const rsiRes = await runAutonomousRsiCycle({
          ledger,
          overlayDir: resolvedAutoRsiOverlayDir,
          maxEpisodes: 200
        });
        memoryConsolidation = rsiRes.consolidation;
        rsiEvolution = rsiRes.evolution;
      } else {
        memoryConsolidation = await runSleepConsolidation(ledger, { maxEpisodes: 200 });
      }
    } catch {
      memoryConsolidation = null;
      rsiEvolution = null;
    }

    return {
      runId: resolvedRunId,
      workflowId: resolvedWorkflowId,
      snapshotDate,
      prevSnapshotDate: finalized.prevSnapshotDate,
      taskId: driver.id,
      memoryConsolidation,
      rsiEvolution,
      equippedSkills: equippedSkills.map((s) => ({
        name: s.name,
        cyberTask: s.cyberTask,
        pureMarkdown: s.pureMarkdown
      })),
      warnings,
      resumedSkippedCount: resumedSkippedAppIds.length,
      resumedSkippedAppIds,
      casCacheHits,
      perRepoEvidenceBundles,
      notifierStats: notifier.getStats(),
      deadLetterCount: dagExec.deadLetterCount || 0,
      deadLetters: dagExec.deadLetters || [],
      dlqStats,
      retryStrategySummary: dagExec.retryStrategySummary || null,
      watchdogSummary: dagExec.watchdogSummary || null,
      pipelineTelemetry: {
        schedulingMode: dagExec.schedulingMode,
        workStealingMode: dagExec.workStealingMode || 'MULTI_LANE_WORK_STEALING',
        workStealingSummary: dagExec.workStealingSummary || null,
        distributedWorkStealingSummary: dagExec.distributedWorkStealingSummary || null,
        runtimeDagEdgesDiscovered: dagExec.runtimeDagEdgesDiscovered || 0,
        splitPhasePreWarmedCount: dagExec.splitPhasePreWarmedCount || 0,
        cohortGateSummary: dagExec.cohortGateSummary || null,
        elasticLaneAdjustments: dagExec.elasticLaneAdjustments || 0,
        pipelineMode: dagExec.pipelineMode,
        casCacheHits,
        resumedSkippedCount: resumedSkippedAppIds.length,
        barrierStallsAvoided: dagExec.barrierStallsAvoided || 0,
        speculativePrefetchedCount: dagExec.speculativePrefetchedCount || 0,
        postScanOverlaps: dagExec.postScanOverlaps || 0,
        peakPostScans: dagExec.peakPostScans || 0,
        deferredRetriesAttempted: dagExec.deferredRetriesAttempted || 0,
        deferredRetriesRecovered: dagExec.deferredRetriesRecovered || 0,
        appTimeouts: dagExec.appTimeouts || 0,
        deadLetterCount: dagExec.deadLetterCount || 0,
        cleanupPoolStats: dagExec.cleanupPoolStats || null,
        runtimeStorage: {
          workRootRelocated: runtimePaths.autoRelocatedWorkRoot,
          workRootClass: runtimePaths.workRootStorage?.storageClass || null,
          dataDirClass: runtimePaths.persistentStorage?.storageClass || null,
          sqliteStrategy: runtimePaths.sqliteStrategy
        },
        quarantineRegistry: quarantineRegistry.getSummary(),
        concurrencyControl: controller.getSummary()
      },
      iqConcurrencyStats: iqCoordinator.getStats(),
      runLogPath: progress.logPath,
      summary: finalized.snapshotDoc.summary,
      diffSummary: finalized.diffReport.summary,
      paths: fullPaths,
      apps: dagExec.results
    };
  } finally {
    progress.stop();
    ledger.close();
  }
}

/**
 * Redrives pending Dead Letter Queue (DLQ) applications selectively without re-running healthy apps.
 * Marks selected items `REDRIVING`, executes them via `runDailyCyberOrgScan()`, and auto-resolves
 * every item that succeeds cleanly!
 */
export async function redriveDeadLetters({
  dataDir = null,
  dbPath = null,
  ontologyDir = null,
  taskId = 'foss-remediation',
  dlqIds = null,
  failurePattern = null,
  catalogPath = null,
  ...runOptions
} = {}) {
  const ledger = openCyberLedger(dataDir, { dbPath, ontologyDir });
  let targets = [];
  try {
    const pending = ledger.durable.listDeadLetters({
      status: 'PENDING_TRIAGE',
      taskType: taskId,
      failurePattern: failurePattern || null
    });
    const filterSet = Array.isArray(dlqIds) && dlqIds.length > 0
      ? new Set(dlqIds.map((x) => String(x).toLowerCase()))
      : null;
    targets = filterSet
      ? pending.filter((r) => filterSet.has(r.dlqId.toLowerCase()) || filterSet.has(r.applicationId.toLowerCase()))
      : pending;

    for (const item of targets) {
      ledger.durable.markDeadLetterRedriving(item.dlqId);
    }
  } finally {
    ledger.close();
  }

  if (targets.length === 0) {
    return { redrivenCount: 0, resolvedCount: 0, stillDeadLetteredCount: 0, targets: [] };
  }

  // Enrich with catalog metadata if catalogPath is provided
  let catalogById = new Map();
  if (catalogPath && fs.existsSync(catalogPath)) {
    const parsed = parseOrgRepoCatalogFile(catalogPath);
    catalogById = new Map(parsed.apps.map((a) => [a.applicationId.toLowerCase(), a]));
  }

  const appsToRun = targets.map((t) => {
    const fromCat = catalogById.get(t.applicationId.toLowerCase()) || {};
    return {
      ...fromCat,
      applicationId: t.applicationId,
      appName: t.appName || fromCat.appName || t.applicationId,
      repoUrl: t.gitRepoUrl || fromCat.repoUrl,
      subpath: t.subpath || fromCat.subpath || null
    };
  });

  const runRes = await runDailyCyberOrgScan({
    ...runOptions,
    apps: appsToRun,
    taskId,
    dataDir,
    dbPath,
    ontologyDir,
    resume: false
  });

  const resolvedApps = (runRes.apps || []).filter((a) => !a.deadLettered && a.status === 'COMPLETED').map((a) => a.applicationId);
  const stillDlqApps = (runRes.apps || []).filter((a) => a.deadLettered).map((a) => a.applicationId);

  return {
    redrivenCount: targets.length,
    resolvedCount: resolvedApps.length,
    stillDeadLetteredCount: stillDlqApps.length,
    resolvedApps,
    stillDlqApps,
    runResult: runRes
  };
}
