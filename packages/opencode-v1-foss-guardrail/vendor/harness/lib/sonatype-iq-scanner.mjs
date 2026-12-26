import fs from 'node:fs';
import path from 'node:path';
import { createAsyncSemaphore, createKeyedMutex, spawnAsync } from './exec-async.mjs';
import { withSingleFlight } from './perf-cache.mjs';
import {
  adaptCircuitBreaker,
  fetchWithResilience,
  mapWithConcurrency,
  OriginCircuitBreaker,
  spawnAsyncWithRetry
} from './resilience.mjs';
import { getStateDir } from './state-machine.mjs';
import {
  computeMinFixVersions,
  extractIqAdvisoryFromIssue,
  extractIqRemediationVersions,
  extractSecurityIssuesFromComponent,
  extractVersionsFromAdvisoryText,
  fetchSonatypeIqReport,
  normalizeIqReportComponents,
  parseSonatypeIqRef,
  queryIqComponentRemediation
} from './sonatype-iq.mjs';

export { queryIqComponentRemediation };

function buildIqAuthHeaders(env = process.env) {
  const headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
  if (env.SONATYPE_IQ_USER && env.SONATYPE_IQ_PASSWORD) {
    headers.Authorization = `Basic ${Buffer.from(`${env.SONATYPE_IQ_USER}:${env.SONATYPE_IQ_PASSWORD}`).toString('base64')}`;
  } else if (env.SONATYPE_IQ_TOKEN) {
    headers.Authorization = `${env.SONATYPE_IQ_AUTH_SCHEME || 'Bearer'} ${env.SONATYPE_IQ_TOKEN}`;
  }
  return headers;
}

/**
 * Language-adapted build-time Sonatype IQ scan strategy matrix.
 * Adapts invocation to Java Maven (clm-maven-plugin / nexus-iq-cli), Java Gradle,
 * Node/React, Python, Go, Rust, .NET, Ruby, PHP, or any custom declarative ecosystem.
 */
export function buildLanguageIqScanPlan({
  repoDir,
  ecosystem,
  applicationId,
  iqServerUrl,
  stage = 'build',
  resultFile = null,
  env = process.env
}) {
  const outResult = resultFile || path.join(getStateDir(repoDir), 'iq-eval-result.json');
  const iqCliBin = env.NEXUS_IQ_CLI || (process.platform === 'win32' ? 'nexus-iq-cli.exe' : 'nexus-iq-cli');
  const iqCliJar = env.NEXUS_IQ_CLI_JAR || null;
  const authArgs = [];
  if (env.SONATYPE_IQ_USER && env.SONATYPE_IQ_PASSWORD) {
    authArgs.push('-a', `${env.SONATYPE_IQ_USER}:${env.SONATYPE_IQ_PASSWORD}`);
  } else if (env.SONATYPE_IQ_TOKEN) {
    authArgs.push('-a', env.SONATYPE_IQ_TOKEN);
  }

  const buildCliCmd = (targets) => {
    const cliArgs = [
      '-i',
      applicationId,
      '-s',
      iqServerUrl,
      '-t',
      stage,
      '-r',
      outResult,
      ...authArgs,
      ...targets
    ];
    if (iqCliJar) {
      return { command: 'java', args: ['-jar', iqCliJar, ...cliArgs], tool: 'nexus-iq-cli-jar' };
    }
    return { command: iqCliBin, args: cliArgs, tool: 'nexus-iq-cli' };
  };

  if (ecosystem === 'java-maven') {
    const isWin = process.platform === 'win32';
    const wrapper = path.join(repoDir, isWin ? 'mvnw.cmd' : 'mvnw');
    const mvnExe = fs.existsSync(wrapper) ? wrapper : isWin ? 'mvn.cmd' : 'mvn';
    const mvnArgs = [
      '-B',
      '-ntp',
      '-nsu',
      '-Daether.syncContext.named.factory=file-lock',
      '-Daether.connector.basic.threads=16',
      '-Daether.connector.connectTimeout=15000',
      '-Daether.transport.http.requestTimeout=45000',
      '-Daether.connector.http.requestTimeout=45000',
      '-Daether.transport.http.retryHandler.count=1',
      'com.sonatype.clm:clm-maven-plugin:evaluate',
      `-Dclm.serverUrl=${iqServerUrl}`,
      `-Dclm.applicationId=${applicationId}`,
      `-Dclm.stage=${stage}`,
      `-Dclm.resultFile=${outResult}`
    ];
    if (env.SONATYPE_IQ_USER && env.SONATYPE_IQ_PASSWORD) {
      mvnArgs.push(`-Dclm.username=${env.SONATYPE_IQ_USER}`, `-Dclm.password=${env.SONATYPE_IQ_PASSWORD}`);
    }
    const targetDir = fs.existsSync(path.join(repoDir, 'target')) ? ['target'] : ['pom.xml'];
    return {
      ecosystem,
      primary: { command: mvnExe, args: mvnArgs, tool: 'clm-maven-plugin', isWinCmd: isWin && mvnExe.toLowerCase().endsWith('.cmd') },
      fallback: buildCliCmd(targetDir),
      resultFile: outResult,
      scanTargets: targetDir
    };
  }

  if (ecosystem === 'java-gradle') {
    const targets = fs.existsSync(path.join(repoDir, 'build', 'libs')) ? ['build/libs'] : ['.'];
    return { ecosystem, primary: buildCliCmd(targets), fallback: null, resultFile: outResult, scanTargets: targets };
  }

  if (ecosystem === 'node-npm') {
    const targets = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'package.json'].filter((f) =>
      fs.existsSync(path.join(repoDir, f))
    );
    const chosen = targets.length > 0 ? [targets[0]] : ['.'];
    return { ecosystem, primary: buildCliCmd(chosen), fallback: null, resultFile: outResult, scanTargets: chosen };
  }

  if (ecosystem === 'python-pip') {
    const targets = ['poetry.lock', 'requirements.txt', 'pyproject.toml'].filter((f) =>
      fs.existsSync(path.join(repoDir, f))
    );
    const chosen = targets.length > 0 ? targets : ['.'];
    return { ecosystem, primary: buildCliCmd(chosen), fallback: null, resultFile: outResult, scanTargets: chosen };
  }

  const targetByEco = {
    'go-mod': ['go.sum', 'go.mod'],
    'rust-cargo': ['Cargo.lock', 'Cargo.toml'],
    'dotnet-nuget': ['packages.lock.json', 'obj/project.assets.json', '.'],
    'ruby-bundler': ['Gemfile.lock', 'Gemfile'],
    'php-composer': ['composer.lock', 'composer.json']
  };
  const candidates = targetByEco[ecosystem] || ['.'];
  const existing = candidates.filter((t) => t === '.' || fs.existsSync(path.join(repoDir, t)));
  const chosen = existing.length > 0 ? [existing[0]] : ['.'];
  return { ecosystem, primary: buildCliCmd(chosen), fallback: null, resultFile: outResult, scanTargets: chosen };
}

/**
 * Fetches all quarantined components across Nexus Firewall in ONE REST call
 * (`GET /api/v2/reports/components/quarantined`) to hydrate `SharedQuarantineRegistry` at t=0.
 */
export async function fetchIqQuarantinedComponentsReport({
  iqServerUrl,
  fetchImpl = globalThis.fetch,
  timeoutMs = Number(process.env.SONATYPE_IQ_TIMEOUT_MS || 10000),
  signal = null,
  unreachableOrigins = null,
  env = process.env
} = {}) {
  if (!iqServerUrl || typeof fetchImpl !== 'function') return { loaded: false, data: null };
  const cleanBase = String(iqServerUrl).trim().replace(/\/+$/, '');
  const breaker = adaptCircuitBreaker(unreachableOrigins);
  let origin = cleanBase;
  try {
    origin = new URL(cleanBase).origin;
  } catch {
    // keep raw
  }
  if (breaker && !breaker.canAttempt(origin, { reserveProbe: false }).allowed) {
    return { loaded: false, data: null };
  }
  try {
    const resp = await fetchWithResilience(
      `${cleanBase}/api/v2/reports/components/quarantined`,
      { method: 'GET', headers: buildIqAuthHeaders(env) },
      { fetchImpl, timeoutMs, totalBudgetMs: timeoutMs, maxAttempts: 2, baseDelayMs: 200, maxDelayMs: 1000, circuitBreaker: breaker, signal }
    );
    if (!resp.ok) return { loaded: false, status: resp.status, data: null };
    const data = JSON.parse(await resp.text());
    return { loaded: true, data };
  } catch (err) {
    return { loaded: false, error: err.message, data: null };
  }
}

/**
 * Resolves the canonical Sonatype IQ report URL from explicit URL, evaluation JSON fields
 * (`reportHtmlUrl`, `reportUrl`, `reportDataUrl`), or derived UI link from `iqServerUrl` + `applicationId` + `reportId`.
 * Handles relative paths cleanly against `iqServerUrl`. Never hardcodes any host.
 */
export function resolveSonatypeIqReportUrl({
  reportUrl = null,
  reportData = null,
  iqServerUrl = null,
  applicationId = null,
  reportId = null
} = {}) {
  const cleanBase = iqServerUrl ? String(iqServerUrl).trim().replace(/\/+$/, '') : null;
  const raw =
    reportUrl ||
    reportData?.reportHtmlUrl ||
    reportData?.reportUrl ||
    reportData?.reportDataUrl ||
    null;
  if (raw) {
    const trimmed = String(raw).trim();
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    if (cleanBase && trimmed.startsWith('/')) return `${cleanBase}${trimmed}`;
    if (cleanBase && /^(?:ui\/|assets\/|api\/)/i.test(trimmed)) return `${cleanBase}/${trimmed}`;
    return trimmed;
  }
  if (cleanBase && applicationId) {
    const repSegment = reportId ? encodeURIComponent(String(reportId)) : 'latest';
    return `${cleanBase}/ui/links/application/${encodeURIComponent(String(applicationId))}/report/${repSegment}`;
  }
  return null;
}

/**
 * Extracts ALL discovered CVEs, internal Sonatype IQ remediation versions, & policy violations
 * from a Sonatype IQ evaluation report (raw + policy JSON) without requiring any CVE IDs in input!
 */
export function extractAllCvesFromIqReport(reportData, { repoUrl, applicationId, appName, reportUrl = null } = {}) {
  if (!reportData || typeof reportData !== 'object') return [];
  const root = reportData.reportData && typeof reportData.reportData === 'object' ? reportData.reportData : reportData;
  const findings = [];
  const seen = new Set();

  const components = normalizeIqReportComponents(root);
  const policyActionByPkg = new Map();

  for (const alert of root.policyData?.policyAlerts || reportData.policyData?.policyAlerts || []) {
    const action = alert.policyAction || alert.action || null;
    for (const fact of alert.componentFacts || []) {
      const id = fact.componentIdentifier?.coordinates;
      const pkgKey = id?.groupId && id?.artifactId ? `${id.groupId}:${id.artifactId}` : id?.name || fact.packageUrl || null;
      if (pkgKey && action) {
        policyActionByPkg.set(pkgKey.toLowerCase(), {
          policyName: alert.policyName || 'IQ Policy',
          threatLevel: alert.threatLevel ?? null,
          action
        });
      }
    }
  }

  for (const comp of components) {
    const coords = comp.componentIdentifier?.coordinates || {};
    const format = String(comp.componentIdentifier?.format || '').toLowerCase();
    const rawPurl = comp.packageUrl || null;
    let packageKey =
      coords.groupId && coords.artifactId
        ? `${coords.groupId}:${coords.artifactId}`
        : coords.packageId || coords.name || null;
    if (!packageKey && typeof rawPurl === 'string') {
      const pm = rawPurl.match(/^pkg:[^/]+\/([^@?#]+)/);
      if (pm) {
        packageKey = format === 'maven' || rawPurl.startsWith('pkg:maven/') ? pm[1].replace('/', ':') : pm[1];
      }
    }
    let installedVersion = coords.version || null;
    if (!installedVersion && typeof rawPurl === 'string' && rawPurl.includes('@')) {
      installedVersion = rawPurl.split('@')[1].split(/[?#]/)[0].trim() || null;
    }
    const purl = rawPurl || (packageKey && installedVersion ? `pkg:${format || 'generic'}/${packageKey}@${installedVersion}` : null);
    const secIssues = extractSecurityIssuesFromComponent(comp);
    const allCompViolations = [
      ...(Array.isArray(comp.policyViolations) ? comp.policyViolations : []),
      ...(Array.isArray(comp.violations) ? comp.violations : []),
      ...(Array.isArray(comp.policyData?.policyViolations) ? comp.policyData.policyViolations : [])
    ];

    for (const issue of secIssues) {
      const iqRem = extractIqRemediationVersions(comp, issue, {
        installedVersion,
        violations: allCompViolations
      });
      const idCandidates = [issue.cve, issue.cveId, issue.reference, issue.id]
        .filter(Boolean)
        .map((x) => String(x).trim().toUpperCase());
      const cveId = idCandidates.find((id) => /^CVE-\d{4}-\d+/.test(id)) || idCandidates[0] || '';
      if (!cveId) continue;
      const dedupKey = `${cveId}::${String(packageKey || '').toLowerCase()}::${installedVersion || ''}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);

      const cvss = issue.severity != null ? Number(issue.severity) : null;
      const sevLabel =
        cvss != null
          ? cvss >= 9.0
            ? 'CRITICAL'
            : cvss >= 7.0
              ? 'HIGH'
              : cvss >= 4.0
                ? 'MEDIUM'
                : 'LOW'
          : String(issue.threatCategory || 'HIGH').toUpperCase();

      const policyHit = packageKey ? policyActionByPkg.get(packageKey.toLowerCase()) || null : null;
      const mergedPolicyViolations = [];
      const seenPol = new Set();
      for (const pv of [...allCompViolations, ...(policyHit ? [policyHit] : [])]) {
        if (!pv || typeof pv !== 'object') continue;
        const pName = pv.policyName || pv.name || 'Security Policy';
        const pAction = pv.policyAction || pv.action || null;
        const pKey = `${pName}::${pAction || ''}`.toLowerCase();
        if (seenPol.has(pKey)) continue;
        seenPol.add(pKey);
        const reasons = Array.isArray(pv.reasons)
          ? pv.reasons
          : [
              ...(pv.constraints || []).flatMap((c) =>
                (c.conditions || []).map((cond) => [cond.conditionSummary, cond.conditionReason].filter(Boolean).join(': ')).filter(Boolean)
              ),
              ...(pv.constraintViolations || []).flatMap((cv) =>
                (cv.reasons || []).map((r) => [r?.reason, r?.reference?.value ? `(${r.reference.value})` : ''].filter(Boolean).join(' ').trim()).filter(Boolean)
              )
            ];
        mergedPolicyViolations.push({
          policyName: pName,
          threatLevel: pv.policyThreatLevel ?? pv.threatLevel ?? null,
          threatCategory: pv.policyThreatCategory || pv.threatCategory || 'SECURITY',
          action: pAction,
          waived: Boolean(pv.waived),
          grandfathered: Boolean(pv.grandfathered),
          reasons
        });
      }
      const effectivePolicyAction =
        policyHit?.action || mergedPolicyViolations.find((v) => v.action)?.action || null;
      const effectiveReportUrl = reportUrl || reportData.reportHtmlUrl || reportData.reportDataUrl || null;
      const iqAdvisory = extractIqAdvisoryFromIssue(issue, {
        comp,
        violations: mergedPolicyViolations,
        remediation: iqRem,
        reportUrl: effectiveReportUrl,
        cveId
      });

      findings.push({
        repoUrl,
        applicationId,
        appName: appName || applicationId,
        cveId,
        iqReference: issue.reference || issue.id || iqAdvisory.reference || cveId,
        packageKey,
        installedVersion,
        packageUrl: purl,
        iqComponentIdentifier: comp.componentIdentifier || null,
        iqComponentHash: comp.hash || null,
        fixedVersions: iqRem.allCandidates,
        iqMinFixVersion: iqRem.minFixVersion || null,
        iqMinSameMajorFixVersion: iqRem.minSameMajorFixVersion || null,
        iqSuggestedVersionChange: iqRem.suggestedVersionChange || null,
        iqAdvisory,
        triageSource: 'INTERNAL_SONATYPE_IQ',
        severity: sevLabel,
        cvss,
        scanner: 'SONATYPE-IQ-BUILD',
        sonatypeIqReport: effectiveReportUrl,
        iqPolicyAction: effectivePolicyAction,
        iqDetail: {
          found: true,
          reference: issue.reference || issue.id || iqAdvisory.reference || cveId,
          source: iqAdvisory.source || issue.source || 'sonatype-iq',
          cwe: iqAdvisory.cwe,
          cvss,
          cvssVector: iqAdvisory.cvssVector,
          advisoryUrl: iqAdvisory.advisoryUrl,
          advisory: iqAdvisory,
          directDependency: comp.dependencyData?.directDependency ?? null,
          pathnames: comp.pathnames || comp.pathNames || [],
          parentComponentPurls: Array.isArray(comp.dependencyData?.parentComponentPurls)
            ? comp.dependencyData.parentComponentPurls
            : [],
          iqMinFixVersion: iqRem.minFixVersion || null,
          iqMinSameMajorFixVersion: iqRem.minSameMajorFixVersion || null,
          suggestedVersionChange: iqRem.suggestedVersionChange || null,
          recommendedVersions: iqRem.allCandidates.length > 0 ? iqRem : null,
          policyViolations: mergedPolicyViolations,
          reportUrl: effectiveReportUrl
        }
      });
    }
  }

  return findings;
}

/**
 * Creates a bounded concurrency coordinator for build-time Sonatype IQ discovery:
 * - Dedicated IQ Concurrency Semaphore (`maxIqConcurrency`, default 12, decoupled from local builds)
 * - Per-`application_id` async mutex (prevents server-side IQ evaluation lock collisions)
 * - 10-second origin circuit breaker (fast-fails unreachable IQ servers across the org)
 */
export function createIqDiscoveryCoordinator({
  maxIqConcurrency = 12,
  minIqConcurrency = 2,
  maxIqCeiling = null,
  circuitBreaker = null,
  circuitBreakerOptions = {},
  quarantineRegistry = null,
  restDiscoveryFirst = true,
  restMaxAgeHours = Number(process.env.SONATYPE_IQ_REST_MAX_AGE_HOURS ?? 72),
  restRequireCommitMatch = process.env.SONATYPE_IQ_REST_REQUIRE_COMMIT_MATCH === 'true'
} = {}) {
  const resolvedMaxIq = Math.max(1, Number(maxIqConcurrency) || 12);
  const semaphore = createAsyncSemaphore(resolvedMaxIq, {
    minLimit: Math.min(resolvedMaxIq, Math.max(1, Number(minIqConcurrency) || 2)),
    maxLimit: Math.max(resolvedMaxIq, Number(maxIqCeiling) || Math.min(24, resolvedMaxIq * 2)),
    targetLatencyMs: 2500
  });
  const appMutex = createKeyedMutex();
  const unreachableOrigins = circuitBreaker || new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 1,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000,
    ...circuitBreakerOptions
  });

  // Separate REST circuit breaker from build-plugin circuit breaker so a failed/403/timeout REST API
  // lookup NEVER blocks the mandatory fallback to live `clm-maven-plugin:evaluate` build execution!
  const restCircuitBreaker = new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 2,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000,
    ...circuitBreakerOptions
  });

  // Coordinator-wide caches (0 redundant /api/v2/applications or duplicate PURL lookups across org!)
  const appIndexCache = new Map(); // cleanBase -> Promise<Map<publicIdLower, appObj>>
  const purlRemediationCache = new Map();
  const iqReportFetchCache = new Map();
  const quarantineHydratedBases = new Set();
  const stats = { restDiscoveryHits: 0, liveFallbackScans: 0, livePostRemediationScans: 0, quarantineBootstrapCount: 0 };

  const prefetchApplicationIndex = async ({ iqServerUrl, fetchImpl = globalThis.fetch, timeoutMs = 10000, signal = null, env = process.env } = {}) => {
    if (!iqServerUrl || typeof fetchImpl !== 'function') return new Map();
    const cleanBase = String(iqServerUrl).trim().replace(/\/+$/, '');
    return withSingleFlight(appIndexCache, cleanBase, async () => {
      const map = new Map();
      let origin = cleanBase;
      try {
        origin = new URL(cleanBase).origin;
      } catch {
        // keep raw
      }
      if (typeof restCircuitBreaker.canAttempt === 'function' && !restCircuitBreaker.canAttempt(origin, { reserveProbe: false }).allowed) {
        return map;
      }
      try {
        const resp = await fetchWithResilience(
          `${cleanBase}/api/v2/applications`,
          { method: 'GET', headers: buildIqAuthHeaders(env) },
          { fetchImpl, timeoutMs, totalBudgetMs: timeoutMs, maxAttempts: 2, baseDelayMs: 200, maxDelayMs: 1000, circuitBreaker: restCircuitBreaker, signal }
        );
        if (resp.ok) {
          const json = JSON.parse(await resp.text());
          for (const app of json?.applications || []) {
            if (app?.publicId && app?.id) {
              map.set(String(app.publicId).toLowerCase(), app);
            }
          }
        }
      } catch {
        // Non-fatal: per-app fallback still works
      }
      return map;
    });
  };

  const prefetchQuarantineRegistry = async ({ iqServerUrl, fetchImpl = globalThis.fetch, timeoutMs = 10000, signal = null, env = process.env } = {}) => {
    if (!quarantineRegistry || !iqServerUrl || typeof fetchImpl !== 'function') return { loaded: false, added: 0 };
    const cleanBase = String(iqServerUrl).trim().replace(/\/+$/, '');
    if (quarantineHydratedBases.has(cleanBase)) return { loaded: true, added: 0, cached: true };
    const rep = await fetchIqQuarantinedComponentsReport({
      iqServerUrl: cleanBase,
      fetchImpl,
      timeoutMs,
      signal,
      unreachableOrigins: restCircuitBreaker,
      env
    });
    if (rep.loaded && rep.data) {
      quarantineHydratedBases.add(cleanBase);
      const hyd = quarantineRegistry.hydrateFromIqQuarantineReport(rep.data);
      stats.quarantineBootstrapCount += hyd.added;
      return { loaded: true, ...hyd };
    }
    return { loaded: false, added: 0 };
  };

  const tryRestApiDiscovery = async ({
    iqServerUrl,
    applicationId,
    appName,
    repoUrl,
    stage = 'build',
    commitSha = null,
    fetchImpl = globalThis.fetch,
    timeoutMs = 10000,
    maxAgeHours = restMaxAgeHours,
    requireCommitMatch = restRequireCommitMatch,
    signal = null,
    env = process.env
  }) => {
    if (!iqServerUrl || typeof fetchImpl !== 'function') return { hit: false, fallbackReason: 'NO_FETCH_IMPL' };
    const cleanBase = String(iqServerUrl).trim().replace(/\/+$/, '');
    const headers = buildIqAuthHeaders(env);

    // 1. Resolve internalId from 1-call portfolio index (or single-app query fallback)
    const appIdx = await prefetchApplicationIndex({ iqServerUrl: cleanBase, fetchImpl, timeoutMs, signal, env });
    let appMeta = appIdx.get(String(applicationId).toLowerCase()) || null;
    if (!appMeta) {
      try {
        const resp = await fetchWithResilience(
          `${cleanBase}/api/v2/applications?publicId=${encodeURIComponent(applicationId)}`,
          { method: 'GET', headers },
          { fetchImpl, timeoutMs, totalBudgetMs: timeoutMs, maxAttempts: 2, baseDelayMs: 200, maxDelayMs: 1000, circuitBreaker: restCircuitBreaker, signal }
        );
        if (resp.ok) {
          const json = JSON.parse(await resp.text());
          appMeta = json?.applications?.[0] || (json?.id ? json : null);
          if (appMeta?.id) appIdx.set(String(applicationId).toLowerCase(), appMeta);
        }
      } catch {
        return { hit: false, fallbackReason: 'REST_APP_LOOKUP_FAILED' };
      }
    }
    if (!appMeta?.id) return { hit: false, fallbackReason: 'APPLICATION_NOT_FOUND_IN_IQ' };

    // 2. Fetch application reports list: GET /api/v2/reports/applications/{internalId}
    let reports = [];
    try {
      const repResp = await fetchWithResilience(
        `${cleanBase}/api/v2/reports/applications/${encodeURIComponent(appMeta.id)}`,
        { method: 'GET', headers },
        { fetchImpl, timeoutMs, totalBudgetMs: timeoutMs, maxAttempts: 2, baseDelayMs: 200, maxDelayMs: 1000, circuitBreaker: restCircuitBreaker, signal }
      );
      if (!repResp.ok) return { hit: false, fallbackReason: `REST_REPORTS_HTTP_${repResp.status}` };
      const repJson = JSON.parse(await repResp.text());
      reports = Array.isArray(repJson) ? repJson : Array.isArray(repJson?.reports) ? repJson.reports : [];
    } catch {
      return { hit: false, fallbackReason: 'REST_REPORTS_FETCH_ERROR' };
    }
    if (reports.length === 0) return { hit: false, fallbackReason: 'NO_PRIOR_IQ_REPORT' };

    // 3. Pick best report by stage preference & newest evaluationDate
    const stageOrder = Array.from(new Set([String(stage || 'build').toLowerCase(), 'build', 'stage-release', 'release', 'develop']));
    const sortedReports = [...reports].sort((a, b) => {
      const sa = stageOrder.indexOf(String(a.stage || '').toLowerCase());
      const sb = stageOrder.indexOf(String(b.stage || '').toLowerCase());
      const ra = sa === -1 ? 99 : sa;
      const rb = sb === -1 ? 99 : sb;
      if (ra !== rb) return ra - rb;
      return (Date.parse(b.evaluationDate || 0) || 0) - (Date.parse(a.evaluationDate || 0) || 0);
    });
    const chosen = sortedReports[0];
    const evalMs = Date.parse(chosen.evaluationDate || '');
    const reportAgeHours = Number.isFinite(evalMs) ? Math.max(0, (Date.now() - evalMs) / 3_600_000) : null;
    const reportCommit = chosen.commitHash || chosen.sourceControlEvaluationHash || null;
    const commitMatched = Boolean(commitSha && reportCommit && String(commitSha).toLowerCase().startsWith(String(reportCommit).toLowerCase().slice(0, 12)));

    if (requireCommitMatch && commitSha && reportCommit && !commitMatched) {
      return { hit: false, fallbackReason: `COMMIT_SHA_DRIFT (report=${reportCommit.slice(0, 10)}, head=${String(commitSha).slice(0, 10)})` };
    }
    if (!commitMatched && maxAgeHours > 0 && reportAgeHours != null && reportAgeHours > maxAgeHours) {
      return { hit: false, fallbackReason: `REPORT_STALE (${reportAgeHours.toFixed(1)}h > ${maxAgeHours}h max)` };
    }

    // 4. Fetch /raw + /policy in parallel via fetchSonatypeIqReport
    const rawReportRef = chosen.reportDataUrl || chosen.reportHtmlUrl || chosen.reportUrl || null;
    const reportIdFromUrl = rawReportRef ? parseSonatypeIqRef(rawReportRef, { iqBaseUrl: cleanBase })?.reportId : null;
    const reportId = chosen.reportId || chosen.scanId || reportIdFromUrl || null;
    const targetRef =
      rawReportRef ||
      (reportId ? `${cleanBase}/api/v2/applications/${encodeURIComponent(applicationId)}/reports/${encodeURIComponent(reportId)}/raw` : null);
    if (!targetRef) return { hit: false, fallbackReason: 'MISSING_REPORT_DATA_URL' };

    const fetched = await fetchSonatypeIqReport(targetRef, {
      iqBaseUrl: cleanBase,
      timeoutMs,
      unreachableOrigins: restCircuitBreaker,
      cache: iqReportFetchCache,
      signal,
      fetchImpl,
      env
    });
    if (!fetched.loaded || !fetched.data) {
      return { hit: false, fallbackReason: fetched.warning || 'REST_REPORT_DATA_UNAVAILABLE' };
    }

    const finalReportUrl = resolveSonatypeIqReportUrl({
      reportUrl: chosen.reportHtmlUrl || chosen.reportUrl || fetched.reportUrl,
      reportData: fetched.data,
      iqServerUrl: cleanBase,
      applicationId,
      reportId: reportId || fetched.reportId
    });
    const discoveredRows = extractAllCvesFromIqReport(fetched.data, {
      repoUrl,
      applicationId,
      appName,
      reportUrl: finalReportUrl
    });

    // 5. Enrich any missing remediation versions (or missing suggestedVersionChange / next-non-failing / next-no-violations) via Remediation API
    const missingRem = discoveredRows.filter(
      (r) =>
        (r.packageUrl || r.iqComponentIdentifier || r.iqComponentHash) &&
        (!(r.fixedVersions?.length > 0) ||
          (!r.iqDetail?.recommendedVersions?.suggestedVersionChange &&
            !r.iqDetail?.recommendedVersions?.nextNonFailing &&
            !r.iqDetail?.recommendedVersions?.nextNoViolations))
    );
    if (missingRem.length > 0) {
      const remMap = await queryIqComponentRemediation({
        iqServerUrl: cleanBase,
        applicationId,
        internalId: appMeta.id,
        components: missingRem,
        stage: chosen.stage || stage,
        scanId: reportId || fetched.reportId || null,
        fetchImpl,
        timeoutMs,
        unreachableOrigins: restCircuitBreaker,
        purlCache: purlRemediationCache,
        signal,
        env
      });
      for (const row of missingRem) {
        const lookupKey =
          row.packageUrl || (row.iqComponentIdentifier ? JSON.stringify(row.iqComponentIdentifier) : row.iqComponentHash);
        const hit = (row.packageUrl && remMap.get(row.packageUrl)) || (lookupKey && remMap.get(lookupKey)) || null;
        if (hit) {
          const mergedFixed = Array.from(new Set([...(row.fixedVersions || []), ...(hit.fixedVersions || [])]));
          row.fixedVersions = mergedFixed;
          const prevRec = row.iqDetail?.recommendedVersions || {};
          const nextRec = hit.recommendedVersions || {};
          const allCands = Array.from(
            new Set([
              ...(prevRec.allCandidates || []),
              ...(nextRec.allCandidates || []),
              ...mergedFixed
            ])
          );
          const minInfo = computeMinFixVersions(allCands, row.installedVersion);
          row.iqMinFixVersion = minInfo.minFixVersion || row.iqMinFixVersion || null;
          row.iqMinSameMajorFixVersion = minInfo.minSameMajorFixVersion || row.iqMinSameMajorFixVersion || null;
          row.iqSuggestedVersionChange =
            nextRec.suggestedVersionChange || hit.suggestedVersionChange || prevRec.suggestedVersionChange || row.iqSuggestedVersionChange || row.iqMinSameMajorFixVersion || row.iqMinFixVersion || null;
          row.iqDetail = {
            ...(row.iqDetail || {}),
            iqMinFixVersion: row.iqMinFixVersion,
            iqMinSameMajorFixVersion: row.iqMinSameMajorFixVersion,
            suggestedVersionChange: row.iqSuggestedVersionChange,
            recommendedVersions: {
              ...prevRec,
              ...nextRec,
              suggestedVersionChange: row.iqSuggestedVersionChange,
              minFixVersion: row.iqMinFixVersion,
              minSameMajorFixVersion: row.iqMinSameMajorFixVersion,
              allCandidates: minInfo.sortedCandidates.length > 0 ? minInfo.sortedCandidates : allCands
            }
          };
        }
      }
    }

    return {
      hit: true,
      discoverySource: 'SONATYPE_IQ_REST_API',
      iqServerUrl: cleanBase,
      reportId: reportId || fetched.reportId || 'rest-latest',
      reportUrl: finalReportUrl,
      iqReportUrl: finalReportUrl,
      iqRawData: fetched.data || null,
      policyAction: chosen.policyAction || fetched.data?.policyAction || null,
      reportStage: chosen.stage || stage,
      reportAgeHours: reportAgeHours != null ? Number(reportAgeHours.toFixed(2)) : null,
      commitMatched,
      discoveredRows,
      warnings: []
    };
  };

  return {
    semaphore,
    unreachableOrigins,
    restCircuitBreaker,
    circuitBreaker: unreachableOrigins,
    quarantineRegistry,
    prefetchApplicationIndex,
    prefetchQuarantineRegistry,
    getStats() {
      return {
        ...semaphore.getStats(),
        ...stats,
        unreachableOrigins: Array.from(unreachableOrigins),
        circuitBreaker: typeof unreachableOrigins.getSummary === 'function' ? unreachableOrigins.getSummary() : null,
        quarantineRegistry: quarantineRegistry ? quarantineRegistry.getSummary() : null
      };
    },

    /**
     * Runs Sonatype IQ discovery / post-remediation verification for one application:
     *   - On `mode === 'discovery'`: tries **REST API v2 FIRST** (~200ms, 0 JVM, 1-call app index + bulk remediation)
     *     and automatically falls back to live `clm-maven-plugin:evaluate` / `nexus-iq-cli` if missing/stale/drifted!
     *   - On `mode === 'post-remediation'`: **ALWAYS executes live `clm-maven-plugin:evaluate`** (Maven) / `nexus-iq-cli`
     *     against the patched workspace (never serving stale pre-patch REST reports!).
     */
    async discoverForApplication({
      repoDir,
      repoUrl,
      ecosystem,
      applicationId,
      appName,
      iqServerUrl,
      stage = 'build',
      mode = 'discovery',
      commitSha = null,
      iqEvalMap = {},
      iqScanExecutor = null,
      iqFetchImpl = undefined,
      preferRestDiscovery = restDiscoveryFirst,
      iqRestMaxAgeHours = restMaxAgeHours,
      iqRestRequireCommitMatch = restRequireCommitMatch,
      timeoutMs = 600_000,
      idleTimeoutMs = 300_000,
      maxTimeoutMs = 1_800_000,
      iqHttpTimeoutMs = 10000,
      signal = null,
      offline = false,
      env = process.env
    }) {
      // Fast paths OUTSIDE semaphore so offline/fixture/circuit-breaker checks never hold IQ permits!
      const fixture = iqEvalMap?.[applicationId] || iqEvalMap?.[String(applicationId).toLowerCase()];
      if (fixture && mode !== 'post-remediation') {
        const reportData =
          typeof fixture === 'string' && fs.existsSync(fixture)
            ? JSON.parse(fs.readFileSync(fixture, 'utf8'))
            : fixture;
        const resolvedReportId = reportData.reportId || 'fixture-latest';
        const resolvedReportUrl = resolveSonatypeIqReportUrl({
          reportData,
          iqServerUrl,
          applicationId,
          reportId: reportData.reportId || null
        });
        const discoveredRows = extractAllCvesFromIqReport(reportData, {
          repoUrl,
          applicationId,
          appName,
          reportUrl: resolvedReportUrl
        });
        if (!offline && iqServerUrl && typeof iqFetchImpl === 'function') {
          const missingRem = discoveredRows.filter(
            (r) => !(r.fixedVersions?.length > 0) && (r.packageUrl || r.iqComponentIdentifier || r.iqComponentHash)
          );
          if (missingRem.length > 0) {
            const remMap = await queryIqComponentRemediation({
              iqServerUrl,
              applicationId,
              internalId: reportData?.application?.id || null,
              components: missingRem,
              stage,
              scanId: reportData.reportId || null,
              fetchImpl: iqFetchImpl,
              timeoutMs: iqHttpTimeoutMs,
              unreachableOrigins: restCircuitBreaker,
              purlCache: purlRemediationCache,
              env
            });
            for (const row of missingRem) {
              const compLookupKey =
                row.packageUrl ||
                (row.iqComponentIdentifier ? JSON.stringify(row.iqComponentIdentifier) : row.iqComponentHash);
              const hit = (row.packageUrl && remMap.get(row.packageUrl)) || (compLookupKey && remMap.get(compLookupKey)) || null;
              if (hit) {
                row.fixedVersions = hit.fixedVersions;
                const minInfo = computeMinFixVersions(hit.fixedVersions || [], row.installedVersion);
                row.iqMinFixVersion = minInfo.minFixVersion || hit.minFixVersion || row.iqMinFixVersion || null;
                row.iqMinSameMajorFixVersion =
                  minInfo.minSameMajorFixVersion || hit.minSameMajorFixVersion || row.iqMinSameMajorFixVersion || null;
                row.iqSuggestedVersionChange =
                  hit.suggestedVersionChange || hit.recommendedVersions?.suggestedVersionChange || row.iqSuggestedVersionChange || null;
                row.iqDetail = {
                  ...(row.iqDetail || {}),
                  iqMinFixVersion: row.iqMinFixVersion,
                  iqMinSameMajorFixVersion: row.iqMinSameMajorFixVersion,
                  suggestedVersionChange: row.iqSuggestedVersionChange,
                  recommendedVersions: hit.recommendedVersions
                    ? {
                        ...hit.recommendedVersions,
                        minFixVersion: row.iqMinFixVersion,
                        minSameMajorFixVersion: row.iqMinSameMajorFixVersion
                      }
                    : null
                };
                if (row.iqAdvisory) {
                  row.iqAdvisory = {
                    ...row.iqAdvisory,
                    minFixVersion: row.iqMinFixVersion || row.iqAdvisory.minFixVersion || null,
                    minSameMajorFixVersion: row.iqMinSameMajorFixVersion || row.iqAdvisory.minSameMajorFixVersion || null,
                    suggestedVersionChange: row.iqSuggestedVersionChange || row.iqAdvisory.suggestedVersionChange || null,
                    fixedVersions: Array.from(new Set([...(row.iqAdvisory.fixedVersions || []), ...(hit.fixedVersions || [])]))
                  };
                }
              }
            }
          }
        }
        return {
          discoverySource: 'SONATYPE_IQ_BUILD',
          iqServerUrl: iqServerUrl || null,
          reportId: resolvedReportId,
          reportUrl: resolvedReportUrl,
          policyAction: reportData.policyAction || null,
          discoveredRows,
          warnings: []
        };
      }

      if (offline || (!iqServerUrl && typeof iqScanExecutor !== 'function')) {
        return {
          discoverySource: 'FALLBACK_OSV_DEGRADED',
          iqServerUrl: iqServerUrl || null,
          reportId: null,
          reportUrl: null,
          policyAction: null,
          discoveredRows: [],
          warnings: [
            offline
              ? 'Offline mode enabled: skipped live Sonatype IQ evaluation; using local catalog/manifest fallback.'
              : 'Sonatype IQ server URL not configured in Agent.md / SONATYPE_IQ_URL; falling back to local catalog/OSV discovery.'
          ]
        };
      }

      return appMutex.withLock(applicationId, () =>
        semaphore.run(async () => {
          const iqRunStart = Date.now();
          const recordIqOutcome = (res) => {
            const elapsed = Date.now() - iqRunStart;
            const warnText = (res?.warnings || []).join(' ');
            const isRateLimited = /\b(?:429|503|rate[\s-]?limit|throttl)/i.test(warnText);
            const ok = !isRateLimited && res?.discoverySource !== 'FALLBACK_OSV_DEGRADED';
            semaphore.recordOutcome({ ok, latencyMs: elapsed, rateLimited: isRateLimited });
            return res;
          };
          // 1. REST-API-First Discovery (ONLY for `mode === 'discovery'`, NEVER for `mode === 'post-remediation'`!)
          let restFallbackReason = null;
          const canTryRest =
            mode === 'discovery' &&
            preferRestDiscovery &&
            !offline &&
            Boolean(iqServerUrl) &&
            (typeof iqFetchImpl === 'function' || (typeof iqScanExecutor !== 'function' && typeof globalThis.fetch === 'function'));

          if (canTryRest) {
            const effectiveFetch = iqFetchImpl || globalThis.fetch;
            // Opportunistically bootstrap global Firewall quarantine map once at t=0 (non-blocking)
            if (quarantineRegistry && !quarantineHydratedBases.has(String(iqServerUrl).trim().replace(/\/+$/, ''))) {
              void prefetchQuarantineRegistry({
                iqServerUrl,
                fetchImpl: effectiveFetch,
                timeoutMs: iqHttpTimeoutMs,
                signal,
                env
              }).catch(() => {});
            }
            const restRes = await tryRestApiDiscovery({
              iqServerUrl,
              applicationId,
              appName,
              repoUrl,
              stage,
              commitSha,
              fetchImpl: effectiveFetch,
              timeoutMs: iqHttpTimeoutMs,
              maxAgeHours: iqRestMaxAgeHours,
              requireCommitMatch: iqRestRequireCommitMatch,
              signal,
              env
            });
            if (restRes.hit) {
              stats.restDiscoveryHits += 1;
              return recordIqOutcome(restRes);
            }
            restFallbackReason = restRes.fallbackReason || 'REST_DISCOVERY_UNAVAILABLE';
          }

          // 2. Custom async IQ scan executor (live fallback on discovery OR mandatory live post-remediation scan!)
          if (typeof iqScanExecutor === 'function') {
            if (mode === 'post-remediation') stats.livePostRemediationScans += 1;
            else if (restFallbackReason) stats.liveFallbackScans += 1;
            const evalRes = await iqScanExecutor({
              repoDir,
              repoUrl,
              ecosystem,
              applicationId,
              appName,
              iqServerUrl,
              stage,
              mode,
              restFallbackReason,
              signal
            });
            const reportData = evalRes?.reportData || evalRes;
            const resolvedReportId = evalRes?.reportId || reportData?.reportId || (mode === 'post-remediation' ? 'post-eval' : 'eval-latest');
            const resolvedReportUrl = resolveSonatypeIqReportUrl({
              reportUrl: evalRes?.reportUrl || null,
              reportData,
              iqServerUrl,
              applicationId,
              reportId: evalRes?.reportId || reportData?.reportId || null
            });
            const discoveredRows = Array.isArray(evalRes?.discoveredRows)
              ? evalRes.discoveredRows.map((r) => ({
                  ...r,
                  sonatypeIqReport: r.sonatypeIqReport || resolvedReportUrl || null
                }))
              : extractAllCvesFromIqReport(reportData, {
                  repoUrl,
                  applicationId,
                  appName,
                  reportUrl: resolvedReportUrl
                });
            return {
              discoverySource:
                evalRes?.discoverySource ||
                (mode === 'post-remediation'
                  ? 'SONATYPE_IQ_POST_REMEDIATION_SCAN'
                  : restFallbackReason
                    ? 'SONATYPE_IQ_BUILD_FALLBACK'
                    : 'SONATYPE_IQ_BUILD'),
              iqServerUrl: iqServerUrl || null,
              reportId: resolvedReportId,
              reportUrl: resolvedReportUrl,
              policyAction: evalRes?.policyAction || reportData?.policyAction || null,
              ...(restFallbackReason ? { restFallbackReason } : {}),
              discoveredRows,
              warnings: evalRes?.warnings || []
            };
          }

          // 3. Circuit breaker check before spawning live Maven/CLI process
          let origin = null;
          try {
            origin = new URL(iqServerUrl).origin;
          } catch {
            origin = iqServerUrl;
          }
          const gate =
            typeof unreachableOrigins.canAttempt === 'function'
              ? unreachableOrigins.canAttempt(origin, { reserveProbe: true })
              : { allowed: !unreachableOrigins.has(origin), state: unreachableOrigins.has(origin) ? 'OPEN' : 'CLOSED', retryInMs: 0 };
          if (!gate.allowed) {
            return {
              discoverySource: 'FALLBACK_OSV_DEGRADED',
              iqServerUrl,
              reportId: null,
              reportUrl: null,
              policyAction: null,
              discoveredRows: [],
              warnings: [`Sonatype IQ origin ${origin} circuit breaker ${gate.state} (retry in ${gate.retryInMs}ms); skipped in 0ms.`]
            };
          }

          // 4. Execute LIVE `clm-maven-plugin:evaluate` (Maven) / `nexus-iq-cli` (fallback on discovery OR ALWAYS on post-remediation!)
          let iqBreakerSettled = false;
          try {
          if (mode === 'post-remediation') stats.livePostRemediationScans += 1;
          else stats.liveFallbackScans += 1;

          const resultFile =
            mode === 'post-remediation'
              ? path.join(getStateDir(repoDir), 'iq-post-remediation-result.json')
              : null;
          const plan = buildLanguageIqScanPlan({ repoDir, ecosystem, applicationId, iqServerUrl, stage, resultFile, env });
          fs.mkdirSync(path.dirname(plan.resultFile), { recursive: true });

          const iqAllowEnvKeys = ['SONATYPE_IQ_URL', 'SONATYPE_IQ_USER', 'SONATYPE_IQ_PASSWORD', 'SONATYPE_IQ_TOKEN'];
          const runStep = async (step) => {
            if (step.isWinCmd) {
              return spawnAsyncWithRetry('cmd.exe', ['/d', '/c', step.command, ...step.args], {
                cwd: repoDir,
                env,
                allowEnvKeys: iqAllowEnvKeys,
                timeoutMs,
                idleTimeoutMs,
                maxTimeoutMs,
                signal,
                maxRetries: 2,
                baseDelayMs: 400
              });
            }
            return spawnAsyncWithRetry(step.command, step.args, {
              cwd: repoDir,
              env,
              allowEnvKeys: iqAllowEnvKeys,
              timeoutMs,
              idleTimeoutMs,
              maxTimeoutMs,
              signal,
              maxRetries: 2,
              baseDelayMs: 400
            });
          };

          let execRes = await runStep(plan.primary);
          // Resolve resultFile across configured path OR standard Maven clm-maven-plugin output directories
          let resolvedResultFile = fs.existsSync(plan.resultFile) ? plan.resultFile : null;
          if (!resolvedResultFile) {
            for (const altDir of [path.join(repoDir, 'target', 'sonatype-clm'), path.join(repoDir, 'target', 'clm')]) {
              if (!fs.existsSync(altDir)) continue;
              const jsonFiles = fs.readdirSync(altDir).filter((f) => f.endsWith('.json'));
              if (jsonFiles.length > 0) {
                resolvedResultFile = path.join(altDir, jsonFiles[0]);
                break;
              }
            }
          }
          // Important: Sonatype IQ returns non-zero exit when policyAction === FAIL even when resultFile was written!
          if (!resolvedResultFile && plan.fallback) {
            execRes = await runStep(plan.fallback);
            if (fs.existsSync(plan.resultFile)) resolvedResultFile = plan.resultFile;
          }

          // Fallback: even if older clm-maven-plugin didn't emit a local resultFile, harvest reportUrl from Maven stdout!
          let stdoutReportUrl = null;
          if (!resolvedResultFile) {
            const combinedOut = `${execRes.stdout || ''}\n${execRes.stderr || ''}`;
            const urlMatch = combinedOut.match(/https?:\/\/[^\s"'<>]+\/(?:ui\/links\/application|assets\/index\.html#\/applicationReport|api\/v2\/applications)\/[^\s"'<>]+/i);
            if (urlMatch) stdoutReportUrl = urlMatch[0].replace(/[.,;)]+$/, '');
          }

          if (resolvedResultFile || stdoutReportUrl) {
            if (typeof unreachableOrigins.recordSuccess === 'function') {
              unreachableOrigins.recordSuccess(origin);
              iqBreakerSettled = true;
            }
            try {
              const evalJson = resolvedResultFile
                ? JSON.parse(fs.readFileSync(resolvedResultFile, 'utf8'))
                : { reportHtmlUrl: stdoutReportUrl };
              const reportUrl = resolveSonatypeIqReportUrl({
                reportData: evalJson,
                iqServerUrl,
                applicationId,
                reportId: evalJson.reportId || null
              });
              let reportData = evalJson;
              // Skip redundant HTTP fetch if evalJson already embeds component securityData!
              const alreadyHasEmbeddedSecurity =
                Array.isArray(evalJson?.components) &&
                evalJson.components.some((c) => Array.isArray(c?.securityData?.securityIssues));
              if (reportUrl && !alreadyHasEmbeddedSecurity) {
                const fetched = await fetchSonatypeIqReport(reportUrl, {
                  iqBaseUrl: iqServerUrl,
                  timeoutMs: iqHttpTimeoutMs,
                  unreachableOrigins: restCircuitBreaker,
                  cache: iqReportFetchCache,
                  signal,
                  env,
                  ...(iqFetchImpl ? { fetchImpl: iqFetchImpl } : {})
                });
                if (fetched.loaded && fetched.data) {
                  reportData = fetched.data;
                }
              }
              const parsedRef = reportUrl ? parseSonatypeIqRef(reportUrl, { iqBaseUrl: iqServerUrl }) : null;
              const finalReportId = parsedRef?.reportId || evalJson.reportId || (mode === 'post-remediation' ? 'post-eval' : 'build-eval');
              const finalReportUrl = resolveSonatypeIqReportUrl({
                reportUrl,
                reportData,
                iqServerUrl,
                applicationId,
                reportId: parsedRef?.reportId || evalJson.reportId || null
              });
              const discoveredRows = extractAllCvesFromIqReport(reportData, {
                repoUrl,
                applicationId,
                appName,
                reportUrl: finalReportUrl
              });
              const missingRem = discoveredRows.filter(
                (r) =>
                  (r.packageUrl || r.iqComponentIdentifier || r.iqComponentHash) &&
                  (!(r.fixedVersions?.length > 0) ||
                    (!r.iqDetail?.recommendedVersions?.suggestedVersionChange &&
                      !r.iqDetail?.recommendedVersions?.nextNonFailing &&
                      !r.iqDetail?.recommendedVersions?.nextNoViolations))
              );
              if (missingRem.length > 0 && mode !== 'post-remediation') {
                const remMap = await queryIqComponentRemediation({
                  iqServerUrl,
                  applicationId,
                  internalId: reportData?.application?.id || null,
                  components: missingRem,
                  stage,
                  scanId: finalReportId || null,
                  ...(iqFetchImpl ? { fetchImpl: iqFetchImpl } : {}),
                  timeoutMs: iqHttpTimeoutMs,
                  unreachableOrigins: restCircuitBreaker,
                  purlCache: purlRemediationCache,
                  signal,
                  env
                });
                for (const row of missingRem) {
                  const lookupKey =
                    row.packageUrl || (row.iqComponentIdentifier ? JSON.stringify(row.iqComponentIdentifier) : row.iqComponentHash);
                  const hit = (row.packageUrl && remMap.get(row.packageUrl)) || (lookupKey && remMap.get(lookupKey)) || null;
                  if (hit) {
                    const mergedFixed = Array.from(new Set([...(row.fixedVersions || []), ...(hit.fixedVersions || [])]));
                    row.fixedVersions = mergedFixed;
                    const prevRec = row.iqDetail?.recommendedVersions || {};
                    const nextRec = hit.recommendedVersions || {};
                    const allCands = Array.from(
                      new Set([
                        ...(prevRec.allCandidates || []),
                        ...(nextRec.allCandidates || []),
                        ...mergedFixed
                      ])
                    );
                    const minInfo = computeMinFixVersions(allCands, row.installedVersion);
                    row.iqMinFixVersion = minInfo.minFixVersion || row.iqMinFixVersion || null;
                    row.iqMinSameMajorFixVersion = minInfo.minSameMajorFixVersion || row.iqMinSameMajorFixVersion || null;
                    row.iqSuggestedVersionChange =
                      nextRec.suggestedVersionChange || hit.suggestedVersionChange || prevRec.suggestedVersionChange || row.iqSuggestedVersionChange || row.iqMinSameMajorFixVersion || row.iqMinFixVersion || null;
                    row.iqDetail = {
                      ...(row.iqDetail || {}),
                      iqMinFixVersion: row.iqMinFixVersion,
                      iqMinSameMajorFixVersion: row.iqMinSameMajorFixVersion,
                      suggestedVersionChange: row.iqSuggestedVersionChange,
                      recommendedVersions: {
                        ...prevRec,
                        ...nextRec,
                        suggestedVersionChange: row.iqSuggestedVersionChange,
                        minFixVersion: row.iqMinFixVersion,
                        minSameMajorFixVersion: row.iqMinSameMajorFixVersion,
                        allCandidates: minInfo.sortedCandidates.length > 0 ? minInfo.sortedCandidates : allCands
                      }
                    };
                  }
                }
              }
              return {
                discoverySource:
                  mode === 'post-remediation'
                    ? 'SONATYPE_IQ_POST_REMEDIATION_SCAN'
                    : restFallbackReason
                      ? 'SONATYPE_IQ_BUILD_FALLBACK'
                      : 'SONATYPE_IQ_BUILD',
                iqServerUrl,
                reportId: finalReportId,
                reportUrl: finalReportUrl,
                iqReportUrl: finalReportUrl,
                iqRawData: reportData || null,
                policyAction: evalJson.policyAction || null,
                ...(restFallbackReason ? { restFallbackReason } : {}),
                discoveredRows,
                warnings: []
              };
            } catch (err) {
              return {
                discoverySource: 'FALLBACK_OSV_DEGRADED',
                iqServerUrl,
                reportId: null,
                reportUrl: null,
                policyAction: null,
                discoveredRows: [],
                warnings: [`Failed parsing Sonatype IQ result file: ${err.message}`]
              };
            }
          }

          // Scanner CLI/plugin missing or server unreachable -> classify hard vs transient for 3-state circuit breaker
          const combinedErr = `${execRes.stderr || ''} ${execRes.stdout || ''} ${execRes.error?.message || ''}`;
          if (/enotfound|econnrefused|unknownhost|connection refused/i.test(combinedErr)) {
            if (typeof unreachableOrigins.recordFailure === 'function') {
              unreachableOrigins.recordFailure(origin, { hard: true, reason: combinedErr.trim().slice(0, 140) });
              iqBreakerSettled = true;
            } else {
              unreachableOrigins.add(origin);
            }
          } else if (/timed? ?out|\b(?:429|502|503|504)\b|connection reset/i.test(combinedErr)) {
            if (typeof unreachableOrigins.recordFailure === 'function') {
              unreachableOrigins.recordFailure(origin, { hard: false, reason: combinedErr.trim().slice(0, 140) });
              iqBreakerSettled = true;
            }
          }
          return {
            discoverySource: 'FALLBACK_OSV_DEGRADED',
            iqServerUrl,
            reportId: null,
            reportUrl: null,
            policyAction: null,
            discoveredRows: [],
            warnings: [`Sonatype IQ build scan unavailable (${plan.primary.tool} exit=${execRes.status}): ${combinedErr.trim().slice(0, 220)}`]
          };
          } finally {
            if (gate.reservedProbe && !iqBreakerSettled && unreachableOrigins?.origins?.get) {
              const st = unreachableOrigins.origins.get(origin);
              if (st && st.halfOpenInFlight > 0) st.halfOpenInFlight -= 1;
            }
          }
        })
      );
    }
  };
}
