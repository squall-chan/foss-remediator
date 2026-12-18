import fs from 'node:fs';
import path from 'node:path';
import { createAsyncSemaphore, createKeyedMutex, spawnAsync } from './exec-async.mjs';
import {
  adaptCircuitBreaker,
  fetchWithResilience,
  mapWithConcurrency,
  OriginCircuitBreaker,
  spawnAsyncWithRetry
} from './resilience.mjs';
import { getStateDir } from './state-machine.mjs';
import { fetchSonatypeIqReport, parseSonatypeIqRef } from './sonatype-iq.mjs';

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

function extractIqRemediationVersions(remediationObj) {
  const versions = [];
  const recommended = {};
  for (const vc of remediationObj?.versionChanges || []) {
    const type = String(vc.type || '').toLowerCase();
    const ver = vc?.data?.component?.componentIdentifier?.coordinates?.version || vc?.version || null;
    if (!ver) continue;
    versions.push(String(ver).trim());
    if (type === 'next-no-violations' && !recommended.nextNoViolations) recommended.nextNoViolations = String(ver).trim();
    if (type === 'next-non-failing' && !recommended.nextNonFailing) recommended.nextNonFailing = String(ver).trim();
    if (type === 'next-no-violations-with-dependencies' && !recommended.nextNoViolationsWithDependencies) {
      recommended.nextNoViolationsWithDependencies = String(ver).trim();
    }
  }
  return {
    fixedVersions: Array.from(new Set(versions)),
    recommendedVersions: Object.keys(recommended).length > 0 ? recommended : null
  };
}

/**
 * Queries the internal Sonatype IQ Server Component Remediation API v2
 * (`GET /api/v2/applications?publicId=<id>` -> `POST /api/v2/components/remediation/application/<internalId>`)
 * so CVE fix triage runs 100% INSIDE the internal corporate Sonatype IQ Server without
 * needing outbound internet access. Honors 10s timeout & origin circuit breaker.
 */
export async function queryIqComponentRemediation({
  iqServerUrl,
  applicationId,
  components = [],
  stage = 'build',
  fetchImpl = globalThis.fetch,
  timeoutMs = Number(process.env.SONATYPE_IQ_TIMEOUT_MS || 10000),
  maxAttempts = 3,
  baseDelayMs = 250,
  maxDelayMs = 2500,
  signal = null,
  unreachableOrigins = null,
  env = process.env
}) {
  const resultsByPurl = new Map();
  if (!iqServerUrl || !applicationId || !components.length || typeof fetchImpl !== 'function') {
    return resultsByPurl;
  }
  const cleanBase = String(iqServerUrl).trim().replace(/\/+$/, '');
  let origin = cleanBase;
  try {
    origin = new URL(cleanBase).origin;
  } catch {
    // keep raw
  }
  const breaker = adaptCircuitBreaker(unreachableOrigins);
  if (breaker && !breaker.canAttempt(origin, { reserveProbe: false }).allowed) return resultsByPurl;

  const headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
  if (env.SONATYPE_IQ_USER && env.SONATYPE_IQ_PASSWORD) {
    headers.Authorization = `Basic ${Buffer.from(`${env.SONATYPE_IQ_USER}:${env.SONATYPE_IQ_PASSWORD}`).toString('base64')}`;
  } else if (env.SONATYPE_IQ_TOKEN) {
    headers.Authorization = `${env.SONATYPE_IQ_AUTH_SCHEME || 'Bearer'} ${env.SONATYPE_IQ_TOKEN}`;
  }

  const resilientFetch = (url, init) =>
    fetchWithResilience(url, init, {
      fetchImpl,
      timeoutMs,
      totalBudgetMs: timeoutMs,
      maxAttempts,
      baseDelayMs,
      maxDelayMs,
      circuitBreaker: breaker,
      signal
    });

  try {
    const appResp = await resilientFetch(
      `${cleanBase}/api/v2/applications?publicId=${encodeURIComponent(applicationId)}`,
      { method: 'GET', headers }
    );
    if (!appResp.ok) return resultsByPurl;
    const appJson = JSON.parse(await appResp.text());
    const internalId = appJson?.applications?.[0]?.id || appJson?.id || null;
    if (!internalId) return resultsByPurl;

    const uniqueComps = [];
    const seenPurl = new Set();
    for (const c of components) {
      const purl = c.packageUrl || c.purl;
      if (!purl || seenPurl.has(purl)) continue;
      seenPurl.add(purl);
      uniqueComps.push({ packageUrl: purl, packageKey: c.packageKey });
    }

    await mapWithConcurrency(uniqueComps, 6, async (c) => {
      try {
        const remResp = await resilientFetch(
          `${cleanBase}/api/v2/components/remediation/application/${encodeURIComponent(internalId)}?stageId=${encodeURIComponent(stage)}`,
          {
            method: 'POST',
            headers,
            body: JSON.stringify({ packageUrl: c.packageUrl })
          }
        );
        if (!remResp.ok) return;
        const remJson = JSON.parse(await remResp.text());
        const extracted = extractIqRemediationVersions(remJson?.remediation || remJson);
        if (extracted.fixedVersions.length > 0) {
          resultsByPurl.set(c.packageUrl, extracted);
        }
      } catch {
        // Best-effort per component
      }
    });
  } catch {
    // Circuit breaker state already updated by fetchWithResilience
  }
  return resultsByPurl;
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
  const findings = [];
  const seen = new Set();

  const components = Array.isArray(reportData.components) ? reportData.components : [];
  const policyActionByPkg = new Map();

  for (const alert of reportData.policyData?.policyAlerts || []) {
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
    const packageKey =
      coords.groupId && coords.artifactId
        ? `${coords.groupId}:${coords.artifactId}`
        : coords.packageId || coords.name || null;
    const installedVersion = coords.version || null;
    const purl = comp.packageUrl || (packageKey && installedVersion ? `pkg:${format || 'generic'}/${packageKey}@${installedVersion}` : null);
    const secIssues = comp.securityData?.securityIssues || [];
    const iqRem = extractIqRemediationVersions(comp.remediation);

    for (const issue of secIssues) {
      const cveId = String(issue.reference || issue.cve || issue.id || '').trim().toUpperCase();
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

      findings.push({
        repoUrl,
        applicationId,
        appName: appName || applicationId,
        cveId,
        packageKey,
        installedVersion,
        packageUrl: purl,
        fixedVersions: iqRem.fixedVersions,
        triageSource: 'INTERNAL_SONATYPE_IQ',
        severity: sevLabel,
        cvss,
        scanner: 'SONATYPE-IQ-BUILD',
        sonatypeIqReport: reportUrl || reportData.reportHtmlUrl || reportData.reportDataUrl || null,
        iqPolicyAction: policyHit?.action || null,
        iqDetail: {
          cwe: issue.cwe || null,
          cvss,
          cvssVector: issue.vector || null,
          directDependency: comp.dependencyData?.directDependency ?? null,
          pathnames: comp.pathnames || [],
          recommendedVersions: iqRem.recommendedVersions,
          policyViolations: policyHit ? [policyHit] : []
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
export function createIqDiscoveryCoordinator({ maxIqConcurrency = 12, circuitBreaker = null, circuitBreakerOptions = {} } = {}) {
  const semaphore = createAsyncSemaphore(maxIqConcurrency);
  const appMutex = createKeyedMutex();
  const unreachableOrigins = circuitBreaker || new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 1,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000,
    ...circuitBreakerOptions
  });

  return {
    semaphore,
    unreachableOrigins,
    circuitBreaker: unreachableOrigins,
    getStats() {
      return {
        ...semaphore.getStats(),
        unreachableOrigins: Array.from(unreachableOrigins),
        circuitBreaker: typeof unreachableOrigins.getSummary === 'function' ? unreachableOrigins.getSummary() : null
      };
    },

    /**
     * Runs build-time Sonatype IQ evaluation for one application inside the bounded IQ lane.
     * Supports:
     *   1. Custom `iqScanExecutor` (for deterministic tests or CI wrapper hooks)
     *   2. Offline fixture `iqEvalMap[applicationId]`
     *   3. Live language-adapted `clm-maven-plugin` / `nexus-iq-cli` execution (with transient retry)
     *   4. Graceful fallback when Sonatype IQ is unreachable (`FALLBACK_OSV_DEGRADED`) + automatic HALF_OPEN recovery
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
      iqEvalMap = {},
      iqScanExecutor = null,
      iqFetchImpl = undefined,
      timeoutMs = 120000,
      iqHttpTimeoutMs = 10000,
      signal = null,
      offline = false,
      env = process.env
    }) {
      return appMutex.withLock(applicationId, () =>
        semaphore.run(async () => {
          // 1. Offline / pre-recorded fixture map by application_id
          const fixture = iqEvalMap?.[applicationId] || iqEvalMap?.[String(applicationId).toLowerCase()];
          if (fixture) {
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
            // Enrich any findings lacking embedded IQ remediation versions via internal IQ Component Remediation API when live
            if (!offline && iqServerUrl && typeof iqFetchImpl === 'function') {
              const missingRem = discoveredRows.filter((r) => !(r.fixedVersions?.length > 0) && r.packageUrl);
              if (missingRem.length > 0) {
                const remMap = await queryIqComponentRemediation({
                  iqServerUrl,
                  applicationId,
                  components: missingRem,
                  stage,
                  fetchImpl: iqFetchImpl,
                  timeoutMs: iqHttpTimeoutMs,
                  unreachableOrigins,
                  env
                });
                for (const row of missingRem) {
                  const hit = remMap.get(row.packageUrl);
                  if (hit) {
                    row.fixedVersions = hit.fixedVersions;
                    row.iqDetail = { ...(row.iqDetail || {}), recommendedVersions: hit.recommendedVersions };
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

          // 2. Custom async IQ scan executor (used in tests or custom CI runners)
          if (typeof iqScanExecutor === 'function') {
            const evalRes = await iqScanExecutor({ repoDir, repoUrl, ecosystem, applicationId, appName, iqServerUrl, stage, mode, signal });
            const reportData = evalRes?.reportData || evalRes;
            const resolvedReportId = evalRes?.reportId || reportData?.reportId || 'eval-latest';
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
              discoverySource: evalRes?.discoverySource || 'SONATYPE_IQ_BUILD',
              iqServerUrl: iqServerUrl || null,
              reportId: resolvedReportId,
              reportUrl: resolvedReportUrl,
              policyAction: evalRes?.policyAction || reportData?.policyAction || null,
              discoveredRows,
              warnings: evalRes?.warnings || []
            };
          }

          // 3. Offline or missing IQ URL -> graceful degraded fallback
          if (offline || !iqServerUrl) {
            return {
              discoverySource: 'FALLBACK_OSV_DEGRADED',
              iqServerUrl: iqServerUrl || null,
              reportId: null,
              reportUrl: null,
              policyAction: null,
              discoveredRows: [],
              warnings: [
                offline
                  ? 'Offline mode enabled: skipped live Sonatype IQ build evaluation; using local catalog/manifest fallback.'
                  : 'Sonatype IQ server URL not configured in Agent.md / SONATYPE_IQ_URL; falling back to local catalog/OSV discovery.'
              ]
            };
          }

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

          // 4. Execute language-adapted build-time IQ scanner with transient-only retries (502/503/504/Connection reset)
          const resultFile =
            mode === 'post-remediation'
              ? path.join(getStateDir(repoDir), 'iq-post-remediation-result.json')
              : null;
          const plan = buildLanguageIqScanPlan({ repoDir, ecosystem, applicationId, iqServerUrl, stage, resultFile, env });
          fs.mkdirSync(path.dirname(plan.resultFile), { recursive: true });

          const runStep = async (step) => {
            if (step.isWinCmd) {
              return spawnAsyncWithRetry('cmd.exe', ['/d', '/c', step.command, ...step.args], {
                cwd: repoDir,
                env,
                timeoutMs,
                signal,
                maxRetries: 2,
                baseDelayMs: 400
              });
            }
            return spawnAsyncWithRetry(step.command, step.args, {
              cwd: repoDir,
              env,
              timeoutMs,
              signal,
              maxRetries: 2,
              baseDelayMs: 400
            });
          };

          let execRes = await runStep(plan.primary);
          // Important: Sonatype IQ returns non-zero exit when policyAction === FAIL even when resultFile was written!
          if (!fs.existsSync(plan.resultFile) && plan.fallback) {
            execRes = await runStep(plan.fallback);
          }

          if (fs.existsSync(plan.resultFile)) {
            if (typeof unreachableOrigins.recordSuccess === 'function') {
              unreachableOrigins.recordSuccess(origin);
            }
            try {
              const evalJson = JSON.parse(fs.readFileSync(plan.resultFile, 'utf8'));
              const reportUrl = resolveSonatypeIqReportUrl({
                reportData: evalJson,
                iqServerUrl,
                applicationId,
                reportId: evalJson.reportId || null
              });
              let reportData = evalJson;
              if (reportUrl) {
                const fetched = await fetchSonatypeIqReport(reportUrl, {
                  iqBaseUrl: iqServerUrl,
                  timeoutMs: iqHttpTimeoutMs,
                  unreachableOrigins,
                  signal,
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
              // Internal Sonatype IQ-first remediation triage: query IQ Component Remediation API for any missing fix versions
              const missingRem = discoveredRows.filter((r) => !(r.fixedVersions?.length > 0) && r.packageUrl);
              if (missingRem.length > 0 && mode !== 'post-remediation') {
                const remMap = await queryIqComponentRemediation({
                  iqServerUrl,
                  applicationId,
                  components: missingRem,
                  stage,
                  ...(iqFetchImpl ? { fetchImpl: iqFetchImpl } : {}),
                  timeoutMs: iqHttpTimeoutMs,
                  unreachableOrigins,
                  signal,
                  env
                });
                for (const row of missingRem) {
                  const hit = remMap.get(row.packageUrl);
                  if (hit) {
                    row.fixedVersions = hit.fixedVersions;
                    row.iqDetail = { ...(row.iqDetail || {}), recommendedVersions: hit.recommendedVersions };
                  }
                }
              }
              return {
                discoverySource: mode === 'post-remediation' ? 'SONATYPE_IQ_POST_REMEDIATION_SCAN' : 'SONATYPE_IQ_BUILD',
                iqServerUrl,
                reportId: finalReportId,
                reportUrl: finalReportUrl,
                policyAction: evalJson.policyAction || null,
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
            } else {
              unreachableOrigins.add(origin);
            }
          } else if (/timed? ?out|\b(?:429|502|503|504)\b|connection reset/i.test(combinedErr)) {
            if (typeof unreachableOrigins.recordFailure === 'function') {
              unreachableOrigins.recordFailure(origin, { hard: false, reason: combinedErr.trim().slice(0, 140) });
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
        })
      );
    }
  };
}
