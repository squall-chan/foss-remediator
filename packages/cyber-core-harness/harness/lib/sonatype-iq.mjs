import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { withSingleFlight } from './perf-cache.mjs';
import { adaptCircuitBreaker, classifyHttpFailure, fetchWithResilience, mapWithConcurrency } from './resilience.mjs';
import { compareVersions, isConcreteVersion, parseVersion } from './sca-normalizer.mjs';

const _healthyIqOriginsByScope = new WeakMap();

function getHealthyOriginSet(scopeObj) {
  if (!scopeObj || (typeof scopeObj !== 'object' && typeof scopeObj !== 'function')) return null;
  let set = _healthyIqOriginsByScope.get(scopeObj);
  if (!set) {
    set = new Set();
    _healthyIqOriginsByScope.set(scopeObj, set);
  }
  return set;
}

function slugifyRef(ref) {
  return String(ref || 'iq-report')
    .replace(/^https?:\/\//i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100);
}

/**
 * Parses a Sonatype IQ report reference (UI link, REST API v2 URL, relative path with user-supplied
 * `iqBaseUrl` / `SONATYPE_IQ_URL`, or local JSON file path) and derives candidate REST API endpoints
 * (`/raw` and `/policy`) while preserving any custom port or reverse-proxy context subpath (e.g. `/nexus-iq`).
 * Never hardcodes any Sonatype IQ host or URL.
 */
export function parseSonatypeIqRef(rawRef, { iqBaseUrl = process.env.SONATYPE_IQ_URL || null } = {}) {
  const ref = String(rawRef || '').trim();
  if (!ref) return null;

  if (/^file:\/\//i.test(ref)) {
    return {
      kind: 'local-file',
      originalRef: ref,
      filePath: fileURLToPath(ref),
      appPublicId: null,
      reportId: null,
      candidateUrls: []
    };
  }

  const cleanBaseUrl = iqBaseUrl ? String(iqBaseUrl).trim().replace(/\/+$/, '') : null;

  // If the CSV supplies a relative IQ UI/API path (e.g. `/ui/links/application/...` or `applicationReport/...`)
  // and the user provided `--iq-url` / `SONATYPE_IQ_URL`, resolve it dynamically against their internal IQ base URL.
  let effectiveRef = ref;
  if (
    !/^https?:\/\//i.test(ref) &&
    cleanBaseUrl &&
    /(?:^\/?(?:ui\/links\/application|assets\/index\.html|applicationReport|api\/v2\/applications)\b)/i.test(ref)
  ) {
    const relPath = ref.startsWith('/') ? ref : `/${ref}`;
    effectiveRef = `${cleanBaseUrl}${relPath}`;
  }

  if (!/^https?:\/\//i.test(effectiveRef)) {
    return {
      kind: 'local-file',
      originalRef: ref,
      filePath: path.resolve(ref),
      appPublicId: null,
      reportId: null,
      candidateUrls: []
    };
  }

  let parsed;
  try {
    parsed = new URL(effectiveRef);
  } catch {
    return {
      kind: 'unknown',
      originalRef: ref,
      filePath: null,
      appPublicId: null,
      reportId: null,
      candidateUrls: []
    };
  }

  const fullPathAndHash = `${parsed.pathname}${parsed.hash || ''}`;

  // Detect any reverse-proxy subpath prefix before `/ui/links/`, `/assets/`, or `/api/v2/` (e.g. `/nexus-iq`)
  const prefixMatch = parsed.pathname.match(/^(.*?)(?:\/ui\/links\/|\/assets\/|\/api\/v2\/)/i);
  const contextPrefix = prefixMatch ? prefixMatch[1].replace(/\/+$/, '') : '';
  const derivedBase = cleanBaseUrl && !/^https?:\/\//i.test(ref)
    ? cleanBaseUrl
    : `${parsed.origin}${contextPrefix}`;

  // Pattern 1: /ui/links/application/<publicId>/report/<reportId>
  let m = fullPathAndHash.match(/\/ui\/links\/application\/([^/#?]+)\/report\/([^/#?]+)/i);
  // Pattern 2: /assets/index.html#/applicationReport/<publicId>/<reportId>
  if (!m) {
    m = fullPathAndHash.match(/\/applicationReport\/([^/#?]+)\/([^/#?]+)/i);
  }
  // Pattern 3: /api/v2/applications/<publicId>/reports/<reportId>/(raw|policy)?
  if (!m) {
    m = fullPathAndHash.match(/\/api\/v2\/applications\/([^/#?]+)\/reports\/([^/#?]+)/i);
  }

  if (m) {
    const appPublicId = decodeURIComponent(m[1]);
    const reportId = decodeURIComponent(m[2]);
    // If user explicitly provided `--iq-url` / `SONATYPE_IQ_URL` with a different internal host/port,
    // prefer their configured internal base URL first, then fall back to the URL parsed from the CSV.
    const apiBase = cleanBaseUrl || derivedBase;
    const rawUrl = `${apiBase}/api/v2/applications/${encodeURIComponent(appPublicId)}/reports/${encodeURIComponent(reportId)}/raw`;
    const policyUrl = `${apiBase}/api/v2/applications/${encodeURIComponent(appPublicId)}/reports/${encodeURIComponent(reportId)}/policy`;
    // Skip HTML SPA UI URLs (/ui/links/... or /assets/index.html#...) so we never burn a wasted non-JSON round-trip
    const isApiRef = /\/api\/v2\//i.test(effectiveRef);
    const candidates = isApiRef
      ? Array.from(new Set([rawUrl, policyUrl, effectiveRef]))
      : Array.from(new Set([rawUrl, policyUrl]));
    return {
      kind: 'http-iq',
      originalRef: ref,
      resolvedBaseUrl: apiBase,
      filePath: null,
      appPublicId,
      reportId,
      candidateUrls: candidates
    };
  }

  return {
    kind: 'http-generic',
    originalRef: ref,
    resolvedBaseUrl: derivedBase,
    filePath: null,
    appPublicId: null,
    reportId: null,
    candidateUrls: [effectiveRef]
  };
}

function buildAuthHeaders(env = process.env) {
  const headers = { Accept: 'application/json' };
  if (env.SONATYPE_IQ_USER && env.SONATYPE_IQ_PASSWORD) {
    const token = Buffer.from(`${env.SONATYPE_IQ_USER}:${env.SONATYPE_IQ_PASSWORD}`).toString('base64');
    headers.Authorization = `Basic ${token}`;
  } else if (env.SONATYPE_IQ_TOKEN) {
    const scheme = env.SONATYPE_IQ_AUTH_SCHEME || 'Bearer';
    headers.Authorization = `${scheme} ${env.SONATYPE_IQ_TOKEN}`;
  }
  return headers;
}

function resolveCachedFile(
  parsed,
  { iqReportMap = {}, cacheDir = process.env.SONATYPE_IQ_CACHE_DIR, intelDir = process.env.FOSS_INTEL_DIR, baseDir = process.cwd() } = {}
) {
  const mapped = iqReportMap?.[parsed.originalRef];
  if (mapped) {
    const abs = path.resolve(baseDir, mapped);
    if (fs.existsSync(abs)) return abs;
  }
  if (parsed.kind === 'local-file') {
    const abs = path.isAbsolute(parsed.originalRef) || /^file:\/\//i.test(parsed.originalRef)
      ? parsed.filePath
      : path.resolve(baseDir, parsed.originalRef);
    if (abs && fs.existsSync(abs)) return abs;
  }
  const searchDirs = [
    cacheDir,
    intelDir ? path.join(intelDir, 'iq') : null,
    path.join(baseDir, '.foss-intel', 'iq')
  ].filter(Boolean);
  for (const dir of searchDirs) {
    if (!fs.existsSync(dir)) continue;
    const candidates = [
      parsed.reportId ? path.join(dir, `${parsed.reportId}.json`) : null,
      parsed.appPublicId && parsed.reportId
        ? path.join(dir, `${parsed.appPublicId}-${parsed.reportId}.json`)
        : null,
      path.join(dir, `${slugifyRef(parsed.originalRef)}.json`)
    ].filter(Boolean);
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
  }
  return null;
}

function isNetworkOrSandboxError(err) {
  const msg = String(err?.message || err || '').toLowerCase();
  const code = String(err?.code || err?.cause?.code || '').toUpperCase();
  if (err?.name === 'AbortError') return true;
  if (['ENOTFOUND', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EACCES', 'EPERM', 'EAI_AGAIN'].includes(code)) {
    return true;
  }
  return /enotfound|econnrefused|etimedout|ehostunreach|enetunreach|eai_again|fetch failed|network|sandbox|timed? ?out|abort/i.test(msg);
}

/**
 * Fetches or loads a Sonatype IQ report JSON with deduplication, offline/sandbox cache support,
 * origin-level circuit breaking (prevents timeout storms in restricted sandboxes),
 * corporate auth env vars (SONATYPE_IQ_USER/SONATYPE_IQ_PASSWORD or SONATYPE_IQ_TOKEN),
 * and graceful fallback when unreachable or unauthenticated.
 */
export async function fetchSonatypeIqReport(
  rawRef,
  {
    iqReportMap = {},
    iqBaseUrl = process.env.SONATYPE_IQ_URL || null,
    cacheDir = process.env.SONATYPE_IQ_CACHE_DIR,
    intelDir = process.env.FOSS_INTEL_DIR,
    baseDir = process.cwd(),
    fetchImpl = globalThis.fetch,
    timeoutMs = Number(process.env.SONATYPE_IQ_TIMEOUT_MS || 10000),
    maxAttempts = 3,
    baseDelayMs = 250,
    maxDelayMs = 2500,
    retryOnTimeout = false,
    signal = null,
    offline = false,
    unreachableOrigins = null,
    env = process.env,
    cache = null
  } = {}
) {
  const effectiveIqBaseUrl = iqBaseUrl || env.SONATYPE_IQ_URL || null;
  const parsed = parseSonatypeIqRef(rawRef, { iqBaseUrl: effectiveIqBaseUrl });
  if (!parsed) {
    return { loaded: false, source: 'invalid', reportUrl: rawRef || null, data: null, warning: 'Empty Sonatype IQ reference' };
  }

  const cacheKey = parsed.originalRef;
  if (cache && cache.has(cacheKey)) {
    const hit = cache.get(cacheKey);
    return hit && typeof hit.then === 'function' ? await hit : hit;
  }

  const executeFetch = async () => {
  const localPath = resolveCachedFile(parsed, { iqReportMap, cacheDir, intelDir, baseDir });
  if (localPath) {
    try {
      const data = JSON.parse(fs.readFileSync(localPath, 'utf8'));
      const res = {
        loaded: true,
        source: 'local-json',
        localPath,
        reportUrl: parsed.originalRef,
        appPublicId: parsed.appPublicId,
        reportId: parsed.reportId,
        data,
        warning: null
      };
      if (cache) cache.set(parsed.originalRef, res);
      return res;
    } catch (err) {
      const res = {
        loaded: false,
        source: 'local-json-error',
        localPath,
        reportUrl: parsed.originalRef,
        data: null,
        warning: `Failed to parse local Sonatype IQ JSON (${localPath}): ${err.message}`
      };
      if (cache) cache.set(parsed.originalRef, res);
      return res;
    }
  }

  if (parsed.kind === 'local-file') {
    const res = {
      loaded: false,
      source: 'missing-file',
      reportUrl: parsed.originalRef,
      data: null,
      warning: `Local Sonatype IQ report file not found: ${parsed.originalRef}`
    };
    if (cache) cache.set(parsed.originalRef, res);
    return res;
  }

  const isOffline = Boolean(
    offline ||
      env.FOSS_OFFLINE_MODE === 'true' ||
      env.SONATYPE_IQ_OFFLINE === 'true'
  );
  if (isOffline) {
    const res = {
      loaded: false,
      source: 'offline-sandbox',
      reportUrl: parsed.originalRef,
      appPublicId: parsed.appPublicId,
      reportId: parsed.reportId,
      data: null,
      warning: `Offline/sandbox mode active — skipped live HTTP to Sonatype IQ (${parsed.originalRef}); falling back to OSV/NVD/catalog/manifest intel. Pre-fetch outside sandbox via 'cli.mjs prefetch-intel'.`
    };
    if (cache) cache.set(parsed.originalRef, res);
    return res;
  }

  let originKey = null;
  try {
    originKey = new URL(parsed.candidateUrls?.[0] || parsed.originalRef).origin;
  } catch {
    originKey = null;
  }
  const breaker = adaptCircuitBreaker(unreachableOrigins);
  if (originKey && breaker && !breaker.canAttempt(originKey, { reserveProbe: false }).allowed) {
    const res = {
      loaded: false,
      source: 'circuit-breaker-unreachable',
      reportUrl: parsed.originalRef,
      appPublicId: parsed.appPublicId,
      reportId: parsed.reportId,
      data: null,
      warning: `Sonatype IQ host (${originKey}) circuit breaker open — skipped in 0ms; will auto-probe after cooldown; using fallback intel.`
    };
    if (cache) cache.set(parsed.originalRef, res);
    return res;
  }

  if (typeof fetchImpl !== 'function') {
    const res = {
      loaded: false,
      source: 'no-fetch',
      reportUrl: parsed.originalRef,
      data: null,
      warning: 'HTTP fetch unavailable; provide a local Sonatype IQ JSON export, --intel-dir, or SONATYPE_IQ_CACHE_DIR.'
    };
    if (cache) cache.set(parsed.originalRef, res);
    return res;
  }

  const headers = buildAuthHeaders(env);
  const errors = [];
  let mergedRaw = null;
  let mergedPolicy = null;
  let trippedNetworkError = false;
  let circuitOpenTripped = false;

  // Probe-first on unproven IQ origin (so unreachable/sandboxed origins trip the circuit breaker in 1 call!),
  // then fetch /raw and /policy concurrently on proven-healthy origins to halve RTT across all subsequent apps.
  const urlsToFetch = parsed.candidateUrls.slice(0, 2);
  const extraUrls = parsed.candidateUrls.slice(2);
  const healthyOrigins = getHealthyOriginSet(unreachableOrigins || fetchImpl);
  const originAlreadyProven = Boolean(originKey && healthyOrigins && healthyOrigins.has(originKey));
  const runUrlFetch = async (url) => {
    try {
      const resp = await fetchWithResilience(
        url,
        { method: 'GET', headers },
        {
          fetchImpl,
          timeoutMs,
          totalBudgetMs: timeoutMs,
          maxAttempts,
          baseDelayMs,
          maxDelayMs,
          retryOnTimeout,
          tripBreakerOnTimeout: Boolean(breaker?.isLegacySet),
          circuitBreaker: breaker,
          signal
        }
      );

      if (resp.status === 401 || resp.status === 403) {
        return { ok: false, authError: true, error: `${url}: HTTP ${resp.status} (set SONATYPE_IQ_USER + SONATYPE_IQ_PASSWORD or SONATYPE_IQ_TOKEN)` };
      }
      if (!resp.ok) {
        return { ok: false, error: `${url}: HTTP ${resp.status}` };
      }
      const ct = String(resp.headers?.get?.('content-type') || '');
      const text = await resp.text();
      if (!ct.includes('json') && !text.trim().startsWith('{') && !text.trim().startsWith('[')) {
        return { ok: false, error: `${url}: returned non-JSON content` };
      }
      const json = JSON.parse(text);
      return { ok: true, isPolicy: url.endsWith('/policy'), json };
    } catch (err) {
      if (err?.circuitOpen || err?.code === 'CIRCUIT_OPEN') {
        return { ok: false, circuitOpen: true, error: `${url}: ${err.message}` };
      }
      const cls = classifyHttpFailure({ error: err });
      return {
        ok: false,
        networkError: Boolean(cls.hardUnreachable || cls.isTimeout || isNetworkOrSandboxError(err)),
        error: `${url}: ${err.name === 'AbortError' ? `timeout after ${timeoutMs}ms` : err.message}`
      };
    }
  };

  let primaryOutcomes = [];
  if (originAlreadyProven && urlsToFetch.length > 1) {
    primaryOutcomes = await Promise.all(urlsToFetch.map((u) => runUrlFetch(u)));
  } else if (urlsToFetch.length > 0) {
    const first = await runUrlFetch(urlsToFetch[0]);
    primaryOutcomes.push(first);
    if (first.ok) {
      if (originKey && healthyOrigins) healthyOrigins.add(originKey);
      if (urlsToFetch.length > 1) {
        primaryOutcomes.push(await runUrlFetch(urlsToFetch[1]));
      }
    } else if (!first.networkError && !first.circuitOpen && !first.authError && urlsToFetch.length > 1) {
      // Non-network 404/non-JSON on primary endpoint: try secondary endpoint (e.g. /policy)
      const second = await runUrlFetch(urlsToFetch[1]);
      primaryOutcomes.push(second);
      if (second.ok && originKey && healthyOrigins) healthyOrigins.add(originKey);
    }
  }
  let authFailed = false;
  for (const o of primaryOutcomes) {
    if (o.ok) {
      if (o.isPolicy) mergedPolicy = o.json;
      else mergedRaw = o.json;
    } else {
      if (o.error) errors.push(o.error);
      if (o.circuitOpen) {
        circuitOpenTripped = true;
        if (originKey && healthyOrigins) healthyOrigins.delete(originKey);
      }
      if (o.networkError) {
        trippedNetworkError = true;
        if (originKey && healthyOrigins) healthyOrigins.delete(originKey);
      }
      if (o.authError) authFailed = true;
    }
  }

  if (!mergedRaw && !mergedPolicy && !authFailed && !trippedNetworkError && !circuitOpenTripped) {
    for (const url of extraUrls) {
      const o = await runUrlFetch(url);
      if (o.ok) {
        if (o.isPolicy) mergedPolicy = o.json;
        else mergedRaw = o.json;
        break;
      }
      if (o.error) errors.push(o.error);
      if (o.circuitOpen) {
        circuitOpenTripped = true;
        break;
      }
      if (o.networkError) {
        trippedNetworkError = true;
        break;
      }
      if (o.authError) break;
    }
  }

  if (mergedRaw || mergedPolicy) {
    const data = mergeIqRawAndPolicy(mergedRaw, mergedPolicy);
    return {
      loaded: true,
      source: 'http-api',
      reportUrl: parsed.originalRef,
      appPublicId: parsed.appPublicId,
      reportId: parsed.reportId,
      data,
      warning: null
    };
  }

  return {
    loaded: false,
    source: circuitOpenTripped ? 'circuit-breaker-unreachable' : trippedNetworkError ? 'sandbox-unreachable' : 'http-error',
    reportUrl: parsed.originalRef,
    appPublicId: parsed.appPublicId,
    reportId: parsed.reportId,
    data: null,
    warning: `Could not reach Sonatype IQ (${parsed.originalRef}): ${errors.join(' | ')}`
  };
  };

  if (cache) {
    return withSingleFlight(cache, cacheKey, executeFetch);
  }
  return executeFetch();
}

function mergeIqRawAndPolicy(rawJson, policyJson) {
  if (!rawJson) return policyJson;
  if (!policyJson) return rawJson;
  const policyByKey = new Map();
  for (const c of policyJson.components || []) {
    const key = c.packageUrl || c.hash || JSON.stringify(c.componentIdentifier || {});
    policyByKey.set(key, c);
  }
  const components = (rawJson.components || []).map((c) => {
    const key = c.packageUrl || c.hash || JSON.stringify(c.componentIdentifier || {});
    const pol = policyByKey.get(key);
    return pol ? { ...c, violations: c.violations || pol.violations || [] } : c;
  });
  return { ...rawJson, components };
}

function componentKeyAndVersion(comp) {
  const coords = comp?.componentIdentifier?.coordinates || {};
  const format = String(comp?.componentIdentifier?.format || '').toLowerCase();
  const purl = comp?.packageUrl || null;

  let packageKey = null;
  if (coords.groupId && coords.artifactId) {
    packageKey = `${coords.groupId}:${coords.artifactId}`;
  } else if (coords.name) {
    packageKey = coords.namespace ? `${coords.namespace}/${coords.name}` : coords.name;
  } else if (coords.packageId) {
    packageKey = coords.packageId;
  } else if (purl) {
    const m = purl.match(/^pkg:[^/]+\/([^@?#]+)/);
    if (m) {
      packageKey = format === 'maven' || purl.startsWith('pkg:maven/') ? m[1].replace('/', ':') : m[1];
    }
  }

  let version = coords.version || null;
  if (!version && purl && purl.includes('@')) {
    version = purl.split('@')[1].split(/[?#]/)[0];
  }
  return { packageKey, version, purl };
}

function mapCvssOrThreatToSeverity(cvss, threatCategory) {
  const tc = String(threatCategory || '').trim().toUpperCase();
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(tc)) return tc;
  if (tc === 'SEVERE') return 'HIGH';
  if (tc === 'MODERATE') return 'MEDIUM';
  const score = Number(cvss);
  if (Number.isFinite(score) && score > 0) {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    return 'LOW';
  }
  return null;
}

function parseVersionFromRangeExpr(expr) {
  const out = [];
  const raw = String(expr || '').trim();
  if (!raw) return out;
  // Maven/IQ interval notation e.g. "[1.0,2.15.4)" or "(,1.10.0)" -> exclusive upper bound is the fixed version!
  for (const m of raw.matchAll(/,\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)\s*\)/g)) {
    out.push(m[1].trim());
  }
  // Inequality notation e.g. "< 2.15.4" or "<2.15.4"
  for (const m of raw.matchAll(/(?:^|[\s,&|])<\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/g)) {
    out.push(m[1].trim());
  }
  return out;
}

export function extractVersionsFromAdvisoryText(text) {
  const out = [];
  const raw = String(text || '');
  if (!raw) return out;
  const patterns = [
    /(?:fixed\s+in|patched\s+in|upgrade\s+to|update\s+to|minimum\s+(?:fix|safe|fixed|remediation)(?:\s+version)?|remediat(?:e|ed)\s+(?:in|to|by))\s*(?:version\s*)?[v:]?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi,
    /\bversions?\s*(?:>=|at\s+least)\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi,
    /\bversion\s*<\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi
  ];
  for (const re of patterns) {
    for (const m of raw.matchAll(re)) {
      const cleaned = m[1].replace(/[.,;:)]+$/, '').trim();
      if (isConcreteVersion(cleaned)) out.push(cleaned);
    }
  }
  return Array.from(new Set(out));
}

function extractFixedVersionsFromPolicyViolations(violations = []) {
  const out = [];
  for (const v of violations || []) {
    out.push(...extractVersionsFromAdvisoryText([v?.reason, v?.explanation, v?.remediation, v?.summary].filter(Boolean).join(' ')));
    for (const con of v?.constraints || []) {
      for (const cond of con?.conditions || []) {
        out.push(...extractVersionsFromAdvisoryText([cond?.conditionSummary, cond?.conditionReason].filter(Boolean).join(' ')));
      }
    }
  }
  return Array.from(new Set(out));
}

export function computeMinFixVersions(candidates = [], installedVersion = null) {
  const concrete = Array.from(new Set((candidates || []).filter((v) => isConcreteVersion(v)).map((v) => String(v).trim())))
    .sort(compareVersions);
  if (concrete.length === 0) {
    return { minFixVersion: null, minSameMajorFixVersion: null, sortedCandidates: [] };
  }
  const hasInstalled = isConcreteVersion(installedVersion);
  const upgrades = hasInstalled
    ? concrete.filter((v) => compareVersions(v, installedVersion) > 0)
    : concrete;
  const pool = upgrades.length > 0 ? upgrades : concrete;
  const instMajor = hasInstalled ? parseVersion(installedVersion).major : null;
  const sameMajor = instMajor !== null ? pool.filter((v) => parseVersion(v).major === instMajor) : [];
  const minSameMajorFixVersion = sameMajor.length > 0 ? sameMajor[0] : null;
  const minFixVersion = minSameMajorFixVersion || pool[0] || null;
  return { minFixVersion, minSameMajorFixVersion, sortedCandidates: pool };
}

function extractFixedVersionsFromSecurityIssue(issue) {
  if (!issue || typeof issue !== 'object') return [];
  const versions = [];
  const pushVal = (v) => {
    if (!v) return;
    if (Array.isArray(v)) {
      for (const item of v) pushVal(item);
      return;
    }
    const s = String(v).trim();
    if (!s) return;
    if (/[<\[,()]/.test(s)) {
      versions.push(...parseVersionFromRangeExpr(s));
    } else if (/^[0-9]+\.[0-9]/.test(s)) {
      versions.push(s);
    }
  };
  pushVal(issue.minFixVersion);
  pushVal(issue.minimumFixVersion);
  pushVal(issue.recommendedVersion);
  pushVal(issue.remediationVersion);
  pushVal(issue.fixedVersion);
  pushVal(issue.fixedVersions);
  pushVal(issue.patchedVersion);
  pushVal(issue.patchedVersions);
  pushVal(issue.vulnerableVersionRange);
  pushVal(issue.versionRange);
  pushVal(issue.versionRanges);
  pushVal(issue.condition);
  for (const prose of [
    issue.recommendation,
    issue.recommendationMarkdown,
    issue.remediationNote,
    issue.remediationSummary,
    issue.explanation,
    issue.explanationMarkdown,
    issue.description,
    issue.summary,
    issue.advisory,
    issue.advisoryText
  ]) {
    if (prose) versions.push(...extractVersionsFromAdvisoryText(prose));
  }
  if (issue.remediation) {
    for (const vc of issue.remediation.versionChanges || issue.remediation.suggestedVersionChanges || []) {
      const targetComp = vc?.data?.component || vc?.component || {};
      const { version } = componentKeyAndVersion(targetComp);
      pushVal(version || vc?.version || vc?.targetVersion || vc?.data?.version);
    }
  }
  return Array.from(new Set(versions));
}

function extractRemediationVersions(comp, matchedIssue = null, installedVersion = null) {
  const remRoot = comp?.remediation?.remediation || comp?.remediation || {};
  const versionChanges = [
    ...(Array.isArray(remRoot?.versionChanges) ? remRoot.versionChanges : []),
    ...(Array.isArray(remRoot?.suggestedVersionChanges) ? remRoot.suggestedVersionChanges : []),
    ...(Array.isArray(comp?.versionChanges) ? comp.versionChanges : [])
  ];
  let nextNoViolations = null;
  let nextNonFailing = null;
  let nextNoSecurityViolations = null;
  let nextNoViolationsWithDependencies = null;
  let nextNonFailingWithDependencies = null;
  const allCandidates = [];

  for (const vc of versionChanges) {
    const targetComp = vc?.data?.component || vc?.component || {};
    const parsed = componentKeyAndVersion(targetComp);
    const version =
      parsed.version ||
      vc?.version ||
      vc?.targetVersion ||
      vc?.data?.version ||
      (typeof vc?.data?.packageUrl === 'string' && vc.data.packageUrl.includes('@')
        ? vc.data.packageUrl.split('@')[1].split(/[?#]/)[0]
        : null);
    if (!version) continue;
    const cleanVer = String(version).trim();
    allCandidates.push(cleanVer);
    const type = String(vc.type || '').toLowerCase();
    if (type === 'next-no-violations' && !nextNoViolations) nextNoViolations = cleanVer;
    else if (type === 'next-non-failing' && !nextNonFailing) nextNonFailing = cleanVer;
    else if (type.includes('no-security-violations') && !nextNoSecurityViolations) nextNoSecurityViolations = cleanVer;
    else if (type === 'next-no-violations-with-dependencies' && !nextNoViolationsWithDependencies) {
      nextNoViolationsWithDependencies = cleanVer;
    } else if (type === 'next-non-failing-with-dependencies' && !nextNonFailingWithDependencies) {
      nextNonFailingWithDependencies = cleanVer;
    } else if (type.includes('no-violations') && !nextNoViolations) {
      nextNoViolations = cleanVer;
    } else if (type.includes('non-failing') && !nextNonFailing) {
      nextNonFailing = cleanVer;
    }
  }

  for (const iv of extractFixedVersionsFromSecurityIssue(matchedIssue)) {
    allCandidates.push(iv);
  }
  for (const pv of extractFixedVersionsFromPolicyViolations([...(comp?.policyViolations || []), ...(comp?.violations || [])])) {
    allCandidates.push(pv);
  }

  const effectiveInstalled = installedVersion || componentKeyAndVersion(comp).version || null;
  const { minFixVersion, minSameMajorFixVersion, sortedCandidates } = computeMinFixVersions(allCandidates, effectiveInstalled);

  return {
    minFixVersion,
    minSameMajorFixVersion,
    nextNoViolations,
    nextNonFailing,
    nextNoSecurityViolations,
    nextNoViolationsWithDependencies,
    nextNonFailingWithDependencies,
    allCandidates: sortedCandidates.length > 0 ? sortedCandidates : Array.from(new Set(allCandidates))
  };
}

function extractPolicyViolations(comp, targetCveUpper) {
  const out = [];
  for (const v of comp?.violations || []) {
    const reasons = [];
    let matchesCve = !targetCveUpper;
    for (const con of v.constraints || []) {
      for (const cond of con.conditions || []) {
        const text = [cond.conditionSummary, cond.conditionReason].filter(Boolean).join(': ');
        if (text) reasons.push(text);
        if (targetCveUpper && text.toUpperCase().includes(targetCveUpper)) matchesCve = true;
      }
    }
    if (matchesCve || String(v.policyThreatCategory || '').toUpperCase() === 'SECURITY') {
      out.push({
        policyName: v.policyName || 'Security Policy',
        threatLevel: v.policyThreatLevel ?? null,
        threatCategory: v.policyThreatCategory || 'SECURITY',
        waived: Boolean(v.waived),
        grandfathered: Boolean(v.grandfathered),
        reasons
      });
    }
  }
  return out;
}

/**
 * Captures the complete structured Sonatype IQ security advisory metadata from a report issue
 * (source, advisory URL, summary/description, explanation, recommendation, vulnerable version range,
 * CWE, CVSS/vector, and extracted minimum fix requirement) so every triage decision is grounded
 * and persisted in SQLite & reports.
 */
export function extractIqAdvisoryFromIssue(
  issue = null,
  { comp = null, violations = [], remediation = null, reportUrl = null, cveId = null } = {}
) {
  const iss = issue && typeof issue === 'object' ? issue : {};
  const idCandidates = [cveId, iss.cve, iss.cveId, iss.reference, iss.id]
    .filter(Boolean)
    .map((x) => String(x).trim().toUpperCase());
  const resolvedCveId = idCandidates.find((id) => /^CVE-\d{4}-\d+/.test(id)) || idCandidates[0] || null;
  const reference = iss.reference || iss.id || resolvedCveId || null;
  const source = iss.source || 'sonatype-iq';
  const advisoryUrl =
    iss.url || iss.advisoryUrl || iss.referenceUrl || iss.externalUrl || iss.sourceUrl || null;
  const rawSummary = iss.summary || iss.title || iss.description || null;
  const rawExplanation = iss.explanation || iss.explanationMarkdown || iss.advisory || iss.advisoryText || null;
  const rawRecommendation =
    iss.recommendation || iss.recommendationMarkdown || iss.remediationNote || iss.remediationSummary || null;
  const policyRemText = (violations || [])
    .flatMap((v) => [v?.remediation, v?.reason, ...(Array.isArray(v?.reasons) ? v.reasons : [])])
    .filter(Boolean)
    .join('; ');
  const recommendation = rawRecommendation || (policyRemText ? policyRemText : null);
  const detection = iss.detection || iss.detectionMarkdown || null;
  const vulnerableVersionRange =
    iss.vulnerableVersionRange ||
    iss.versionRange ||
    iss.condition ||
    (Array.isArray(iss.versionRanges) ? iss.versionRanges.join(', ') : null) ||
    null;
  const cvss = iss.severity != null && Number.isFinite(Number(iss.severity)) ? Number(iss.severity) : null;
  const severity = mapCvssOrThreatToSeverity(cvss, iss.threatCategory);
  const { packageKey, version } = comp ? componentKeyAndVersion(comp) : { packageKey: null, version: null };

  return {
    cveId: resolvedCveId,
    reference: reference ? String(reference) : null,
    source: String(source),
    packageKey: packageKey || null,
    installedVersion: version || null,
    advisoryUrl: advisoryUrl ? String(advisoryUrl).trim() : null,
    summary: rawSummary ? String(rawSummary).replace(/\s+/g, ' ').trim().slice(0, 600) : null,
    explanation: rawExplanation ? String(rawExplanation).replace(/\s+/g, ' ').trim().slice(0, 800) : null,
    recommendation: recommendation ? String(recommendation).replace(/\s+/g, ' ').trim().slice(0, 600) : null,
    detection: detection ? String(detection).replace(/\s+/g, ' ').trim().slice(0, 400) : null,
    vulnerableVersionRange: vulnerableVersionRange ? String(vulnerableVersionRange).trim() : null,
    cwe: iss.cwe || (Array.isArray(iss.cweIds) ? iss.cweIds[0] : null) || null,
    cvss,
    cvssVector: iss.cvssVector || iss.vector || null,
    severity: severity || null,
    threatCategory: iss.threatCategory || null,
    status: iss.status || null,
    researchType: iss.researchType || null,
    minFixVersion: remediation?.minFixVersion || null,
    minSameMajorFixVersion: remediation?.minSameMajorFixVersion || null,
    fixedVersions: Array.isArray(remediation?.allCandidates) ? remediation.allCandidates : [],
    reportUrl: reportUrl || null
  };
}

/**
 * Extracts CVE-specific intelligence from a Sonatype IQ report JSON object
 * (supports `/raw`, `/policy`, merged reports, and component remediation payloads).
 */
export function extractCveDetailsFromIqReport(iqJson, { cveId, packageKey = null, reportUrl = null } = {}) {
  const targetCve = String(cveId || '').trim().toUpperCase();
  const targetPkg = packageKey ? String(packageKey).trim().toLowerCase() : null;
  const components = Array.isArray(iqJson?.components)
    ? iqJson.components
    : Array.isArray(iqJson?.matchSummary?.components)
      ? iqJson.matchSummary.components
      : [];

  let fallbackMatch = null;
  for (const comp of components) {
    const { packageKey: compPkg, version, purl } = componentKeyAndVersion(comp);
    const issues = comp?.securityData?.securityIssues || [];
    const matchedIssue = issues.find((iss) => {
      const ref = String(iss.reference || '').toUpperCase();
      const alias = String(iss.cve || iss.cveId || '').toUpperCase();
      return (targetCve && (ref === targetCve || alias === targetCve));
    });

    const violations = extractPolicyViolations(comp, targetCve);
    const violationMentionsCve = targetCve && violations.some((v) =>
      v.reasons.some((r) => r.toUpperCase().includes(targetCve))
    );
    const pkgMatches = targetPkg && compPkg && compPkg.toLowerCase() === targetPkg;

    if (matchedIssue || violationMentionsCve || (!targetCve && pkgMatches)) {
      const remediation = extractRemediationVersions(comp, matchedIssue, version);
      const effectiveReportUrl = reportUrl || iqJson?.reportHtmlUrl || null;
      const advisory = extractIqAdvisoryFromIssue(matchedIssue, {
        comp,
        violations: [...violations, ...(comp?.policyViolations || [])],
        remediation,
        reportUrl: effectiveReportUrl,
        cveId: targetCve
      });
      const cvss = matchedIssue?.severity != null ? Number(matchedIssue.severity) : null;
      const severity = mapCvssOrThreatToSeverity(cvss, matchedIssue?.threatCategory);
      const depData = comp?.dependencyData || {};
      const directDependency =
        typeof depData.directDependency === 'boolean' ? depData.directDependency : null;

      const detail = {
        found: true,
        cveId: targetCve || matchedIssue?.reference || null,
        source: advisory.source,
        packageKey: compPkg,
        purl,
        installedVersion: version,
        iqMinFixVersion: remediation.minFixVersion || null,
        iqMinSameMajorFixVersion: remediation.minSameMajorFixVersion || null,
        severity,
        cvss: Number.isFinite(cvss) ? cvss : null,
        cvssVector: advisory.cvssVector,
        cwe: advisory.cwe,
        status: advisory.status,
        advisoryUrl: advisory.advisoryUrl,
        advisory,
        directDependency,
        pathnames: Array.isArray(comp?.pathnames) ? comp.pathnames : [],
        parentComponentPurls: Array.isArray(depData.parentComponentPurls) ? depData.parentComponentPurls : [],
        policyViolations: violations,
        recommendedVersions: remediation,
        reportUrl: effectiveReportUrl
      };
      // When caller specifies packageKey and multiple components share the same CVE ID,
      // prefer the exact package match instead of returning the first component's remediation!
      if (!targetPkg || pkgMatches) return detail;
      if (!fallbackMatch) fallbackMatch = detail;
    }
  }
  if (fallbackMatch) return fallbackMatch;

  return {
    found: false,
    cveId: targetCve || null,
    reportUrl: reportUrl || iqJson?.reportHtmlUrl || null
  };
}

/**
 * Summarizes all security findings in a Sonatype IQ report (useful for `iq-query` without `--cve`).
 */
export function summarizeSonatypeIqReport(iqJson, { reportUrl = null } = {}) {
  const components = Array.isArray(iqJson?.components) ? iqJson.components : [];
  const findings = [];
  for (const comp of components) {
    const { packageKey, version, purl } = componentKeyAndVersion(comp);
    const issues = comp?.securityData?.securityIssues || [];
    const remediation = extractRemediationVersions(comp);
    for (const iss of issues) {
      const issRem = extractRemediationVersions(comp, iss, version);
      findings.push({
        cveId: String(iss.reference || '').toUpperCase(),
        source: iss.source || 'sonatype-iq',
        packageKey,
        purl,
        installedVersion: version,
        iqMinFixVersion: issRem.minFixVersion || remediation.minFixVersion || null,
        iqMinSameMajorFixVersion: issRem.minSameMajorFixVersion || remediation.minSameMajorFixVersion || null,
        cvss: iss.severity != null ? Number(iss.severity) : null,
        severity: mapCvssOrThreatToSeverity(iss.severity, iss.threatCategory) || 'UNKNOWN',
        cwe: iss.cwe || null,
        directDependency: typeof comp?.dependencyData?.directDependency === 'boolean'
          ? comp.dependencyData.directDependency
          : null,
        nextNoViolations: issRem.nextNoViolations || remediation.nextNoViolations,
        nextNonFailing: issRem.nextNonFailing || remediation.nextNonFailing,
        advisoryUrl: iss.url || null
      });
    }
  }
  return {
    reportUrl: reportUrl || iqJson?.reportHtmlUrl || null,
    componentCount: components.length,
    securityFindingCount: findings.length,
    findings
  };
}

/**
 * Enriches parsed CI CSV rows by fetching/loading any referenced `sonatypeIqReport` column
 * once per unique report URL/path and merging CVE intelligence into each row.
 */
export async function enrichCsvRowsWithSonatypeIq(rows, options = {}) {
  const cache = options.cache instanceof Map ? options.cache : new Map();
  const warnings = [];
  const isAlreadyBuildEnriched = (r) => r?.scanner === 'SONATYPE-IQ-BUILD' && Boolean(r?.iqDetail);
  const rowsNeedingFetch = (rows || []).filter((r) => r.sonatypeIqReport && !isAlreadyBuildEnriched(r));
  const uniqueRefs = Array.from(
    new Set(rowsNeedingFetch.map((r) => r.sonatypeIqReport).filter(Boolean))
  );

  let reportsLoaded = (rows || []).some((r) => isAlreadyBuildEnriched(r)) ? 1 : 0;
  let reportsUnreachable = 0;
  const iqFetchConcurrency = Math.max(1, Number(options.concurrency) || 12);
  const fetchedList = await mapWithConcurrency(uniqueRefs, iqFetchConcurrency, (ref) =>
    fetchSonatypeIqReport(ref, { ...options, cache })
  );
  for (const res of fetchedList) {
    if (res.loaded) {
      reportsLoaded += 1;
    } else {
      reportsUnreachable += 1;
      if (res.warning) warnings.push(res.warning);
    }
  }

  let cvesEnriched = 0;
  const enrichedRows = (rows || []).map((row) => {
    if (isAlreadyBuildEnriched(row)) {
      cvesEnriched += 1;
      return {
        ...row,
        iqFallbackStatus: { available: true, source: 'internal-sonatype-iq-build', reportUrl: row.sonatypeIqReport || null, reason: null }
      };
    }
    if (!row.sonatypeIqReport) return row;
    const fetched = cache.get(row.sonatypeIqReport);
    if (!fetched?.loaded || !fetched.data) {
      return {
        ...row,
        iqFallbackStatus: {
          available: false,
          source: fetched?.source || 'unreachable',
          reportUrl: row.sonatypeIqReport,
          reason: fetched?.warning || 'Sonatype IQ unreachable from sandbox; using fallback vulnerability intel.'
        }
      };
    }
    const detail = extractCveDetailsFromIqReport(fetched.data, {
      cveId: row.cveId,
      packageKey: row.packageKey,
      reportUrl: row.sonatypeIqReport
    });
    if (!detail.found) return row;

    cvesEnriched += 1;
    const mergedFixed = Array.from(
      new Set([
        ...(row.fixedVersions || []),
        ...(row.fixedVersion ? [row.fixedVersion] : []),
        ...(detail.recommendedVersions?.allCandidates || [])
      ].filter(Boolean))
    );

    return {
      ...row,
      iqReference: row.iqReference || detail.advisory?.reference || detail.cveId || row.cveId,
      packageKey: row.packageKey || detail.packageKey,
      installedVersion:
        row.installedVersion && !['managed', 'unknown', '*'].includes(String(row.installedVersion).toLowerCase())
          ? row.installedVersion
          : detail.installedVersion || row.installedVersion,
      fixedVersions: mergedFixed.length > 0 ? mergedFixed : row.fixedVersions,
      iqMinFixVersion: detail.iqMinFixVersion || detail.recommendedVersions?.minFixVersion || row.iqMinFixVersion || null,
      iqMinSameMajorFixVersion:
        detail.iqMinSameMajorFixVersion || detail.recommendedVersions?.minSameMajorFixVersion || row.iqMinSameMajorFixVersion || null,
      iqAdvisory: detail.advisory || row.iqAdvisory || null,
      iqPolicyAction: row.iqPolicyAction || detail.policyViolations?.find((v) => v.action)?.action || null,
      ...(mergedFixed.length > 0 && !row.triageSource ? { triageSource: 'INTERNAL_SONATYPE_IQ' } : {}),
      severity: row.severity || detail.severity,
      cvss: row.cvss ?? detail.cvss,
      iqDetail: detail,
      iqFallbackStatus: { available: true, source: fetched.source, reportUrl: row.sonatypeIqReport, reason: null }
    };
  });

  // Collect canonical source Sonatype IQ findings for 100% finding-preservation auditing in repo reports & PRs
  const sourceIqFindings = [];
  const seenSourceKey = new Set();
  for (const r of enrichedRows) {
    if (r?.iqDetail?.found || r?.scanner === 'SONATYPE-IQ-BUILD' || r?.iqAdvisory) {
      const k = `${String(r.cveId || '').toUpperCase()}::${String(r.packageKey || '').toLowerCase()}`;
      if (!seenSourceKey.has(k)) {
        seenSourceKey.add(k);
        sourceIqFindings.push({
          cveId: String(r.cveId || '').toUpperCase(),
          iqReference: r.iqReference || r.iqAdvisory?.reference || r.cveId,
          packageKey: r.packageKey || null,
          installedVersion: r.installedVersion || null,
          severity: r.severity || r.iqAdvisory?.severity || null,
          cvss: r.cvss ?? r.iqDetail?.cvss ?? null,
          cwe: r.iqDetail?.cwe || r.iqAdvisory?.cwe || null,
          iqMinFixVersion: r.iqMinFixVersion || null,
          reportUrl: r.sonatypeIqReport || r.iqDetail?.reportUrl || null
        });
      }
    }
  }
  const unlistedReportFindings = [];
  for (const ref of uniqueRefs) {
    const fetched = cache.get(ref);
    if (!fetched?.loaded || !fetched.data) continue;
    const summary = summarizeSonatypeIqReport(fetched.data, { reportUrl: ref });
    for (const f of summary.findings || []) {
      const k = `${String(f.cveId || '').toUpperCase()}::${String(f.packageKey || '').toLowerCase()}`;
      if (!seenSourceKey.has(k)) {
        unlistedReportFindings.push({
          cveId: f.cveId,
          packageKey: f.packageKey,
          installedVersion: f.installedVersion,
          severity: f.severity,
          cvss: f.cvss,
          iqMinFixVersion: f.iqMinFixVersion,
          reportUrl: ref
        });
      }
    }
  }

  const allReportUrls = Array.from(
    new Set(
      (rows || [])
        .map((r) => r.sonatypeIqReport || r.iqReportUrl || null)
        .filter(Boolean)
    )
  );

  return {
    rows: enrichedRows,
    iqSummary: {
      reportsReferenced: uniqueRefs.length,
      reportsLoaded,
      reportsUnreachable,
      cvesEnriched,
      fallbackActive: reportsUnreachable > 0,
      reportUrls: allReportUrls,
      primaryReportUrl: allReportUrls[0] || null,
      sourceIqFindings,
      unlistedReportFindings,
      warnings
    }
  };
}
