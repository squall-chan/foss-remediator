import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { withSingleFlight } from './perf-cache.mjs';
import { adaptCircuitBreaker, classifyHttpFailure, fetchWithResilience, mapWithConcurrency } from './resilience.mjs';
import { compareVersions, isConcreteVersion, parseVersion } from './sca-normalizer.mjs';
import {
  applyValidatedFieldMapping,
  buildPayloadSchemaAdaptationPacket,
  extractAdaptiveRemediationVersions,
  extractFirstMatchingArray,
  extractVersionFromPurlSafe,
  getCanonicalProp,
  isPlausiblePackageVersion,
  normalizeFieldKey,
  safeJsonParse,
  unwrapPayloadEnvelopes
} from './payload-adapter.mjs';

export { applyValidatedFieldMapping, buildPayloadSchemaAdaptationPacket };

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

function parseLocalIqReportText(rawText) {
  const text = String(rawText || '').trim();
  if (!text) throw new Error('Empty Sonatype IQ report file');
  if (text.startsWith('{') || text.startsWith('[')) {
    return JSON.parse(text);
  }
  // Support saved Sonatype IQ HTML report exports that embed JSON report data inside a <script> block
  if (/^<!doctype\s+html|<html\b/i.test(text)) {
    const assignPatterns = [
      /(?:window\.__INITIAL_STATE__|window\.reportData|var\s+reportData|const\s+reportData|let\s+reportData)\s*=\s*(\{[\s\S]*?\})\s*;/i,
      /<script[^>]*type=["']application\/json["'][^>]*>([\s\S]*?)<\/script>/i
    ];
    for (const re of assignPatterns) {
      const m = text.match(re);
      if (m && m[1]) {
        try {
          const parsed = JSON.parse(m[1].trim());
          if (parsed && typeof parsed === 'object') return parsed;
        } catch {
          // try next pattern
        }
      }
    }
  }
  return JSON.parse(text);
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
      const data = parseLocalIqReportText(fs.readFileSync(localPath, 'utf8'));
      const res = {
        loaded: true,
        source: 'local-json',
        localPath,
        reportUrl: parsed.originalRef,
        resolvedBaseUrl: parsed.resolvedBaseUrl || effectiveIqBaseUrl || null,
        appPublicId: parsed.appPublicId || data?.application?.publicId || null,
        reportId: parsed.reportId || data?.reportId || null,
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
      resolvedBaseUrl: parsed.resolvedBaseUrl || effectiveIqBaseUrl || null,
      appPublicId: parsed.appPublicId || data?.application?.publicId || null,
      reportId: parsed.reportId || data?.reportId || null,
      data,
      warning: null
    };
  }

  return {
    loaded: false,
    source: circuitOpenTripped ? 'circuit-breaker-unreachable' : trippedNetworkError ? 'sandbox-unreachable' : 'http-error',
    reportUrl: parsed.originalRef,
    resolvedBaseUrl: parsed.resolvedBaseUrl || effectiveIqBaseUrl || null,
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

function componentMatchKeys(comp) {
  const keys = [];
  if (comp?.hash) keys.push(`hash:${String(comp.hash).trim().toLowerCase()}`);
  if (comp?.packageUrl) {
    const p = String(comp.packageUrl).trim();
    keys.push(`purl:${p.toLowerCase()}`);
    const basePurl = p.split(/[?#]/)[0].toLowerCase();
    if (basePurl) keys.push(`bpurl:${basePurl}`);
  }
  const { packageKey, version } = componentKeyAndVersion(comp);
  if (packageKey) {
    keys.push(`pkgver:${packageKey.toLowerCase()}@${String(version || '').toLowerCase()}`);
  }
  return keys;
}

function mergeIqRawAndPolicy(rawJson, policyJson) {
  if (!rawJson) return policyJson;
  if (!policyJson) return rawJson;
  const policyByKey = new Map();
  for (const c of policyJson.components || []) {
    for (const k of componentMatchKeys(c)) {
      if (!policyByKey.has(k)) policyByKey.set(k, c);
    }
  }
  const components = (rawJson.components || []).map((c) => {
    let pol = null;
    for (const k of componentMatchKeys(c)) {
      if (policyByKey.has(k)) {
        pol = policyByKey.get(k);
        break;
      }
    }
    if (!pol) return c;
    const rawViolations = Array.isArray(c.violations) && c.violations.length > 0 ? c.violations : null;
    const polViolations = Array.isArray(pol.violations) && pol.violations.length > 0 ? pol.violations : null;
    const mergedViolations = rawViolations || polViolations || [];
    const mergedPolicyData = c.policyData || pol.policyData || undefined;
    const mergedRemediation = c.remediation || pol.remediation || undefined;
    const mergedRemediationData = c.remediationData || pol.remediationData || undefined;
    const mergedSuggested = c.suggestedVersionChange || pol.suggestedVersionChange || undefined;
    const mergedRecVersions = c.recommendedVersions || pol.recommendedVersions || undefined;
    return {
      ...c,
      violations: mergedViolations,
      ...(mergedPolicyData ? { policyData: mergedPolicyData } : {}),
      ...(mergedRemediation ? { remediation: mergedRemediation } : {}),
      ...(mergedRemediationData ? { remediationData: mergedRemediationData } : {}),
      ...(mergedSuggested ? { suggestedVersionChange: mergedSuggested } : {}),
      ...(mergedRecVersions ? { recommendedVersions: mergedRecVersions } : {})
    };
  });
  return {
    ...rawJson,
    ...(policyJson.application && !rawJson.application ? { application: policyJson.application } : {}),
    ...(policyJson.reportTitle && !rawJson.reportTitle ? { reportTitle: policyJson.reportTitle } : {}),
    ...(policyJson.policyData && !rawJson.policyData ? { policyData: policyJson.policyData } : {}),
    components
  };
}

function componentKeyAndVersion(comp) {
  if (!comp || typeof comp !== 'object') return { packageKey: null, version: null, purl: null };
  const compId =
    comp.componentIdentifier ||
    comp.component_identifier ||
    comp.component?.componentIdentifier ||
    comp.component?.component_identifier ||
    null;
  const coords =
    compId?.coordinates ||
    comp.coordinates ||
    comp.component?.coordinates ||
    comp.artifact ||
    {};
  const format = String(compId?.format || comp.format || '').toLowerCase();
  const purlRaw =
    comp.packageUrl ||
    comp.package_url ||
    comp.purl ||
    comp.component?.packageUrl ||
    comp.component?.package_url ||
    comp.component?.purl ||
    null;
  const purl = typeof purlRaw === 'string' && purlRaw.trim() ? purlRaw.trim() : null;

  const groupId = coords.groupId || coords.group_id || coords.group || null;
  const artifactId = coords.artifactId || coords.artifact_id || null;
  const name = coords.name || comp.name || null;
  const namespace = coords.namespace || null;
  const packageId = coords.packageId || coords.package_id || null;

  let packageKey = null;
  if (groupId && artifactId) {
    packageKey = `${groupId}:${artifactId}`;
  } else if (name) {
    packageKey = namespace ? `${namespace}/${name}` : name;
  } else if (packageId) {
    packageKey = packageId;
  } else if (purl) {
    const m = purl.match(/^pkg:[^/]+\/([^@?#]+)/);
    if (m) {
      packageKey = format === 'maven' || purl.startsWith('pkg:maven/') ? m[1].replace('/', ':') : m[1];
    }
  } else if (typeof comp.displayName === 'string' && comp.displayName.trim()) {
    packageKey = comp.displayName.trim().split(/\s+/)[0];
  }

  let version = coords.version || comp.version || comp.installedVersion || comp.installed_version || comp.component?.version || null;
  if (!version && purl && purl.includes('@')) {
    version = extractVersionFromPurlSafe(purl) || decodeURIComponent(purl.split('@')[1].split(/[?#]/)[0]);
  }
  return { packageKey, version: version ? String(version).trim() : null, purl };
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
  for (const m of raw.matchAll(/,\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)\s*\)/g)) {
    out.push(m[1].trim());
  }
  // Inequality notation e.g. "< 2.15.4" or "<2.15.4"
  for (const m of raw.matchAll(/(?:^|[\s,&|])<\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/g)) {
    out.push(m[1].trim());
  }
  return out;
}

export function extractVersionsFromAdvisoryText(text) {
  const out = [];
  const raw = String(text || '');
  if (!raw) return out;
  const patterns = [
    /(?:fixed\s+in|patched\s+in|upgrade\s+to|update\s+to|suggested\s+version(?:\s+change)?|recommended(?:\s+non-breaking|\s+safe|\s+golden)?\s+version|golden\s+version|minimum\s+(?:fix|safe|fixed|remediation)(?:\s+version)?|remediat(?:e|ed)\s+(?:in|to|by))\s*(?:version\s*)?[v:=]?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi,
    /(?:upgrade|update|change(?:\s+version)?)\s+from\s+v?[0-9][^\s,;)]*\s+to\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi,
    /\bversions?\s*(?:>=|at\s+least)\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi,
    /\bversion\s*<\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)/gi,
    /\bv?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-][A-Za-z0-9._-]+)?)\s+(?:or\s+(?:later|higher|newer|above)|and\s+(?:later|higher|newer|above))/gi
  ];
  for (const re of patterns) {
    for (const m of raw.matchAll(re)) {
      const cleaned = m[1].replace(/[.,;:)]+$/, '').trim();
      if (isConcreteVersion(cleaned)) out.push(cleaned);
    }
  }
  return Array.from(new Set(out));
}

function collectAllPolicyViolationEntries(comp) {
  if (!comp || typeof comp !== 'object') return [];
  const list = [];
  if (Array.isArray(comp.violations)) list.push(...comp.violations);
  if (Array.isArray(comp.policyViolations)) list.push(...comp.policyViolations);
  if (Array.isArray(comp.policy_violations)) list.push(...comp.policy_violations);
  if (Array.isArray(comp.policyData?.policyViolations)) list.push(...comp.policyData.policyViolations);
  if (Array.isArray(comp.policy_data?.policy_violations)) list.push(...comp.policy_data.policy_violations);
  return list.filter((v) => v && typeof v === 'object');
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
    for (const cv of v?.constraintViolations || []) {
      for (const r of cv?.reasons || []) {
        out.push(...extractVersionsFromAdvisoryText([r?.reason, r?.summary].filter(Boolean).join(' ')));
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

/**
 * Extracts the target version from ANY Sonatype IQ `versionChanges[]` / `suggestedVersionChange`
 * entry across all official IQ Server REST API v2 DTOs:
 *   - `vc.data.component.componentIdentifier.coordinates.version` (Component Remediation API v2)
 *   - `vc.data.componentIdentifier.coordinates.version` (ApiSuggestedVersionChangeOptionDTO / Developer Priorities)
 *   - `vc.component.coordinates.version` (ApiBulkComponentRemediationDTO `remediationData.versionChanges[]`)
 *   - `vc.component.componentIdentifier.coordinates.version` / `vc.data.component.coordinates.version`
 *   - `vc.componentIdentifier.coordinates.version` / `vc.coordinates.version`
 *   - `packageUrl` on `vc.data.component`, `vc.data`, `vc.component`, or `vc`
 *   - Scalar fields (`version`, `targetVersion`, `suggestedVersion`, `recommendedVersion`, `toVersion`, `newVersion`, `componentVersion`)
 */
export function extractVersionFromIqChangeItem(vc, depth = 0) {
  if (vc == null || depth > 5) return null;
  if (typeof vc === 'string' || typeof vc === 'number') {
    const s = String(vc).trim();
    return isPlausiblePackageVersion(s) ? s : null;
  }
  if (typeof vc !== 'object') return null;

  const coordCandidates = [
    vc?.data?.component?.componentIdentifier?.coordinates?.version,
    vc?.data?.component?.coordinates?.version,
    vc?.data?.componentIdentifier?.coordinates?.version,
    vc?.data?.coordinates?.version,
    vc?.component?.componentIdentifier?.coordinates?.version,
    vc?.component?.coordinates?.version,
    vc?.componentIdentifier?.coordinates?.version,
    vc?.coordinates?.version,
    vc?.data?.component_identifier?.coordinates?.version,
    vc?.component_identifier?.coordinates?.version
  ];
  for (const cand of coordCandidates) {
    if (isPlausiblePackageVersion(cand)) return String(cand).trim();
  }

  const purlCandidates = [
    vc?.data?.component?.packageUrl,
    vc?.data?.component?.package_url,
    vc?.data?.packageUrl,
    vc?.data?.package_url,
    vc?.component?.packageUrl,
    vc?.component?.package_url,
    vc?.packageUrl,
    vc?.package_url,
    vc?.purl
  ];
  for (const purl of purlCandidates) {
    const pv = extractVersionFromPurlSafe(purl);
    if (pv) return pv;
  }

  const directProp = getCanonicalProp(vc, [
    'version',
    'targetVersion',
    'suggestedVersion',
    'recommendedVersion',
    'safeVersion',
    'fixedVersion',
    'toVersion',
    'newVersion',
    'componentVersion',
    'semver',
    'versionNumber',
    'identifier'
  ]);
  if (isPlausiblePackageVersion(directProp.value)) return String(directProp.value).trim();

  if (vc.data && typeof vc.data === 'object') {
    const dataProp = getCanonicalProp(vc.data, [
      'version',
      'targetVersion',
      'suggestedVersion',
      'recommendedVersion',
      'safeVersion',
      'componentVersion',
      'semver'
    ]);
    if (isPlausiblePackageVersion(dataProp.value)) return String(dataProp.value).trim();
  }

  const nestedProp = getCanonicalProp(vc, [
    'suggestedVersionChange',
    'versionChange',
    'targetComponent',
    'recommendedComponent',
    'upgradeTarget',
    'target'
  ]);
  if (nestedProp.value && typeof nestedProp.value === 'object') {
    const nested = extractVersionFromIqChangeItem(nestedProp.value, depth + 1);
    if (nested) return nested;
  }
  return null;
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
    if (typeof v === 'object') {
      const extracted = extractVersionFromIqChangeItem(v);
      if (extracted) versions.push(extracted);
      return;
    }
    const s = String(v).trim();
    if (!s) return;
    if (/[<\[,()]/.test(s)) {
      versions.push(...parseVersionFromRangeExpr(s));
    } else if (/^v?[0-9]+\.[0-9]/i.test(s)) {
      versions.push(s.replace(/^v(?=[0-9])/i, ''));
    }
  };
  pushVal(issue.minFixVersion);
  pushVal(issue.minimumFixVersion);
  pushVal(issue.suggestedVersionChange);
  pushVal(issue.suggestedVersion);
  pushVal(issue.recommendedVersion);
  pushVal(issue.remediationVersion);
  pushVal(issue.fixedVersion);
  pushVal(issue.fixedVersions);
  pushVal(issue.patchedVersion);
  pushVal(issue.patchedVersions);
  pushVal(issue.vulnerableVersionRange);
  pushVal(issue.vulnerableVersionRanges);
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
    issue.advisoryText,
    issue.customData?.remediation,
    issue.customData?.recommendation
  ]) {
    if (prose) versions.push(...extractVersionsFromAdvisoryText(prose));
  }
  const issueRemRoot = issue.remediation?.remediation || issue.remediation?.remediationData || issue.remediation || null;
  if (issueRemRoot && typeof issueRemRoot === 'object') {
    if (issueRemRoot.suggestedVersionChange) {
      const sv = extractVersionFromIqChangeItem(issueRemRoot.suggestedVersionChange);
      if (sv) versions.push(sv);
    }
    for (const vc of [
      ...(Array.isArray(issueRemRoot.versionChanges) ? issueRemRoot.versionChanges : []),
      ...(Array.isArray(issueRemRoot.suggestedVersionChanges) ? issueRemRoot.suggestedVersionChanges : [])
    ]) {
      const ver = extractVersionFromIqChangeItem(vc);
      if (ver) versions.push(ver);
    }
  }
  return Array.from(new Set(versions));
}

/**
 * Canonical Sonatype IQ Remediation & Suggested Version Change extractor supporting EVERY
 * IQ Server REST API v2 shape:
 *   - `remediation.suggestedVersionChange` (singular `ApiSuggestedVersionChangeOptionDTO`, incl. `isGolden`)
 *   - `remediation.versionChanges[]` & `remediation.suggestedVersionChanges[]`
 *   - `remediationData.versionChanges[]` & `remediationData.suggestedVersionChange` (Bulk API v2)
 *   - Keyed object maps (`remediation['next-no-violations']`, `remediation['recommended-non-breaking']`, etc.)
 *   - All types: `recommended-non-breaking-with-dependencies`, `recommended-non-breaking`,
 *     `next-no-violations-with-dependencies`, `next-no-violations`, `next-non-failing-with-dependencies`,
 *     `next-non-failing`, `next-no-security-violations*`, `inner-source-latest*`
 *   - Issue-level `customData.remediation`, `vulnerableVersionRange`, `fixedVersion(s)`, & advisory prose
 *   - Policy violations (`violations[]`, `policyViolations[]`, and `/policy` `policyData.policyViolations[]`)
 */
export function extractIqRemediationVersions(compOrRemObj, matchedIssue = null, { installedVersion = null, violations = [] } = {}) {
  const comp = compOrRemObj && typeof compOrRemObj === 'object' ? compOrRemObj : {};
  const remCandidates = [
    comp?.remediation?.remediation,
    comp?.remediation?.remediationData,
    comp?.remediation,
    comp?.remediationData,
    comp?.recommendedVersions,
    comp?.remediationVersions,
    comp
  ].filter((x) => x && typeof x === 'object');

  let suggestedVersionChange = null;
  let suggestedVersionChangeType = null;
  let suggestedVersionChangeIsGolden = false;
  let recommendedNonBreaking = null;
  let recommendedNonBreakingWithDependencies = null;
  let nextNoViolations = null;
  let nextNonFailing = null;
  let nextNoSecurityViolations = null;
  let nextNoSecurityViolationsWithDependencies = null;
  let nextNoViolationsWithDependencies = null;
  let nextNonFailingWithDependencies = null;
  let innerSourceLatest = null;
  let innerSourceLatestNonBreaking = null;
  const allCandidates = [];

  const classifyTypedVersion = (rawType, ver, { isGolden = false, isExplicitSuggested = false } = {}) => {
    if (!isConcreteVersion(ver)) return;
    const cleanVer = String(ver).trim();
    allCandidates.push(cleanVer);
    const type = String(rawType || '').trim().toLowerCase().replace(/[_\s]+/g, '-');
    if (isExplicitSuggested && !suggestedVersionChange) {
      suggestedVersionChange = cleanVer;
      if (type) suggestedVersionChangeType = type;
      if (isGolden) suggestedVersionChangeIsGolden = true;
    }
    if (type === 'recommended-non-breaking-with-dependencies' || (type.includes('recommended-non-breaking') && type.includes('dependenc'))) {
      if (!recommendedNonBreakingWithDependencies) recommendedNonBreakingWithDependencies = cleanVer;
    } else if (type === 'recommended-non-breaking' || type.includes('recommended-non-breaking')) {
      if (!recommendedNonBreaking) recommendedNonBreaking = cleanVer;
    } else if (type === 'inner-source-latest-non-breaking') {
      if (!innerSourceLatestNonBreaking) innerSourceLatestNonBreaking = cleanVer;
    } else if (type === 'inner-source-latest') {
      if (!innerSourceLatest) innerSourceLatest = cleanVer;
    } else if (type.includes('no-security-violations') && type.includes('dependenc')) {
      if (!nextNoSecurityViolationsWithDependencies) nextNoSecurityViolationsWithDependencies = cleanVer;
    } else if (type.includes('no-security-violations')) {
      if (!nextNoSecurityViolations) nextNoSecurityViolations = cleanVer;
    } else if (type === 'next-no-violations-with-dependencies' || type === 'next-no-violations-dependencies' || (type.includes('no-violations') && type.includes('dependenc'))) {
      if (!nextNoViolationsWithDependencies) nextNoViolationsWithDependencies = cleanVer;
    } else if (type === 'next-non-failing-with-dependencies' || type === 'next-non-failing-dependencies' || (type.includes('non-failing') && type.includes('dependenc'))) {
      if (!nextNonFailingWithDependencies) nextNonFailingWithDependencies = cleanVer;
    } else if (type === 'next-no-violations' || type.includes('no-violations') || type.includes('no-policy-violation')) {
      if (!nextNoViolations) nextNoViolations = cleanVer;
    } else if (type === 'next-non-failing' || type.includes('non-failing')) {
      if (!nextNonFailing) nextNonFailing = cleanVer;
    }
  };

  const seenRoots = new Set();
  for (const root of remCandidates) {
    if (seenRoots.has(root)) continue;
    seenRoots.add(root);

    // 1. Singular `suggestedVersionChange` (camelCase, snake_case, or drifted alias!)
    const svcProp = getCanonicalProp(root, [
      'suggestedVersionChange',
      'suggested_version_change',
      'recommendedVersionChange',
      'upgradeRecommendation',
      'preferredVersionChange'
    ]);
    if (svcProp.value != null) {
      const svc = svcProp.value;
      const sv = extractVersionFromIqChangeItem(svc);
      if (sv) {
        classifyTypedVersion(svc?.type || svc?.changeType || root.recommendationType || 'suggested-version-change', sv, {
          isGolden: Boolean(svc?.isGolden || svc?.is_golden || svc?.golden),
          isExplicitSuggested: true
        });
      }
    }
    const sugScalar = getCanonicalProp(root, ['suggestedVersion', 'suggested_version', 'recommendedVersion', 'recommended_version', 'safeVersion']);
    if (isPlausiblePackageVersion(sugScalar.value)) {
      classifyTypedVersion(root.recommendationType || 'suggested-version-change', sugScalar.value, {
        isExplicitSuggested: true
      });
    }
    const goldenScalar = getCanonicalProp(root, ['goldenVersion', 'golden_version']);
    if (isPlausiblePackageVersion(goldenScalar.value)) {
      classifyTypedVersion('recommended-non-breaking-with-dependencies', goldenScalar.value, {
        isGolden: true,
        isExplicitSuggested: !suggestedVersionChange
      });
    }

    // 2. Array forms (`versionChanges`, `version_changes`, `suggestedVersionChanges`, `remediationOptions`, etc.)
    const arrayKeySet = new Set([
      'version_changes',
      'suggested_version_changes',
      'remediation_options',
      'version_change_options',
      'recommended_version_changes',
      'upgrade_options',
      'candidate_versions'
    ]);
    for (const [rawKey, rawVal] of Object.entries(root)) {
      if (!Array.isArray(rawVal)) continue;
      const nk = normalizeFieldKey(rawKey);
      if (!arrayKeySet.has(nk)) continue;
      for (const vc of rawVal) {
        const ver = extractVersionFromIqChangeItem(vc);
        if (!ver) continue;
        classifyTypedVersion(vc?.type || vc?.changeType || vc?.change_type || vc?.strategy || '', ver, {
          isGolden: Boolean(vc?.isGolden || vc?.is_golden || vc?.golden),
          isExplicitSuggested: Boolean(vc?.isGolden || vc?.is_golden || nk === 'suggested_version_changes')
        });
      }
    }

    // 3. Keyed object-map forms (supports camelCase, kebab-case, snake_case via canonical normalization!)
    const keyedTypeMap = new Map([
      ['recommended_non_breaking_with_dependencies', 'recommended-non-breaking-with-dependencies'],
      ['recommended_non_breaking', 'recommended-non-breaking'],
      ['next_no_violations_with_dependencies', 'next-no-violations-with-dependencies'],
      ['next_no_violations_dependencies', 'next-no-violations-with-dependencies'],
      ['next_no_violations', 'next-no-violations'],
      ['next_non_failing_with_dependencies', 'next-non-failing-with-dependencies'],
      ['next_non_failing_dependencies', 'next-non-failing-with-dependencies'],
      ['next_non_failing', 'next-non-failing'],
      ['next_no_security_violations_with_dependencies', 'next-no-security-violations-with-dependencies'],
      ['next_no_security_violations', 'next-no-security-violations'],
      ['inner_source_latest_non_breaking', 'inner-source-latest-non-breaking'],
      ['inner_source_latest', 'inner-source-latest']
    ]);
    for (const [rawKey, rawVal] of Object.entries(root)) {
      if (rawVal == null) continue;
      const normType = keyedTypeMap.get(normalizeFieldKey(rawKey));
      if (!normType) continue;
      const ver = extractVersionFromIqChangeItem(rawVal);
      if (ver) classifyTypedVersion(normType, ver);
    }
  }

  for (const iv of extractFixedVersionsFromSecurityIssue(matchedIssue)) {
    allCandidates.push(iv);
  }
  const mergedViolations = [...collectAllPolicyViolationEntries(comp), ...(Array.isArray(violations) ? violations : [])];
  for (const pv of extractFixedVersionsFromPolicyViolations(mergedViolations)) {
    allCandidates.push(pv);
  }

  const effectiveInstalled = installedVersion || componentKeyAndVersion(comp).version || null;

  // 4. Tier-3 Bounded Structural Adaptation Fallback (0 LLM tokens):
  //    If an API version renamed or re-nested remediation fields outside all known Tier 1/2 DTOs,
  //    safely walk the component/remediation subtree under strict positive-context & negative-key guards!
  let schemaAdapted = false;
  let schemaAdaptationPaths = [];
  if (allCandidates.length === 0 && comp && typeof comp === 'object') {
    const adaptive = extractAdaptiveRemediationVersions(comp, { installedVersion: effectiveInstalled });
    if (adaptive.candidates.length > 0) {
      schemaAdapted = true;
      schemaAdaptationPaths = adaptive.paths;
      for (const v of adaptive.candidates) allCandidates.push(v);
      if (!suggestedVersionChange && adaptive.suggestedVersionChange) {
        suggestedVersionChange = adaptive.suggestedVersionChange;
        suggestedVersionChangeType = adaptive.suggestedVersionChangeType || 'schema-adapted';
        suggestedVersionChangeIsGolden = Boolean(adaptive.suggestedVersionChangeIsGolden);
      }
    }
  }

  const { minFixVersion, minSameMajorFixVersion, sortedCandidates } = computeMinFixVersions(allCandidates, effectiveInstalled);
  const uniqueAll = sortedCandidates.length > 0 ? sortedCandidates : Array.from(new Set(allCandidates.filter(isPlausiblePackageVersion)));

  // Populate canonical `suggestedVersionChange` from explicit IQ suggestion or best ranked IQ remediation option
  if (!suggestedVersionChange) {
    suggestedVersionChange =
      recommendedNonBreakingWithDependencies ||
      recommendedNonBreaking ||
      nextNoViolationsWithDependencies ||
      nextNoViolations ||
      nextNonFailingWithDependencies ||
      nextNonFailing ||
      nextNoSecurityViolationsWithDependencies ||
      nextNoSecurityViolations ||
      innerSourceLatestNonBreaking ||
      innerSourceLatest ||
      minSameMajorFixVersion ||
      minFixVersion ||
      null;
  }

  return {
    minFixVersion,
    minSameMajorFixVersion,
    suggestedVersionChange,
    suggestedVersionChangeType,
    suggestedVersionChangeIsGolden,
    recommendedNonBreaking,
    recommendedNonBreakingWithDependencies,
    nextNoViolations,
    nextNonFailing,
    nextNoSecurityViolations,
    nextNoSecurityViolationsWithDependencies,
    nextNoViolationsWithDependencies,
    nextNonFailingWithDependencies,
    innerSourceLatest,
    innerSourceLatestNonBreaking,
    allCandidates: uniqueAll,
    ...(schemaAdapted ? { schemaAdapted: true, schemaAdaptationPaths } : {})
  };
}

function extractRemediationVersions(comp, matchedIssue = null, installedVersion = null) {
  return extractIqRemediationVersions(comp, matchedIssue, { installedVersion });
}

function extractPolicyViolations(comp, targetCveUpper) {
  const out = [];
  for (const v of collectAllPolicyViolationEntries(comp)) {
    const reasons = [];
    let matchesCve = !targetCveUpper;
    for (const con of v.constraints || []) {
      for (const cond of con.conditions || []) {
        const text = [cond.conditionSummary, cond.conditionReason].filter(Boolean).join(': ');
        if (text) reasons.push(text);
        if (targetCveUpper && text.toUpperCase().includes(targetCveUpper)) matchesCve = true;
      }
    }
    // Official Sonatype IQ `/policy` report format: `constraintViolations[].reasons[].{ reason, reference }`
    for (const cv of v.constraintViolations || []) {
      for (const r of cv.reasons || []) {
        const refVal = r?.reference?.value ? String(r.reference.value) : '';
        const text = [r?.reason, refVal ? `(${refVal})` : ''].filter(Boolean).join(' ').trim();
        if (text) reasons.push(text);
        if (targetCveUpper && (text.toUpperCase().includes(targetCveUpper) || refVal.toUpperCase() === targetCveUpper)) {
          matchesCve = true;
        }
      }
    }
    if (Array.isArray(v.reasons)) {
      for (const r of v.reasons) {
        const s = typeof r === 'string' ? r : r?.reason || '';
        if (s) reasons.push(s);
        if (targetCveUpper && s.toUpperCase().includes(targetCveUpper)) matchesCve = true;
      }
    }
    const threatCat = String(v.policyThreatCategory || v.threatCategory || 'SECURITY').toUpperCase();
    if (matchesCve || threatCat === 'SECURITY') {
      out.push({
        policyName: v.policyName || v.name || 'Security Policy',
        threatLevel: v.policyThreatLevel ?? v.threatLevel ?? null,
        threatCategory: threatCat,
        action: v.policyAction || v.action || null,
        waived: Boolean(v.waived),
        grandfathered: Boolean(v.grandfathered),
        reasons
      });
    }
  }
  return out;
}

/**
 * Normalizes components across ALL Sonatype IQ JSON formats:
 *   - `/raw` & `/policy` reports (`components[]`, `reportData.components[]`, `matchSummary.components[]`)
 *   - Developer Priorities API (`priorities.results[]` or `results[]`)
 */
export function normalizeIqReportComponents(iqJson) {
  if (!iqJson || typeof iqJson !== 'object') return [];
  const { data: root } = unwrapPayloadEnvelopes(iqJson);
  const candidateRoot = root && typeof root === 'object' ? root : iqJson;
  const looksLikeIqComp = (el) =>
    Boolean(
      el &&
        typeof el === 'object' &&
        (el.componentIdentifier ||
          el.component_identifier ||
          el.packageUrl ||
          el.package_url ||
          el.purl ||
          el.securityData ||
          el.security_data ||
          el.securityIssues ||
          el.security_issues ||
          el.policyData ||
          el.policy_data ||
          el.remediation ||
          el.remediationData ||
          el.coordinates ||
          el.hash)
    );

  const arrHit = extractFirstMatchingArray(
    candidateRoot,
    ['components', 'results', 'items', 'entries', 'dependencies', 'artifacts', 'packages'],
    { itemPredicate: looksLikeIqComp }
  );

  const normalized = [];
  for (const raw of arrHit.items || []) {
    if (!raw || typeof raw !== 'object') continue;
    const secData = raw.securityData || raw.security_data || null;
    const directIssues = raw.securityIssues || raw.security_issues || raw.vulnerabilities || raw.findings || null;
    if (!secData && Array.isArray(directIssues)) {
      normalized.push({ ...raw, securityData: { securityIssues: directIssues } });
    } else if (secData && !secData.securityIssues && Array.isArray(secData.security_issues)) {
      normalized.push({ ...raw, securityData: { ...secData, securityIssues: secData.security_issues } });
    } else {
      normalized.push(raw);
    }
  }
  return normalized;
}

export function extractSecurityIssuesFromComponent(comp) {
  if (!comp || typeof comp !== 'object') return [];
  const directIssues =
    comp.securityData?.securityIssues ||
    comp.securityData?.security_issues ||
    comp.security_data?.security_issues ||
    comp.security_data?.securityIssues ||
    comp.securityIssues ||
    comp.security_issues ||
    comp.vulnerabilities ||
    comp.findings ||
    [];
  if (Array.isArray(directIssues) && directIssues.length > 0) {
    return directIssues.filter((i) => i && typeof i === 'object');
  }
  const derived = [];
  const seen = new Set();
  for (const pv of collectAllPolicyViolationEntries(comp)) {
    const threatLevel = pv.policyThreatLevel ?? pv.threatLevel ?? null;
    for (const cv of pv.constraintViolations || []) {
      for (const r of cv.reasons || []) {
        const refVal = String(r?.reference?.value || '').trim();
        const reasonText = String(r?.reason || '').trim();
        const cveMatches = [
          ...(refVal ? [refVal] : []),
          ...(reasonText.match(/\b(?:CVE-\d{4}-\d{4,}|SONATYPE-\d{4}-\d{3,})\b/gi) || [])
        ];
        for (const id of cveMatches) {
          const upper = id.toUpperCase();
          if (!/^(?:CVE-\d{4}-\d+|SONATYPE-\d{4}-\d+)$/.test(upper)) continue;
          if (seen.has(upper)) continue;
          seen.add(upper);
          derived.push({
            source: 'sonatype-iq-policy',
            reference: upper,
            cve: upper.startsWith('CVE-') ? upper : undefined,
            severity: threatLevel != null ? Number(threatLevel) : null,
            threatCategory: threatLevel >= 9 ? 'critical' : threatLevel >= 7 ? 'severe' : 'moderate',
            summary: reasonText || pv.policyName || 'Sonatype IQ Security Policy Violation'
          });
        }
      }
    }
    for (const con of pv.constraints || []) {
      for (const cond of con.conditions || []) {
        const text = [cond.conditionSummary, cond.conditionReason].filter(Boolean).join(': ');
        for (const id of text.match(/\b(?:CVE-\d{4}-\d{4,}|SONATYPE-\d{4}-\d{3,})\b/gi) || []) {
          const upper = id.toUpperCase();
          if (seen.has(upper)) continue;
          seen.add(upper);
          derived.push({
            source: 'sonatype-iq-policy',
            reference: upper,
            cve: upper.startsWith('CVE-') ? upper : undefined,
            severity: threatLevel != null ? Number(threatLevel) : null,
            threatCategory: threatLevel >= 9 ? 'critical' : threatLevel >= 7 ? 'severe' : 'moderate',
            summary: text
          });
        }
      }
    }
  }
  return derived;
}

const _iqBulkUnsupportedOrigins = new Set();
const _iqPrioritiesUnsupportedOrigins = new Set();

function getOriginKeySafe(url) {
  try {
    return new URL(url).origin.toLowerCase();
  } catch {
    return String(url || '').toLowerCase();
  }
}

function buildIqRemPayload(comp, { preferIdentifier = false } = {}) {
  // Official Sonatype IQ Component Remediation REST API v2 requires EITHER `componentIdentifier` OR `packageUrl`!
  if (preferIdentifier && comp.componentIdentifier) {
    return { componentIdentifier: comp.componentIdentifier };
  }
  if (comp.packageUrl) {
    return { packageUrl: comp.packageUrl };
  }
  if (comp.componentIdentifier) {
    return { componentIdentifier: comp.componentIdentifier };
  }
  if (comp.hash) {
    return { hash: comp.hash };
  }
  return null;
}

function inferStageFromReportMeta(iqJson, explicitStage = null) {
  if (explicitStage) return String(explicitStage).trim();
  const title = String(iqJson?.reportTitle || iqJson?.stage || '').toLowerCase();
  if (title.includes('stage-release') || title.includes('stage release')) return 'stage-release';
  if (title.includes('release')) return 'release';
  if (title.includes('develop')) return 'develop';
  if (title.includes('operate')) return 'operate';
  if (title.includes('source')) return 'source';
  return 'build';
}

/**
 * Queries the internal Sonatype IQ Server Component Remediation API v2
 * (`POST /api/v2/components/remediation/application/{internalId}/bulk` -> single fallback)
 * AND Developer Priorities API (`GET /api/v2/developer/priorities/app/{appPublicId}?includeRemediation=true`)
 * so Suggested Version Change & remediation paths are ALWAYS extracted even when `/raw` & `/policy`
 * omit embedded `remediation` blocks (as real Sonatype IQ Server does!).
 */
export async function queryIqComponentRemediation({
  iqServerUrl,
  applicationId,
  internalId: preResolvedInternalId = null,
  components = [],
  stage = 'build',
  scanId = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = Number(process.env.SONATYPE_IQ_TIMEOUT_MS || 10000),
  maxAttempts = 3,
  baseDelayMs = 250,
  maxDelayMs = 2500,
  signal = null,
  unreachableOrigins = null,
  purlCache = null,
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

  const headers = { ...buildAuthHeaders(env), 'Content-Type': 'application/json' };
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

  const uniqueComps = [];
  const seenKey = new Set();
  for (const c of components) {
    const purl = c.packageUrl || c.purl || null;
    const compId = c.componentIdentifier || c.iqComponentIdentifier || null;
    const hash = c.hash || c.iqComponentHash || null;
    const lookupKey = purl || (compId ? JSON.stringify(compId) : hash);
    if (!lookupKey || seenKey.has(lookupKey)) continue;
    seenKey.add(lookupKey);
    const cacheKey = `${cleanBase}::${stage}::${lookupKey}`;
    if (purlCache?.has(cacheKey)) {
      const cached = await purlCache.get(cacheKey);
      if (cached) {
        if (purl) resultsByPurl.set(purl, cached);
        resultsByPurl.set(lookupKey, cached);
      }
      continue;
    }
    uniqueComps.push({
      lookupKey,
      packageUrl: purl,
      componentIdentifier: compId,
      hash,
      packageKey: c.packageKey || null,
      installedVersion: c.installedVersion || compId?.coordinates?.version || null,
      cacheKey
    });
  }
  if (uniqueComps.length === 0) return resultsByPurl;

  const recordResult = (compEntry, extracted) => {
    const payload = {
      minFixVersion: extracted.minFixVersion,
      minSameMajorFixVersion: extracted.minSameMajorFixVersion,
      suggestedVersionChange: extracted.suggestedVersionChange,
      fixedVersions: extracted.allCandidates,
      recommendedVersions: extracted
    };
    if (compEntry.packageUrl) resultsByPurl.set(compEntry.packageUrl, payload);
    resultsByPurl.set(compEntry.lookupKey, payload);
    if (purlCache) purlCache.set(compEntry.cacheKey, payload);
  };

  const queryParams = `stageId=${encodeURIComponent(stage)}${scanId ? `&scanId=${encodeURIComponent(scanId)}` : ''}`;
  const iqOriginKey = getOriginKeySafe(cleanBase);
  const useOriginCapabilityCache = fetchImpl === globalThis.fetch;

  try {
    let internalId = preResolvedInternalId || null;
    if (!internalId) {
      const appResp = await resilientFetch(
        `${cleanBase}/api/v2/applications?publicId=${encodeURIComponent(applicationId)}`,
        { method: 'GET', headers }
      );
      if (appResp.ok) {
        const parsedApp = safeJsonParse(await appResp.text());
        const appJson = parsedApp.ok ? parsedApp.data : null;
        internalId = appJson?.applications?.[0]?.id || appJson?.data?.applications?.[0]?.id || appJson?.id || null;
      }
    }

    if (internalId) {
      // 1. Try 1-call Sonatype IQ Bulk Component Remediation API v2 first (supports both `remediationData` & `remediation`!)
      let bulkSucceeded = false;
      if (uniqueComps.length >= 1 && (!useOriginCapabilityCache || !_iqBulkUnsupportedOrigins.has(iqOriginKey))) {
        try {
          const reqComponents = uniqueComps
            .map((c) => buildIqRemPayload(c, { preferIdentifier: Boolean(!c.packageUrl && c.componentIdentifier) }))
            .filter(Boolean);
          const bulkResp = await resilientFetch(
            `${cleanBase}/api/v2/components/remediation/application/${encodeURIComponent(internalId)}/bulk?${queryParams}`,
            {
              method: 'POST',
              headers,
              body: JSON.stringify({ components: reqComponents })
            }
          );
          if (bulkResp.status === 404 || bulkResp.status === 405) {
            if (useOriginCapabilityCache) _iqBulkUnsupportedOrigins.add(iqOriginKey);
          } else if (bulkResp.ok) {
            const parsedBulk = safeJsonParse(await bulkResp.text());
            const bulkJson = parsedBulk.ok ? parsedBulk.data : null;
            const bulkArr = bulkJson
              ? extractFirstMatchingArray(bulkJson, ['remediations', 'results', 'components', 'items', 'data'])
              : { items: [] };
            const items = bulkArr.items || [];
            if (items.length > 0) {
              bulkSucceeded = true;
              for (let i = 0; i < items.length; i++) {
                const item = items[i];
                const itemKeys = new Set([
                  ...componentMatchKeys(item),
                  ...(item?.component ? componentMatchKeys(item.component) : [])
                ]);
                const matchedComp =
                  (itemKeys.size > 0 &&
                    uniqueComps.find((c) =>
                      componentMatchKeys({
                        packageUrl: c.packageUrl,
                        componentIdentifier: c.componentIdentifier,
                        hash: c.hash
                      }).some((k) => itemKeys.has(k))
                    )) ||
                  uniqueComps[i] ||
                  null;
                if (!matchedComp) continue;
                const extracted = extractIqRemediationVersions(item, null, {
                  installedVersion: matchedComp.installedVersion
                });
                if (extracted.allCandidates.length > 0) {
                  recordResult(matchedComp, extracted);
                }
              }
            }
          }
        } catch {
          // Older IQ Server without /bulk endpoint -> fall back cleanly to per-component POST
        }
      }

      // 2. Per-component Remediation API v2 fallback (with automatic packageUrl -> componentIdentifier retry!)
      const remainingAfterBulk = uniqueComps.filter(
        (c) => !resultsByPurl.has(c.lookupKey) && (!c.packageUrl || !resultsByPurl.has(c.packageUrl))
      );
      if (!bulkSucceeded || remainingAfterBulk.length > 0) {
        await mapWithConcurrency(remainingAfterBulk, 12, async (c) => {
          const fetchOne = async () => {
            const attempts = [];
            if (c.packageUrl) attempts.push({ packageUrl: c.packageUrl });
            if (c.componentIdentifier) attempts.push({ componentIdentifier: c.componentIdentifier });
            if (attempts.length === 0 && c.hash) attempts.push({ hash: c.hash });

            for (const bodyObj of attempts) {
              try {
                const remResp = await resilientFetch(
                  `${cleanBase}/api/v2/components/remediation/application/${encodeURIComponent(internalId)}?${queryParams}`,
                  {
                    method: 'POST',
                    headers,
                    body: JSON.stringify(bodyObj)
                  }
                );
                if (!remResp.ok) continue;
                const parsedRem = safeJsonParse(await remResp.text());
                if (!parsedRem.ok || !parsedRem.data) continue;
                const extracted = extractIqRemediationVersions(parsedRem.data, null, {
                  installedVersion: c.installedVersion
                });
                if (extracted.allCandidates.length > 0) {
                  return {
                    minFixVersion: extracted.minFixVersion,
                    minSameMajorFixVersion: extracted.minSameMajorFixVersion,
                    suggestedVersionChange: extracted.suggestedVersionChange,
                    fixedVersions: extracted.allCandidates,
                    recommendedVersions: extracted
                  };
                }
              } catch {
                // try next identifier format
              }
            }
            return null;
          };
          const hit = purlCache ? await withSingleFlight(purlCache, c.cacheKey, fetchOne) : await fetchOne();
          if (hit) {
            if (c.packageUrl) resultsByPurl.set(c.packageUrl, hit);
            resultsByPurl.set(c.lookupKey, hit);
          }
        });
      }
    }

    // 3. Secondary fallback: Sonatype IQ Developer Priorities API (`?includeRemediation=true`)
    //    for any still-unresolved components (returns `suggestedVersionChange` + `isGolden` directly!).
    const stillUnresolved = uniqueComps.filter(
      (c) => !resultsByPurl.has(c.lookupKey) && (!c.packageUrl || !resultsByPurl.has(c.packageUrl))
    );
    if (stillUnresolved.length > 0 && (!useOriginCapabilityCache || !_iqPrioritiesUnsupportedOrigins.has(iqOriginKey))) {
      try {
        const prioResp = await resilientFetch(
          `${cleanBase}/api/v2/developer/priorities/app/${encodeURIComponent(applicationId)}?includeRemediation=true&pageSize=200`,
          { method: 'GET', headers }
        );
        if (prioResp.status === 404 || prioResp.status === 405) {
          if (useOriginCapabilityCache) _iqPrioritiesUnsupportedOrigins.add(iqOriginKey);
        } else if (prioResp.ok) {
          const parsedPrio = safeJsonParse(await prioResp.text());
          const prioComps = parsedPrio.ok && parsedPrio.data ? normalizeIqReportComponents(parsedPrio.data) : [];
          for (const pComp of prioComps) {
            const pKeys = new Set(componentMatchKeys(pComp));
            const matched = stillUnresolved.find((u) => {
              const uKeys = componentMatchKeys({
                packageUrl: u.packageUrl,
                componentIdentifier: u.componentIdentifier,
                hash: u.hash
              });
              return uKeys.some((k) => pKeys.has(k));
            });
            if (!matched) continue;
            const extracted = extractIqRemediationVersions(pComp, null, {
              installedVersion: matched.installedVersion
            });
            if (extracted.allCandidates.length > 0) {
              recordResult(matched, extracted);
            }
          }
        }
      } catch {
        // non-fatal fallback
      }
    }
  } catch {
    // Circuit breaker state already updated by fetchWithResilience
  }
  return resultsByPurl;
}

/**
 * Enriches a fetched live Sonatype IQ report (`/raw` + `/policy`) in-place via the Sonatype IQ
 * Component Remediation API v2 & Developer Priorities API whenever vulnerable components lack
 * embedded `remediation` / `suggestedVersionChange` data. Makes ZERO extra HTTP calls when
 * remediation data is already present!
 */
export async function enrichIqReportWithRemediationApi(
  fetched,
  {
    targetCves = null,
    fetchImpl = globalThis.fetch,
    timeoutMs = Number(process.env.SONATYPE_IQ_TIMEOUT_MS || 10000),
    offline = false,
    unreachableOrigins = null,
    purlCache = null,
    signal = null,
    env = process.env
  } = {}
) {
  if (
    offline ||
    !fetched?.loaded ||
    fetched.source !== 'http-api' ||
    !fetched.data ||
    !fetched.resolvedBaseUrl ||
    !fetched.appPublicId ||
    typeof fetchImpl !== 'function'
  ) {
    return fetched;
  }

  const components = normalizeIqReportComponents(fetched.data);
  if (components.length === 0) return fetched;
  const targetCveSet =
    Array.isArray(targetCves) && targetCves.length > 0
      ? new Set(targetCves.map((c) => String(c || '').trim().toUpperCase()).filter(Boolean))
      : null;

  const compsNeedingRem = [];
  for (const comp of components) {
    const issues = extractSecurityIssuesFromComponent(comp);
    if (issues.length === 0) continue;
    const relevantIssues = targetCveSet
      ? issues.filter((iss) => {
          const ids = [iss.cve, iss.cveId, iss.reference, iss.id].filter(Boolean).map((x) => String(x).trim().toUpperCase());
          return ids.some((id) => targetCveSet.has(id));
        })
      : issues;
    if (relevantIssues.length === 0) continue;
    const compHasOwnRem = extractIqRemediationVersions(comp, null).allCandidates.length > 0;
    if (compHasOwnRem || relevantIssues.every((iss) => extractIqRemediationVersions(comp, iss).allCandidates.length > 0)) continue;
    const { packageKey, version, purl } = componentKeyAndVersion(comp);
    if (!purl && !comp.componentIdentifier && !comp.hash) continue;
    compsNeedingRem.push({
      comp,
      packageUrl: purl,
      componentIdentifier: comp.componentIdentifier || null,
      hash: comp.hash || null,
      packageKey,
      installedVersion: version
    });
  }

  if (compsNeedingRem.length === 0) return fetched;

  const remMap = await queryIqComponentRemediation({
    iqServerUrl: fetched.resolvedBaseUrl,
    applicationId: fetched.appPublicId,
    internalId: fetched.data?.application?.id || null,
    components: compsNeedingRem,
    stage: inferStageFromReportMeta(fetched.data),
    scanId: fetched.reportId || null,
    fetchImpl,
    timeoutMs,
    unreachableOrigins,
    purlCache,
    signal,
    env
  });

  if (remMap.size > 0) {
    for (const entry of compsNeedingRem) {
      const lookupKey = entry.packageUrl || (entry.componentIdentifier ? JSON.stringify(entry.componentIdentifier) : entry.hash);
      const hit = (entry.packageUrl && remMap.get(entry.packageUrl)) || (lookupKey && remMap.get(lookupKey)) || null;
      if (hit?.recommendedVersions) {
        entry.comp.recommendedVersions = {
          ...(entry.comp.recommendedVersions || {}),
          ...hit.recommendedVersions
        };
        if (hit.suggestedVersionChange && !entry.comp.suggestedVersionChange) {
          entry.comp.suggestedVersionChange = {
            type: hit.recommendedVersions.suggestedVersionChangeType || 'suggested-version-change',
            isGolden: Boolean(hit.recommendedVersions.suggestedVersionChangeIsGolden),
            version: hit.suggestedVersionChange
          };
        }
      }
    }
  }
  return fetched;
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
    iss.recommendation || iss.recommendationMarkdown || iss.remediationNote || iss.remediationSummary || iss.customData?.remediation || null;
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
    suggestedVersionChange: remediation?.suggestedVersionChange || null,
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
  const components = normalizeIqReportComponents(iqJson);

  let fallbackMatch = null;
  for (const comp of components) {
    const { packageKey: compPkg, version, purl } = componentKeyAndVersion(comp);
    const issues = extractSecurityIssuesFromComponent(comp);
    const matchedIssue = issues.find((iss) => {
      const ref = String(iss.reference || iss.id || '').toUpperCase();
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
        violations: [...violations, ...collectAllPolicyViolationEntries(comp)],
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
        componentIdentifier: comp.componentIdentifier || null,
        installedVersion: version,
        iqMinFixVersion: remediation.minFixVersion || null,
        iqMinSameMajorFixVersion: remediation.minSameMajorFixVersion || null,
        suggestedVersionChange: remediation.suggestedVersionChange || null,
        severity,
        cvss: Number.isFinite(cvss) ? cvss : null,
        cvssVector: advisory.cvssVector,
        cwe: advisory.cwe,
        status: advisory.status,
        advisoryUrl: advisory.advisoryUrl,
        advisory,
        directDependency,
        pathnames: Array.isArray(comp?.pathnames) ? comp.pathnames : Array.isArray(comp?.pathNames) ? comp.pathNames : [],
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
  const components = normalizeIqReportComponents(iqJson);
  const findings = [];
  for (const comp of components) {
    const { packageKey, version, purl } = componentKeyAndVersion(comp);
    const issues = extractSecurityIssuesFromComponent(comp);
    const remediation = extractRemediationVersions(comp);
    for (const iss of issues) {
      const issRem = extractRemediationVersions(comp, iss, version);
      findings.push({
        cveId: String(iss.cve || iss.cveId || iss.reference || iss.id || '').toUpperCase(),
        source: iss.source || 'sonatype-iq',
        packageKey,
        purl,
        installedVersion: version,
        iqMinFixVersion: issRem.minFixVersion || remediation.minFixVersion || null,
        iqMinSameMajorFixVersion: issRem.minSameMajorFixVersion || remediation.minSameMajorFixVersion || null,
        suggestedVersionChange: issRem.suggestedVersionChange || remediation.suggestedVersionChange || null,
        recommendedNonBreaking: issRem.recommendedNonBreaking || remediation.recommendedNonBreaking || null,
        recommendedNonBreakingWithDependencies:
          issRem.recommendedNonBreakingWithDependencies || remediation.recommendedNonBreakingWithDependencies || null,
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
 * once per unique report URL/path, querying Sonatype IQ Component Remediation API v2 /
 * Developer Priorities API automatically when `/raw` + `/policy` lack embedded remediation
 * suggestions, and merging CVE intelligence into each row.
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
  const purlRemCache = options.purlRemediationCache instanceof Map ? options.purlRemediationCache : new Map();
  const cvesByRef = new Map();
  for (const r of rowsNeedingFetch) {
    if (!cvesByRef.has(r.sonatypeIqReport)) cvesByRef.set(r.sonatypeIqReport, []);
    if (r.cveId) cvesByRef.get(r.sonatypeIqReport).push(r.cveId);
  }
  for (const res of fetchedList) {
    if (res.loaded) {
      reportsLoaded += 1;
      // Live IQ `/raw` + `/policy` reports do NOT embed `remediation.versionChanges` / `suggestedVersionChange`!
      // Enrich missing remediation versions via Component Remediation API v2 / Developer Priorities API
      // (makes ZERO extra HTTP calls if `/raw` + `/policy` already embed remediation versions!).
      if (res.source === 'http-api' && !options.offline) {
        await enrichIqReportWithRemediationApi(res, {
          targetCves: cvesByRef.get(res.reportUrl) || null,
          fetchImpl: options.fetchImpl ?? globalThis.fetch,
          timeoutMs: options.timeoutMs,
          offline: Boolean(options.offline),
          unreachableOrigins: options.unreachableOrigins,
          purlCache: purlRemCache,
          signal: options.signal,
          env: options.env ?? process.env
        });
      }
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
      iqSuggestedVersionChange:
        detail.suggestedVersionChange || detail.recommendedVersions?.suggestedVersionChange || row.iqSuggestedVersionChange || null,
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
