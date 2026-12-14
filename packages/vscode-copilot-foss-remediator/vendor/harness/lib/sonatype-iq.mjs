import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

function slugifyRef(ref) {
  return String(ref || 'iq-report')
    .replace(/^https?:\/\//i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100);
}

/**
 * Parses a Sonatype IQ report reference (UI link, REST API v2 URL, or local JSON file path)
 * and derives candidate REST API endpoints (`/raw` and `/policy`) when given a Nexus IQ UI URL.
 */
export function parseSonatypeIqRef(rawRef) {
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

  if (!/^https?:\/\//i.test(ref)) {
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
    parsed = new URL(ref);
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

  const origin = parsed.origin;
  const fullPathAndHash = `${parsed.pathname}${parsed.hash || ''}`;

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
    const rawUrl = `${origin}/api/v2/applications/${encodeURIComponent(appPublicId)}/reports/${encodeURIComponent(reportId)}/raw`;
    const policyUrl = `${origin}/api/v2/applications/${encodeURIComponent(appPublicId)}/reports/${encodeURIComponent(reportId)}/policy`;
    const candidates = ref.endsWith('/raw') || ref.endsWith('/policy')
      ? Array.from(new Set([ref, rawUrl, policyUrl]))
      : [rawUrl, policyUrl, ref];
    return {
      kind: 'http-iq',
      originalRef: ref,
      filePath: null,
      appPublicId,
      reportId,
      candidateUrls: candidates
    };
  }

  return {
    kind: 'http-generic',
    originalRef: ref,
    filePath: null,
    appPublicId: null,
    reportId: null,
    candidateUrls: [ref]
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

function resolveCachedFile(parsed, { iqReportMap = {}, cacheDir = process.env.SONATYPE_IQ_CACHE_DIR, baseDir = process.cwd() } = {}) {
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
  if (cacheDir && fs.existsSync(cacheDir)) {
    const candidates = [
      parsed.reportId ? path.join(cacheDir, `${parsed.reportId}.json`) : null,
      parsed.appPublicId && parsed.reportId
        ? path.join(cacheDir, `${parsed.appPublicId}-${parsed.reportId}.json`)
        : null,
      path.join(cacheDir, `${slugifyRef(parsed.originalRef)}.json`)
    ].filter(Boolean);
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
  }
  return null;
}

/**
 * Fetches or loads a Sonatype IQ report JSON with deduplication, offline/cache support,
 * corporate auth env vars (SONATYPE_IQ_USER/SONATYPE_IQ_PASSWORD or SONATYPE_IQ_TOKEN),
 * and graceful fallback when unreachable or unauthenticated.
 */
export async function fetchSonatypeIqReport(
  rawRef,
  {
    iqReportMap = {},
    cacheDir = process.env.SONATYPE_IQ_CACHE_DIR,
    baseDir = process.cwd(),
    fetchImpl = globalThis.fetch,
    timeoutMs = 15000,
    env = process.env,
    cache = null
  } = {}
) {
  const parsed = parseSonatypeIqRef(rawRef);
  if (!parsed) {
    return { loaded: false, source: 'invalid', reportUrl: rawRef || null, data: null, warning: 'Empty Sonatype IQ reference' };
  }

  if (cache && cache.has(parsed.originalRef)) {
    return cache.get(parsed.originalRef);
  }

  const localPath = resolveCachedFile(parsed, { iqReportMap, cacheDir, baseDir });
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

  if (typeof fetchImpl !== 'function') {
    const res = {
      loaded: false,
      source: 'no-fetch',
      reportUrl: parsed.originalRef,
      data: null,
      warning: 'HTTP fetch unavailable; provide a local Sonatype IQ JSON export or SONATYPE_IQ_CACHE_DIR.'
    };
    if (cache) cache.set(parsed.originalRef, res);
    return res;
  }

  const headers = buildAuthHeaders(env);
  const errors = [];
  let mergedRaw = null;
  let mergedPolicy = null;

  for (const url of parsed.candidateUrls) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let resp;
      try {
        resp = await fetchImpl(url, { method: 'GET', headers, signal: controller.signal });
      } finally {
        clearTimeout(timer);
      }

      if (resp.status === 401 || resp.status === 403) {
        errors.push(`${url}: HTTP ${resp.status} (set SONATYPE_IQ_USER + SONATYPE_IQ_PASSWORD or SONATYPE_IQ_TOKEN)`);
        break;
      }
      if (!resp.ok) {
        errors.push(`${url}: HTTP ${resp.status}`);
        continue;
      }
      const ct = String(resp.headers?.get?.('content-type') || '');
      const text = await resp.text();
      if (!ct.includes('json') && !text.trim().startsWith('{') && !text.trim().startsWith('[')) {
        errors.push(`${url}: returned non-JSON content`);
        continue;
      }
      const json = JSON.parse(text);
      if (url.endsWith('/policy')) {
        mergedPolicy = json;
      } else {
        mergedRaw = json;
      }
      if (mergedRaw && (mergedPolicy || parsed.candidateUrls.length === 1)) break;
    } catch (err) {
      errors.push(`${url}: ${err.name === 'AbortError' ? `timeout after ${timeoutMs}ms` : err.message}`);
    }
  }

  if (mergedRaw || mergedPolicy) {
    const data = mergeIqRawAndPolicy(mergedRaw, mergedPolicy);
    const res = {
      loaded: true,
      source: 'http-api',
      reportUrl: parsed.originalRef,
      appPublicId: parsed.appPublicId,
      reportId: parsed.reportId,
      data,
      warning: null
    };
    if (cache) cache.set(parsed.originalRef, res);
    return res;
  }

  const res = {
    loaded: false,
    source: 'http-error',
    reportUrl: parsed.originalRef,
    appPublicId: parsed.appPublicId,
    reportId: parsed.reportId,
    data: null,
    warning: `Could not fetch Sonatype IQ report (${parsed.originalRef}): ${errors.join(' | ')}`
  };
  if (cache) cache.set(parsed.originalRef, res);
  return res;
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

function extractRemediationVersions(comp) {
  const versionChanges = comp?.remediation?.versionChanges || comp?.versionChanges || [];
  let nextNoViolations = null;
  let nextNonFailing = null;
  const allCandidates = [];

  for (const vc of versionChanges) {
    const targetComp = vc?.data?.component || vc?.component || {};
    const { version } = componentKeyAndVersion(targetComp);
    if (!version) continue;
    allCandidates.push(version);
    const type = String(vc.type || '').toLowerCase();
    if (type.includes('no-violations') && !nextNoViolations) nextNoViolations = version;
    if (type.includes('non-failing') && !nextNonFailing) nextNonFailing = version;
  }

  return {
    nextNoViolations,
    nextNonFailing,
    allCandidates: Array.from(new Set(allCandidates))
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
      const remediation = extractRemediationVersions(comp);
      const cvss = matchedIssue?.severity != null ? Number(matchedIssue.severity) : null;
      const severity = mapCvssOrThreatToSeverity(cvss, matchedIssue?.threatCategory);
      const depData = comp?.dependencyData || {};
      const directDependency =
        typeof depData.directDependency === 'boolean' ? depData.directDependency : null;

      return {
        found: true,
        cveId: targetCve || matchedIssue?.reference || null,
        source: matchedIssue?.source || 'sonatype-iq',
        packageKey: compPkg,
        purl,
        installedVersion: version,
        severity,
        cvss: Number.isFinite(cvss) ? cvss : null,
        cvssVector: matchedIssue?.cvssVector || null,
        cwe: matchedIssue?.cwe || null,
        status: matchedIssue?.status || null,
        advisoryUrl: matchedIssue?.url || null,
        directDependency,
        pathnames: Array.isArray(comp?.pathnames) ? comp.pathnames : [],
        parentComponentPurls: Array.isArray(depData.parentComponentPurls) ? depData.parentComponentPurls : [],
        policyViolations: violations,
        recommendedVersions: remediation,
        reportUrl: reportUrl || iqJson?.reportHtmlUrl || null
      };
    }
  }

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
      findings.push({
        cveId: String(iss.reference || '').toUpperCase(),
        source: iss.source || 'sonatype-iq',
        packageKey,
        purl,
        installedVersion: version,
        cvss: iss.severity != null ? Number(iss.severity) : null,
        severity: mapCvssOrThreatToSeverity(iss.severity, iss.threatCategory) || 'UNKNOWN',
        cwe: iss.cwe || null,
        directDependency: typeof comp?.dependencyData?.directDependency === 'boolean'
          ? comp.dependencyData.directDependency
          : null,
        nextNoViolations: remediation.nextNoViolations,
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
  const cache = new Map();
  const warnings = [];
  const uniqueRefs = Array.from(
    new Set((rows || []).map((r) => r.sonatypeIqReport).filter(Boolean))
  );

  let reportsLoaded = 0;
  for (const ref of uniqueRefs) {
    const res = await fetchSonatypeIqReport(ref, { ...options, cache });
    if (res.loaded) reportsLoaded += 1;
    else if (res.warning) warnings.push(res.warning);
  }

  let cvesEnriched = 0;
  const enrichedRows = (rows || []).map((row) => {
    if (!row.sonatypeIqReport) return row;
    const fetched = cache.get(row.sonatypeIqReport);
    if (!fetched?.loaded || !fetched.data) {
      return row;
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
      packageKey: row.packageKey || detail.packageKey,
      installedVersion: row.installedVersion || detail.installedVersion,
      fixedVersions: mergedFixed.length > 0 ? mergedFixed : row.fixedVersions,
      severity: row.severity || detail.severity,
      cvss: row.cvss ?? detail.cvss,
      iqDetail: detail
    };
  });

  return {
    rows: enrichedRows,
    iqSummary: {
      reportsReferenced: uniqueRefs.length,
      reportsLoaded,
      cvesEnriched,
      warnings
    }
  };
}
