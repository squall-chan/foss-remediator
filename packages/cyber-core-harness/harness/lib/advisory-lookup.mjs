import fs from 'node:fs';
import path from 'node:path';
import { compareVersions, loadCatalogData } from './sca-normalizer.mjs';
import { readTtlDiskCache, withSingleFlight, writeTtlDiskCache } from './perf-cache.mjs';
import { fetchWithResilience } from './resilience.mjs';

const ADVISORY_TTL_MS = 24 * 60 * 60 * 1000; // 24h persistent disk TTL for external advisories / KEV / EPSS
const _kevFileSetCache = new Map(); // path -> { mtimeMs, set }

/**
 * Top 5 Most Reliable External Sources (Principle #2 / GR-009):
 * Queried ONLY when internal Nexus / Artifactory servers cannot supply a qualifying fix
 * meeting the Sonatype IQ advisory minimum requirement. External fixes are strictly record-only.
 */
export const TOP_5_RELIABLE_EXTERNAL_SOURCES = Object.freeze([
  Object.freeze({
    rank: 1,
    id: 'osv.dev',
    name: 'OSV.dev (Google Open Source Vulnerabilities)',
    kind: 'advisory',
    url: 'https://api.osv.dev'
  }),
  Object.freeze({
    rank: 2,
    id: 'nvd.nist.gov',
    name: 'NVD CVE API v2 (NIST)',
    kind: 'advisory',
    url: 'https://services.nvd.nist.gov'
  }),
  Object.freeze({
    rank: 3,
    id: 'github.com/advisories',
    name: 'GitHub Security Advisories (GHSA)',
    kind: 'advisory',
    url: 'https://api.github.com/advisories'
  }),
  Object.freeze({
    rank: 4,
    id: 'cisa.gov/kev',
    name: 'CISA Known Exploited Vulnerabilities (KEV)',
    kind: 'threat-intel',
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
  }),
  Object.freeze({
    rank: 5,
    id: 'canonical-upstream-registries',
    name: 'Canonical Upstream Package Registries (Maven Central, npmjs, PyPI, Go Proxy, NuGet, crates.io, RubyGems, Packagist)',
    kind: 'registry',
    url: 'https://repo1.maven.org/maven2'
  })
]);

function getCachedKevSet(kevPath) {
  if (!kevPath || !fs.existsSync(kevPath)) return null;
  const st = fs.statSync(kevPath);
  const hit = _kevFileSetCache.get(kevPath);
  if (hit && Math.abs(hit.mtimeMs - st.mtimeMs) < 1) return hit.set;
  const parsed = JSON.parse(fs.readFileSync(kevPath, 'utf8'));
  const list = Array.isArray(parsed?.vulnerabilities)
    ? parsed.vulnerabilities.map((v) => String(v.cveID || v.cveId || '').toUpperCase())
    : Array.isArray(parsed)
      ? parsed.map((v) => String(v).toUpperCase())
      : [];
  const set = new Set(list);
  _kevFileSetCache.set(kevPath, { mtimeMs: st.mtimeMs, set });
  return set;
}

function mapOsvEcosystem(ecosystem) {
  const eco = String(ecosystem || '').toLowerCase();
  if (eco === 'java-maven' || eco === 'java-gradle') return 'Maven';
  if (eco === 'node-npm') return 'npm';
  if (eco === 'python-pip') return 'PyPI';
  if (eco === 'go-mod') return 'Go';
  if (eco === 'rust-cargo') return 'crates.io';
  if (eco === 'dotnet-nuget') return 'NuGet';
  if (eco === 'ruby-bundler') return 'RubyGems';
  if (eco === 'php-composer') return 'Packagist';
  return null;
}

/**
 * Extracts fixed versions and references from an OSV.dev vulnerability JSON document.
 */
export function parseOsvAdvisory(osvJson, { packageKey = null, ecosystem = null } = {}) {
  if (!osvJson || typeof osvJson !== 'object') return null;
  const targetEco = mapOsvEcosystem(ecosystem);
  const targetPkgLower = packageKey ? String(packageKey).toLowerCase() : null;
  const fixedVersions = new Set();
  let matchedPackage = null;

  const vulnerableSymbols = new Set();
  const importPrefixes = new Set();
  for (const aff of osvJson.affected || []) {
    const pkgName = aff.package?.name || null;
    const pkgEco = aff.package?.ecosystem || null;
    const ecoMatch = !targetEco || !pkgEco || pkgEco.toLowerCase() === targetEco.toLowerCase();
    const pkgMatch =
      !targetPkgLower ||
      !pkgName ||
      pkgName.toLowerCase() === targetPkgLower ||
      (targetPkgLower.includes(':') && pkgName.toLowerCase() === targetPkgLower.split(':')[1]);

    if (!ecoMatch || !pkgMatch) continue;
    if (pkgName && !matchedPackage) matchedPackage = pkgName;

    for (const impEntry of aff.ecosystem_specific?.imports || []) {
      if (impEntry?.path) importPrefixes.add(String(impEntry.path).trim());
      for (const sym of impEntry?.symbols || []) {
        if (sym) vulnerableSymbols.add(String(sym).trim());
      }
    }

    for (const range of aff.ranges || []) {
      for (const ev of range.events || []) {
        if (ev.fixed) fixedVersions.add(String(ev.fixed).trim());
      }
    }
  }

  // Fallback: if strict filter found nothing, collect any fixed versions from the advisory
  if (fixedVersions.size === 0) {
    for (const aff of osvJson.affected || []) {
      for (const range of aff.ranges || []) {
        for (const ev of range.events || []) {
          if (ev.fixed) fixedVersions.add(String(ev.fixed).trim());
        }
      }
    }
  }

  const references = (osvJson.references || []).map((r) => r.url).filter(Boolean).slice(0, 6);
  const severityEntry = (osvJson.severity || [])[0] || null;
  const cweIds = Array.isArray(osvJson.database_specific?.cwe_ids) ? osvJson.database_specific.cwe_ids : [];
  const fullDesc = osvJson.details || osvJson.summary || null;

  return {
    source: 'osv.dev',
    cveId: osvJson.id || null,
    summary: fullDesc ? String(fullDesc).slice(0, 1200) : null,
    cweId: cweIds[0] || null,
    cweIds,
    packageKey: matchedPackage || packageKey,
    fixedVersions: Array.from(fixedVersions).sort(compareVersions),
    importPrefixes: Array.from(importPrefixes),
    vulnerableSymbols: Array.from(vulnerableSymbols),
    severityVector: severityEntry?.score || null,
    references
  };
}

/**
 * Extracts summary, CVSS score, and CPE versionEndExcluding fix hints from NVD CVE API v2 JSON.
 */
export function parseNvdAdvisory(nvdJson) {
  const vuln = nvdJson?.vulnerabilities?.[0]?.cve;
  if (!vuln) return null;

  const fixedVersions = new Set();
  for (const cfg of vuln.configurations || []) {
    for (const node of cfg.nodes || []) {
      for (const match of node.cpeMatch || []) {
        if (match.vulnerable && match.versionEndExcluding) {
          fixedVersions.add(String(match.versionEndExcluding).trim());
        }
      }
    }
  }

  const cvss31 = vuln.metrics?.cvssMetricV31?.[0]?.cvssData;
  const cvss30 = vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
  const metric = cvss31 || cvss30 || null;
  const desc = (vuln.descriptions || []).find((d) => d.lang === 'en')?.value || null;
  const cweIds = Array.from(
    new Set(
      (vuln.weaknesses || [])
        .flatMap((w) => w.description || [])
        .map((d) => String(d.value || '').trim())
        .filter((v) => /^CWE-\d+$/i.test(v))
    )
  );
  const references = (vuln.references || []).map((r) => r.url).filter(Boolean).slice(0, 6);

  return {
    source: 'nvd.nist.gov',
    cveId: vuln.id || null,
    summary: desc ? desc.slice(0, 1200) : null,
    cweId: cweIds[0] || null,
    cweIds,
    cvss: metric?.baseScore ?? null,
    severity: metric?.baseSeverity ? String(metric.baseSeverity).toUpperCase() : null,
    fixedVersions: Array.from(fixedVersions).sort(compareVersions),
    references
  };
}

/**
 * Extracts fixed versions, severity, CVSS, and references from GitHub Security Advisories (GHSA)
 * REST API (`GET https://api.github.com/advisories?cve_id=<CVE>`). Top-5 Reliable Source #3.
 */
export function parseGhsaAdvisory(ghsaJson, { packageKey = null, ecosystem = null } = {}) {
  const list = Array.isArray(ghsaJson) ? ghsaJson : ghsaJson ? [ghsaJson] : [];
  if (list.length === 0) return null;
  const targetEco = mapOsvEcosystem(ecosystem);
  const targetPkgLower = packageKey ? String(packageKey).toLowerCase() : null;
  const fixedVersions = new Set();
  const references = new Set();
  let summary = null;
  let severity = null;
  let cvss = null;
  let matchedPackage = null;
  let cveId = null;

  for (const adv of list) {
    if (!adv || typeof adv !== 'object') continue;
    if (!cveId && adv.cve_id) cveId = String(adv.cve_id).toUpperCase();
    if (!summary && (adv.summary || adv.description)) {
      summary = String(adv.summary || adv.description).slice(0, 1200);
    }
    if (!severity && adv.severity) severity = String(adv.severity).toUpperCase();
    if (cvss == null && adv.cvss?.score != null) cvss = Number(adv.cvss.score);
    if (adv.html_url) references.add(adv.html_url);
    for (const ref of adv.references || []) {
      if (typeof ref === 'string') references.add(ref);
      else if (ref?.url) references.add(ref.url);
    }

    for (const vuln of adv.vulnerabilities || []) {
      const pkgName = vuln.package?.name || null;
      const pkgEco = vuln.package?.ecosystem || null;
      const ecoMatch = !targetEco || !pkgEco || pkgEco.toLowerCase() === targetEco.toLowerCase();
      const pkgMatch =
        !targetPkgLower ||
        !pkgName ||
        pkgName.toLowerCase() === targetPkgLower ||
        (targetPkgLower.includes(':') && pkgName.toLowerCase() === targetPkgLower.split(':')[1]);
      if (!ecoMatch || !pkgMatch) continue;
      if (pkgName && !matchedPackage) matchedPackage = pkgName;
      if (vuln.first_patched_version) fixedVersions.add(String(vuln.first_patched_version).trim());
    }
  }

  // Fallback: if strict eco/pkg filter returned no patched versions, collect any first_patched_version
  if (fixedVersions.size === 0) {
    for (const adv of list) {
      for (const vuln of adv?.vulnerabilities || []) {
        if (vuln?.first_patched_version) fixedVersions.add(String(vuln.first_patched_version).trim());
      }
    }
  }

  return {
    source: 'github.com/advisories',
    cveId,
    summary,
    severity,
    cvss,
    packageKey: matchedPackage || packageKey,
    fixedVersions: Array.from(fixedVersions).filter(Boolean).sort(compareVersions),
    references: Array.from(references).filter(Boolean).slice(0, 6)
  };
}

function loadCachedAdvisory(cveId, { advisoryMap = {}, cacheDir = process.env.FOSS_ADVISORY_CACHE_DIR, baseDir = process.cwd() } = {}) {
  const upper = String(cveId || '').toUpperCase();
  const mapped = advisoryMap?.[upper] || advisoryMap?.[cveId];
  if (mapped) {
    if (typeof mapped === 'object' && mapped !== null) return { data: mapped, source: 'advisory-map' };
    const abs = path.resolve(baseDir, String(mapped));
    if (fs.existsSync(abs)) {
      return { data: JSON.parse(fs.readFileSync(abs, 'utf8')), source: 'advisory-map-file' };
    }
  }
  if (cacheDir && fs.existsSync(cacheDir)) {
    const file = path.join(cacheDir, `${upper}.json`);
    if (fs.existsSync(file)) {
      return { data: JSON.parse(fs.readFileSync(file, 'utf8')), source: 'advisory-cache' };
    }
  }
  return null;
}

/**
 * Step 1 of the remediation strategy:
 * Queries reliable external advisory sources (OSV.dev + NVD CVE API v2) first, merges with
 * local air-gapped catalog & Sonatype IQ recommendations, and gracefully falls back offline
 * without blocking remediation.
 */
/**
 * Fault-tolerant CISA KEV + FIRST EPSS threat-intelligence enrichment.
 * Honors corporate air-gapped environments: uses offline cache/files first, only calls external APIs
 * when `allowNetwork` is enabled, uses short timeouts, and NEVER throws on network failure.
 */
export async function lookupKevAndEpss(
  cveId,
  {
    catalogEntry = null,
    kevFile = process.env.FOSS_KEV_FILE || null,
    kevSet = null,
    cacheDir = process.env.FOSS_ADVISORY_CACHE_DIR,
    allowNetwork = false,
    fetchImpl = globalThis.fetch,
    timeoutMs = 5000,
    circuitBreaker = null,
    signal = null,
    env = process.env,
    cache = null
  } = {}
) {
  const upper = String(cveId || '').trim().toUpperCase();
  const warnings = [];
  let kev = Boolean(catalogEntry?.kev);
  let kevSource = catalogEntry?.kev ? 'local-catalog' : 'default';
  let epss = catalogEntry?.epss ?? null;
  let epssPercentile = null;
  let epssSource = catalogEntry?.epss != null ? 'local-catalog' : 'unavailable';

  // 1. Offline CISA KEV check (explicit set, FOSS_KEV_FILE, or cacheDir/kev.json)
  if (kevSet && typeof kevSet.has === 'function') {
    if (kevSet.has(upper)) {
      kev = true;
      kevSource = 'kev-set';
    }
  } else {
    const kevPath = kevFile || (cacheDir ? path.join(cacheDir, 'kev.json') : null);
    if (kevPath && fs.existsSync(kevPath)) {
      try {
        const loadedKevSet = getCachedKevSet(kevPath);
        if (loadedKevSet?.has(upper)) {
          kev = true;
          kevSource = 'cisa-kev-local';
        }
      } catch (err) {
        warnings.push(`Failed to read local KEV file (${kevPath}): ${err.message}`);
      }
    }
  }

  const liveEnabled = Boolean(allowNetwork || env.FOSS_ENABLE_LIVE_ADVISORY === 'true');
  if (liveEnabled && typeof fetchImpl === 'function') {
    // 2. Live FIRST EPSS API (check batch-prefetched / single-flight cache first, honoring batch-miss sentinels!)
    const epssCacheKey = `__epss__::${upper}`;
    const cachedEpss = cache?.get(epssCacheKey) || readTtlDiskCache(cacheDir, 'epss', upper, { ttlMs: ADVISORY_TTL_MS });
    if (cachedEpss && (cachedEpss.epss != null || cachedEpss.source === 'first.org-epss-batch-miss' || cachedEpss.notFound)) {
      if (cachedEpss.epss != null) {
        epss = Number(cachedEpss.epss);
        epssPercentile = cachedEpss.percentile != null ? Number(cachedEpss.percentile) : null;
      }
      epssSource = cachedEpss.source || 'first.org-epss';
    } else {
      try {
        const fetched = await withSingleFlight(cache, epssCacheKey, async () => {
          const resp = await fetchWithResilience(
            `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(upper)}`,
            { method: 'GET', headers: { Accept: 'application/json' } },
            { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 200, maxDelayMs: 1500, circuitBreaker, signal }
          );
          if (!resp.ok) {
            return { _error: `FIRST EPSS returned HTTP ${resp.status} for ${upper}` };
          }
          const json = JSON.parse(await resp.text());
          const entry = json?.data?.[0];
          if (entry && entry.epss != null) {
            const val = {
              epss: Number(entry.epss),
              percentile: entry.percentile != null ? Number(entry.percentile) : null,
              source: 'first.org-epss'
            };
            writeTtlDiskCache(cacheDir, 'epss', upper, val, { ttlMs: ADVISORY_TTL_MS });
            return val;
          }
          return { epss: null };
        });
        if (fetched?._error) {
          warnings.push(fetched._error);
        } else if (fetched && fetched.epss != null) {
          epss = fetched.epss;
          epssPercentile = fetched.percentile ?? null;
          epssSource = fetched.source || 'first.org-epss';
        }
      } catch (err) {
        warnings.push(`FIRST EPSS unavailable (${err.name === 'AbortError' ? 'timeout' : err.message}); using catalog fallback`);
      }
    }

    // 3. Live CISA KEV catalog (single-flight coalesced + TTL disk cached — fetched at most ONCE across all concurrent workers!)
    if (!kev && kevSource === 'default') {
      try {
        const liveKevSet = await withSingleFlight(cache, '__cisa_kev_set__', async () => {
          const diskKev = readTtlDiskCache(cacheDir, 'kev', 'cisa-kev-live', { ttlMs: ADVISORY_TTL_MS });
          if (Array.isArray(diskKev)) {
            return new Set(diskKev);
          }
          const resp = await fetchWithResilience(
            'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            { method: 'GET', headers: { Accept: 'application/json' } },
            { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 250, maxDelayMs: 2000, circuitBreaker, signal }
          );
          if (resp.ok) {
            const json = JSON.parse(await resp.text());
            const ids = (json?.vulnerabilities || []).map((v) => String(v.cveID || '').toUpperCase()).filter(Boolean);
            writeTtlDiskCache(cacheDir, 'kev', 'cisa-kev-live', ids, { ttlMs: ADVISORY_TTL_MS });
            return new Set(ids);
          }
          warnings.push(`CISA KEV feed returned HTTP ${resp.status}`);
          return null;
        });
        if (liveKevSet?.has(upper)) {
          kev = true;
          kevSource = 'cisa-kev-live';
        }
      } catch (err) {
        warnings.push(`CISA KEV unavailable (${err.name === 'AbortError' ? 'timeout' : err.message}); using catalog fallback`);
      }
    }
  }

  return { kev, kevSource, epss, epssPercentile, epssSource, warnings };
}

export async function lookupReliableCveFix(
  cveId,
  {
    packageKey = null,
    ecosystem = null,
    overlayDir = null,
    advisoryMap = {},
    kevFile = process.env.FOSS_KEV_FILE || null,
    kevSet = null,
    cacheDir = process.env.FOSS_ADVISORY_CACHE_DIR,
    baseDir = process.cwd(),
    allowNetwork = false,
    fetchImpl = globalThis.fetch,
    timeoutMs = 8000,
    circuitBreaker = null,
    signal = null,
    env = process.env,
    cache = null
  } = {}
) {
  const upper = String(cveId || '').trim().toUpperCase();
  const cacheKey = `${upper}::${packageKey || ''}::${ecosystem || ''}`;

  return withSingleFlight(cache, cacheKey, async () => {
    const diskCached =
      !advisoryMap?.[upper] && cacheDir
        ? readTtlDiskCache(cacheDir, 'advisory', cacheKey, { ttlMs: ADVISORY_TTL_MS })
        : null;
    if (diskCached) return diskCached;

    const { cveCatalog } = loadCatalogData(overlayDir);
  const catalogEntry = cveCatalog.cves?.[upper] || null;
  const sources = [];
  const fixedSet = new Set(catalogEntry?.fixedVersions || []);
  const references = [];
  const warnings = [];
  let summary = catalogEntry?.title || null;
  let severity = catalogEntry?.severity || null;
  let cvss = catalogEntry?.cvss ?? null;
  let resolvedPackageKey = packageKey || catalogEntry?.packageKey || null;
  let status = catalogEntry ? 'CATALOG_VERIFIED' : 'NOT_IN_CATALOG';

  if (catalogEntry) sources.push('local-catalog');

  // 1. Check explicit advisory map / offline advisory cache first
  const cached = loadCachedAdvisory(upper, { advisoryMap, cacheDir, baseDir });
  if (cached?.data) {
    const parsedOsv = cached.data.affected ? parseOsvAdvisory(cached.data, { packageKey, ecosystem }) : null;
    const parsedNvd = cached.data.vulnerabilities ? parseNvdAdvisory(cached.data) : null;
    const directFixed = Array.isArray(cached.data.fixedVersions) ? cached.data.fixedVersions : [];

    for (const v of [...(parsedOsv?.fixedVersions || []), ...(parsedNvd?.fixedVersions || []), ...directFixed]) {
      fixedSet.add(v);
    }
    if (parsedOsv?.packageKey && !resolvedPackageKey) resolvedPackageKey = parsedOsv.packageKey;
    if (cached.data.packageKey && !resolvedPackageKey) resolvedPackageKey = cached.data.packageKey;
    if (parsedOsv?.summary && !summary) summary = parsedOsv.summary;
    if (parsedNvd?.summary && !summary) summary = parsedNvd.summary;
    if (parsedNvd?.severity && !severity) severity = parsedNvd.severity;
    if (parsedNvd?.cvss != null && cvss == null) cvss = parsedNvd.cvss;
    references.push(...(parsedOsv?.references || []), ...(parsedNvd?.references || []), ...(cached.data.references || []));
    sources.push(cached.data.source || parsedOsv?.source || parsedNvd?.source || cached.source);
    status = 'EXTERNAL_SOURCE_VERIFIED';
  }

  // 2. Live query external reliable sources (OSV.dev primary + CISA KEV + FIRST EPSS in parallel,
  //    NVD CVE API v2 secondary confirmation on OSV miss/empty) when enabled
  const liveEnabled = Boolean(allowNetwork || env.FOSS_ENABLE_LIVE_ADVISORY === 'true');
  const threatIntelPromise = lookupKevAndEpss(upper, {
    catalogEntry,
    kevFile,
    kevSet,
    cacheDir,
    allowNetwork,
    fetchImpl,
    timeoutMs: Math.min(timeoutMs, 5000),
    circuitBreaker,
    signal,
    env,
    cache
  });

  if (liveEnabled && !cached && typeof fetchImpl === 'function') {
    let liveHit = false;
    // 2a. OSV.dev (resilient fetch with transient retry & circuit breaker)
    try {
      const resp = await fetchWithResilience(
        `https://api.osv.dev/v1/vulns/${encodeURIComponent(upper)}`,
        { method: 'GET', headers: { Accept: 'application/json' } },
        { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 250, maxDelayMs: 2000, circuitBreaker, signal }
      );
      if (resp.ok) {
        const osvJson = JSON.parse(await resp.text());
        const parsed = parseOsvAdvisory(osvJson, { packageKey, ecosystem });
        if (parsed) {
          for (const v of parsed.fixedVersions) fixedSet.add(v);
          if (parsed.packageKey && !resolvedPackageKey) resolvedPackageKey = parsed.packageKey;
          if (parsed.summary && !summary) summary = parsed.summary;
          references.push(...parsed.references);
          sources.push('osv.dev');
          liveHit = true;
        }
      } else {
        warnings.push(`osv.dev returned HTTP ${resp.status} for ${upper}`);
      }
    } catch (err) {
      warnings.push(`osv.dev lookup unavailable for ${upper}: ${err.name === 'AbortError' ? 'timeout' : err.message}`);
    }

    // 2b. NVD CVE API v2 (secondary authoritative confirmation if OSV had no fixes or for CVSS confirmation)
    if (!liveHit || fixedSet.size === 0) {
      try {
        const headers = { Accept: 'application/json' };
        if (env.NVD_API_KEY) headers.apiKey = env.NVD_API_KEY;
        const resp = await fetchWithResilience(
          `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(upper)}`,
          { method: 'GET', headers },
          { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 300, maxDelayMs: 2500, circuitBreaker, signal }
        );
        if (resp.ok) {
          const nvdJson = JSON.parse(await resp.text());
          const parsed = parseNvdAdvisory(nvdJson);
          if (parsed) {
            for (const v of parsed.fixedVersions) fixedSet.add(v);
            if (parsed.summary && !summary) summary = parsed.summary;
            if (parsed.severity && !severity) severity = parsed.severity;
            if (parsed.cvss != null && cvss == null) cvss = parsed.cvss;
            references.push(...parsed.references);
            sources.push('nvd.nist.gov');
            liveHit = true;
          }
        } else {
          warnings.push(`nvd.nist.gov returned HTTP ${resp.status} for ${upper}`);
        }
      } catch (err) {
        warnings.push(`nvd.nist.gov lookup unavailable for ${upper}: ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      }
    }

    // 2c. GitHub Security Advisories (GHSA — Top-5 Reliable Source #3, queried ONLY if OSV + NVD found 0 fixes)
    if (fixedSet.size === 0) {
      try {
        const ghHeaders = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
        if (env.GITHUB_TOKEN) ghHeaders.Authorization = `Bearer ${env.GITHUB_TOKEN}`;
        const resp = await fetchWithResilience(
          `https://api.github.com/advisories?cve_id=${encodeURIComponent(upper)}`,
          { method: 'GET', headers: ghHeaders },
          { fetchImpl, timeoutMs, maxAttempts: 2, baseDelayMs: 300, maxDelayMs: 2000, circuitBreaker, signal }
        );
        if (resp.ok) {
          const ghsaJson = JSON.parse(await resp.text());
          const parsed = parseGhsaAdvisory(ghsaJson, { packageKey, ecosystem });
          if (parsed && (parsed.fixedVersions.length > 0 || parsed.summary)) {
            for (const v of parsed.fixedVersions) fixedSet.add(v);
            if (parsed.packageKey && !resolvedPackageKey) resolvedPackageKey = parsed.packageKey;
            if (parsed.summary && !summary) summary = parsed.summary;
            if (parsed.severity && !severity) severity = parsed.severity;
            if (parsed.cvss != null && cvss == null) cvss = parsed.cvss;
            references.push(...parsed.references);
            sources.push('github.com/advisories');
            liveHit = true;
          }
        } else {
          warnings.push(`github.com/advisories returned HTTP ${resp.status} for ${upper}`);
        }
      } catch (err) {
        warnings.push(`github.com/advisories lookup unavailable for ${upper}: ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      }
    }

    if (liveHit) {
      status = 'EXTERNAL_SOURCE_VERIFIED';
    } else if (catalogEntry) {
      status = 'OFFLINE_CATALOG_FALLBACK';
    } else {
      status = 'UNRESOLVED_OFFLINE';
    }
  }

  // 3. Await parallel CISA KEV + FIRST EPSS threat intelligence enrichment
  const threatIntel = await threatIntelPromise;
  warnings.push(...threatIntel.warnings);
  if (threatIntel.epssSource === 'first.org-epss') sources.push('first.org-epss');
  if (threatIntel.kevSource.startsWith('cisa-kev')) sources.push(threatIntel.kevSource);

  const result = {
    cveId: upper,
    packageKey: resolvedPackageKey,
    status,
    sources: Array.from(new Set(sources)),
    fixedVersions: Array.from(fixedSet).filter(Boolean).sort(compareVersions),
    summary,
    severity,
    cvss,
    kev: threatIntel.kev,
    kevSource: threatIntel.kevSource,
    epss: threatIntel.epss,
    epssPercentile: threatIntel.epssPercentile,
    epssSource: threatIntel.epssSource,
    top5ReliableExternalSources: TOP_5_RELIABLE_EXTERNAL_SOURCES.map((s) => s.id),
    references: Array.from(new Set(references)).slice(0, 6),
    warnings
  };

    if (cacheDir && result.status === 'EXTERNAL_SOURCE_VERIFIED') {
      writeTtlDiskCache(cacheDir, 'advisory', cacheKey, result, { ttlMs: ADVISORY_TTL_MS });
    }
    return result;
  });
}

/**
 * Batch-fetches FIRST EPSS scores for up to 100 CVEs in a SINGLE HTTP request
 * (`?cve=CVE-1,CVE-2,...`), populating `cache` so subsequent per-CVE lookups incur 0 extra HTTP round-trips.
 */
export async function prefetchEpssBatch(
  cveIds = [],
  { allowNetwork = false, fetchImpl = globalThis.fetch, timeoutMs = 5000, circuitBreaker = null, signal = null, env = process.env, cache = null, cacheDir = process.env.FOSS_ADVISORY_CACHE_DIR } = {}
) {
  const liveEnabled = Boolean(allowNetwork || env.FOSS_ENABLE_LIVE_ADVISORY === 'true');
  if (!liveEnabled || typeof fetchImpl !== 'function') return 0;

  const pending = Array.from(
    new Set(
      (cveIds || [])
        .map((c) => String(c || '').trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d+$/i.test(c))
    )
  ).filter((c) => !(cache?.has(`__epss__::${c}`) || readTtlDiskCache(cacheDir, 'epss', c, { ttlMs: ADVISORY_TTL_MS })));

  if (pending.length <= 1) return 0;

  let fetchedCount = 0;
  for (let i = 0; i < pending.length; i += 100) {
    const chunk = pending.slice(i, i + 100);
    const batchKey = `__epss_batch__::${chunk.join(',')}`;
    await withSingleFlight(cache, batchKey, async () => {
      try {
        const resp = await fetchWithResilience(
          `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk.join(','))}`,
          { method: 'GET', headers: { Accept: 'application/json' } },
          { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 200, maxDelayMs: 1500, circuitBreaker, signal }
        );
        if (!resp.ok) return false;
        const json = JSON.parse(await resp.text());
        const byId = new Map();
        for (const entry of json?.data || []) {
          const id = String(entry?.cve || '').toUpperCase();
          if (id && entry.epss != null) {
            const val = {
              epss: Number(entry.epss),
              percentile: entry.percentile != null ? Number(entry.percentile) : null,
              source: 'first.org-epss-batch'
            };
            byId.set(id, val);
            if (cache) cache.set(`__epss__::${id}`, val);
            writeTtlDiskCache(cacheDir, 'epss', id, val, { ttlMs: ADVISORY_TTL_MS });
            fetchedCount += 1;
          }
        }
        // Mark unreturned CVEs so individual lookups don't redundantly re-query FIRST EPSS
        for (const id of chunk) {
          if (!byId.has(id) && cache && !cache.has(`__epss__::${id}`)) {
            cache.set(`__epss__::${id}`, { epss: null, source: 'first.org-epss-batch-miss' });
          }
        }
        return true;
      } catch {
        return false;
      }
    });
  }
  return fetchedCount;
}

/**
 * Queries OSV.dev native `POST /v1/querybatch` for package+version sweeps in 1 HTTP call.
 */
export async function queryOsvPackageBatch(
  packages = [],
  { fetchImpl = globalThis.fetch, timeoutMs = 8000, circuitBreaker = null, signal = null } = {}
) {
  if (!packages?.length || typeof fetchImpl !== 'function') return [];
  const queries = packages
    .map((p) => {
      const eco = mapOsvEcosystem(p.ecosystem);
      if (!p.packageKey || !eco) return null;
      return {
        package: { name: p.packageKey, ecosystem: eco },
        ...(p.version ? { version: p.version } : {})
      };
    })
    .filter(Boolean);
  if (queries.length === 0) return [];

  try {
    const resp = await fetchWithResilience(
      'https://api.osv.dev/v1/querybatch',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ queries })
      },
      { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 250, maxDelayMs: 2000, circuitBreaker, signal }
    );
    if (!resp.ok) return [];
    const json = JSON.parse(await resp.text());
    return json?.results || [];
  } catch {
    return [];
  }
}

/**
 * Parallel batch external reliable CVE fix search (OSV.dev + NVD + CISA KEV + FIRST EPSS).
 * Uses FIRST EPSS batch query (1 HTTP call for up to 100 CVEs) + single-flight Promise coalescing
 * + deduplication by (cveId, packageKey, ecosystem) for maximum throughput.
 */
export async function lookupReliableCveFixesBatch(
  items = [],
  { concurrency = 16, cache = new Map(), ...options } = {}
) {
  const uniqueEntries = [];
  const seen = new Set();
  for (const item of items || []) {
    const cveId = String(item?.cveId || item || '').trim().toUpperCase();
    if (!cveId) continue;
    const pkg = item?.packageKey || null;
    const eco = item?.ecosystem || options.ecosystem || null;
    const key = `${cveId}::${pkg || ''}::${eco || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    uniqueEntries.push({ cveId, packageKey: pkg, ecosystem: eco, key });
  }

  // Batch-prefetch FIRST EPSS in 1 HTTP call before fanning out OSV/NVD lookups
  await prefetchEpssBatch(
    uniqueEntries.map((e) => e.cveId),
    {
      allowNetwork: options.allowNetwork,
      fetchImpl: options.fetchImpl,
      timeoutMs: Math.min(options.timeoutMs || 8000, 5000),
      circuitBreaker: options.circuitBreaker || null,
      signal: options.signal || null,
      env: options.env,
      cache,
      cacheDir: options.cacheDir
    }
  );

  const resultsByKey = new Map();
  const limit = Math.max(1, Number(concurrency) || 16);
  let cursor = 0;

  async function worker() {
    while (cursor < uniqueEntries.length) {
      const entry = uniqueEntries[cursor++];
      const res = await lookupReliableCveFix(entry.cveId, {
        ...options,
        packageKey: entry.packageKey,
        ecosystem: entry.ecosystem,
        cache
      });
      resultsByKey.set(entry.key, res);
      if (entry.packageKey) {
        resultsByKey.set(`${entry.cveId}::${String(entry.packageKey).toLowerCase()}`, res);
      }
      if (!resultsByKey.has(entry.cveId)) {
        resultsByKey.set(entry.cveId, res);
      }
    }
  }

  const slots = Math.min(limit, uniqueEntries.length);
  await Promise.all(Array.from({ length: slots }, () => worker()));
  return { resultsByKey, cache, queriedCount: uniqueEntries.length };
}
