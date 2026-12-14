import fs from 'node:fs';
import path from 'node:path';
import { compareVersions, loadCatalogData } from './sca-normalizer.mjs';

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

  return {
    source: 'osv.dev',
    cveId: osvJson.id || null,
    summary: osvJson.summary || null,
    packageKey: matchedPackage || packageKey,
    fixedVersions: Array.from(fixedVersions).sort(compareVersions),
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
  const references = (vuln.references || []).map((r) => r.url).filter(Boolean).slice(0, 6);

  return {
    source: 'nvd.nist.gov',
    cveId: vuln.id || null,
    summary: desc ? desc.slice(0, 240) : null,
    cvss: metric?.baseScore ?? null,
    severity: metric?.baseSeverity ? String(metric.baseSeverity).toUpperCase() : null,
    fixedVersions: Array.from(fixedVersions).sort(compareVersions),
    references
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
export async function lookupReliableCveFix(
  cveId,
  {
    packageKey = null,
    ecosystem = null,
    overlayDir = null,
    advisoryMap = {},
    cacheDir = process.env.FOSS_ADVISORY_CACHE_DIR,
    baseDir = process.cwd(),
    allowNetwork = false,
    fetchImpl = globalThis.fetch,
    timeoutMs = 8000,
    env = process.env,
    cache = null
  } = {}
) {
  const upper = String(cveId || '').trim().toUpperCase();
  const cacheKey = `${upper}::${packageKey || ''}::${ecosystem || ''}`;
  if (cache && cache.has(cacheKey)) {
    return cache.get(cacheKey);
  }

  const { cveCatalog } = loadCatalogData(overlayDir);
  const catalogEntry = cveCatalog.cves?.[upper] || null;
  const sources = [];
  const fixedSet = new Set(catalogEntry?.fixedVersions || []);
  const references = [];
  const warnings = [];
  let summary = catalogEntry?.title || null;
  let severity = catalogEntry?.severity || null;
  let cvss = catalogEntry?.cvss ?? null;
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
    if (parsedOsv?.summary && !summary) summary = parsedOsv.summary;
    if (parsedNvd?.summary && !summary) summary = parsedNvd.summary;
    if (parsedNvd?.severity && !severity) severity = parsedNvd.severity;
    if (parsedNvd?.cvss != null && cvss == null) cvss = parsedNvd.cvss;
    references.push(...(parsedOsv?.references || []), ...(parsedNvd?.references || []), ...(cached.data.references || []));
    sources.push(cached.data.source || parsedOsv?.source || parsedNvd?.source || cached.source);
    status = 'EXTERNAL_SOURCE_VERIFIED';
  }

  // 2. Live query external reliable sources (OSV.dev primary, NVD secondary) when enabled
  const liveEnabled = Boolean(allowNetwork || env.FOSS_ENABLE_LIVE_ADVISORY === 'true');
  if (liveEnabled && !cached && typeof fetchImpl === 'function') {
    let liveHit = false;
    // 2a. OSV.dev
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let resp;
      try {
        resp = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(upper)}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: controller.signal
        });
      } finally {
        clearTimeout(timer);
      }
      if (resp.ok) {
        const osvJson = JSON.parse(await resp.text());
        const parsed = parseOsvAdvisory(osvJson, { packageKey, ecosystem });
        if (parsed) {
          for (const v of parsed.fixedVersions) fixedSet.add(v);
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
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        let resp;
        try {
          resp = await fetchImpl(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(upper)}`, {
            method: 'GET',
            headers,
            signal: controller.signal
          });
        } finally {
          clearTimeout(timer);
        }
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

    if (liveHit) {
      status = 'EXTERNAL_SOURCE_VERIFIED';
    } else if (catalogEntry) {
      status = 'OFFLINE_CATALOG_FALLBACK';
    } else {
      status = 'UNRESOLVED_OFFLINE';
    }
  }

  const result = {
    cveId: upper,
    packageKey: packageKey || catalogEntry?.packageKey || null,
    status,
    sources: Array.from(new Set(sources)),
    fixedVersions: Array.from(fixedSet).filter(Boolean).sort(compareVersions),
    summary,
    severity,
    cvss,
    references: Array.from(new Set(references)).slice(0, 6),
    warnings
  };

  if (cache) cache.set(cacheKey, result);
  return result;
}
