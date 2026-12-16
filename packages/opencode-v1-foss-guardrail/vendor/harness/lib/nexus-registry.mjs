import fs from 'node:fs';
import path from 'node:path';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';
import { readTtlDiskCache, withSingleFlight, writeTtlDiskCache } from './perf-cache.mjs';
import { fetchWithResilience } from './resilience.mjs';

const NEXUS_TTL_MS = 6 * 60 * 60 * 1000; // 6h persistent disk TTL for Nexus/Artifactory availability snapshots

function buildNexusAuthHeaders(env = process.env) {
  const headers = { Accept: 'application/json' };
  if (env.NEXUS_USER && env.NEXUS_PASSWORD) {
    headers.Authorization = `Basic ${Buffer.from(`${env.NEXUS_USER}:${env.NEXUS_PASSWORD}`).toString('base64')}`;
  } else if (env.NEXUS_TOKEN) {
    headers.Authorization = `Bearer ${env.NEXUS_TOKEN}`;
  }
  return headers;
}

function lookupOfflineNexusEntry(packageKey, { nexusVersionMap = {}, cacheDir = process.env.NEXUS_VERSION_CACHE_DIR, baseDir = process.cwd() } = {}) {
  const pkg = String(packageKey || '').trim();
  if (!pkg) return null;
  const direct = nexusVersionMap?.[pkg] || nexusVersionMap?.[pkg.toLowerCase()];
  if (direct) {
    if (Array.isArray(direct)) {
      return { availableVersions: direct, quarantinedVersions: [], source: 'nexus-map' };
    }
    if (typeof direct === 'object') {
      return {
        availableVersions: direct.availableVersions || direct.versions || [],
        quarantinedVersions: direct.quarantinedVersions || direct.quarantined || [],
        versionTimestamps: direct.versionTimestamps || direct.timestamps || {},
        source: direct.source || 'nexus-map'
      };
    }
  }
  if (cacheDir && fs.existsSync(cacheDir)) {
    const slug = pkg.replace(/[^a-zA-Z0-9._-]+/g, '_');
    const file = path.join(cacheDir, `${slug}.json`);
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      return {
        availableVersions: parsed.availableVersions || parsed.versions || [],
        quarantinedVersions: parsed.quarantinedVersions || parsed.quarantined || [],
        versionTimestamps: parsed.versionTimestamps || parsed.timestamps || {},
        source: 'nexus-cache'
      };
    }
  }
  return null;
}

export function parseMavenMetadataXml(xmlText) {
  const versions = [];
  for (const m of String(xmlText || '').matchAll(/<version>\s*([^<\s]+)\s*<\/version>/gi)) {
    versions.push(m[1].trim());
  }
  return Array.from(new Set(versions)).sort(compareVersions);
}

export function parseNpmRegistryMetadata(json) {
  const versions = Object.keys(json?.versions || {}).sort(compareVersions);
  const versionTimestamps = {};
  for (const [ver, iso] of Object.entries(json?.time || {})) {
    if (ver !== 'created' && ver !== 'modified' && typeof iso === 'string') {
      versionTimestamps[ver] = iso;
    }
  }
  return { versions, versionTimestamps };
}

export function parsePypiRegistryMetadata(textOrJson) {
  const versionTimestamps = {};
  if (typeof textOrJson === 'object' && textOrJson?.releases) {
    const versions = [];
    for (const [ver, files] of Object.entries(textOrJson.releases)) {
      versions.push(ver);
      const firstUpload = Array.isArray(files) ? files.find((f) => f.upload_time_iso_8601)?.upload_time_iso_8601 : null;
      if (firstUpload) versionTimestamps[ver] = firstUpload;
    }
    return { versions: Array.from(new Set(versions)).sort(compareVersions), versionTimestamps };
  }
  // PEP 503 Simple HTML index fallback
  const versions = new Set();
  for (const m of String(textOrJson || '').matchAll(/-([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-z0-9._-]*)?)\.(?:whl|tar\.gz|zip)/gi)) {
    versions.add(m[1].replace(/-(?:py[23]|none|any|cp\d+).*$/i, ''));
  }
  return { versions: Array.from(versions).sort(compareVersions), versionTimestamps };
}

/**
 * Parses one or more internal/external Nexus/Artifactory registry URLs from CLI flags or env vars
 * (`--nexus-urls`, comma/semicolon-separated `--nexus-url`, `NEXUS_URLS`, `NEXUS_URL`).
 */
export function parseNexusUrls({ nexusUrl = null, nexusUrls = null, env = process.env } = {}) {
  const rawList = [];
  if (Array.isArray(nexusUrls)) rawList.push(...nexusUrls);
  else if (typeof nexusUrls === 'string') rawList.push(nexusUrls);
  if (Array.isArray(nexusUrl)) rawList.push(...nexusUrl);
  else if (typeof nexusUrl === 'string') rawList.push(nexusUrl);
  if (rawList.length === 0) {
    if (env.NEXUS_URLS) rawList.push(env.NEXUS_URLS);
    if (env.NEXUS_URL) rawList.push(env.NEXUS_URL);
  }
  const urls = [];
  for (const item of rawList) {
    for (const part of String(item || '').split(/[,;\r\n]+/)) {
      const cleaned = part.trim().replace(/\/+$/, '');
      if (cleaned) urls.push(cleaned);
    }
  }
  return Array.from(new Set(urls));
}

async function querySingleRegistryUrl({
  ecosystem,
  pkg,
  resolvedNexusUrl,
  headers,
  fetchImpl,
  timeoutMs,
  circuitBreaker = null,
  signal = null,
  maxAttempts = 3
}) {
  const availSet = new Set();
  const quarSet = new Set();
  const errors = [];

  // 1. Nexus Repository REST API v1 search (with transient 429/502/503/504 full-jitter retries)
  let searchUrl;
  if ((ecosystem === 'java-maven' || ecosystem === 'java-gradle') && pkg.includes(':')) {
    const [groupId, artifactId] = pkg.split(':');
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?maven.groupId=${encodeURIComponent(groupId)}&maven.artifactId=${encodeURIComponent(artifactId)}`;
  } else {
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?name=${encodeURIComponent(pkg)}`;
  }

  try {
    const resp = await fetchWithResilience(
      searchUrl,
      { method: 'GET', headers },
      {
        fetchImpl,
        timeoutMs,
        totalBudgetMs: Math.max(timeoutMs, 10_000),
        maxAttempts,
        baseDelayMs: 250,
        maxDelayMs: 2500,
        circuitBreaker,
        signal
      }
    );
    if (resp.ok) {
      const json = JSON.parse(await resp.text());
      for (const item of json.items || []) {
        const ver = item.version;
        if (!ver) continue;
        const isQuarantined = Boolean(
          item.quarantined ||
            String(item.repository || '').toLowerCase().includes('quarantine') ||
            (item.assets || []).some((a) => a.quarantined || String(a.path || '').includes('-quarantine'))
        );
        if (isQuarantined) quarSet.add(String(ver));
        else availSet.add(String(ver));
      }
      return {
        queried: true,
        registryUrl: resolvedNexusUrl,
        source: 'nexus-rest-v1',
        availableVersions: Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions),
        quarantinedVersions: Array.from(quarSet).sort(compareVersions),
        versionTimestamps: {},
        errors
      };
    }
    errors.push(`HTTP ${resp.status} from ${searchUrl}`);
  } catch (err) {
    errors.push(`${resolvedNexusUrl}: ${err.name === 'AbortError' ? 'timeout' : err.message}`);
    if (err?.circuitOpen || err?.code === 'CIRCUIT_OPEN') {
      return {
        queried: false,
        registryUrl: resolvedNexusUrl,
        source: 'circuit-breaker-open',
        availableVersions: [],
        quarantinedVersions: [],
        versionTimestamps: {},
        errors
      };
    }
  }

  // 2. Standard registry protocols (Artifactory, Azure Artifacts, GitHub Packages, Maven/npm/PyPI mirrors)
  const fallbackTargets = [];
  if ((ecosystem === 'java-maven' || ecosystem === 'java-gradle') && pkg.includes(':')) {
    const [g, a] = pkg.split(':');
    fallbackTargets.push({
      kind: 'maven-xml',
      url: `${resolvedNexusUrl}/${g.replace(/\./g, '/')}/${a}/maven-metadata.xml`
    });
  } else if (ecosystem === 'node-npm') {
    fallbackTargets.push({ kind: 'npm-json', url: `${resolvedNexusUrl}/${encodeURIComponent(pkg)}` });
  } else if (ecosystem === 'python-pip') {
    fallbackTargets.push({ kind: 'pypi-json', url: `${resolvedNexusUrl}/pypi/${encodeURIComponent(pkg)}/json` });
    fallbackTargets.push({ kind: 'pypi-simple', url: `${resolvedNexusUrl}/simple/${encodeURIComponent(pkg.toLowerCase())}/` });
  }

  for (const target of fallbackTargets) {
    try {
      const resp = await fetchWithResilience(
        target.url,
        { method: 'GET', headers },
        {
          fetchImpl,
          timeoutMs,
          totalBudgetMs: Math.max(timeoutMs, 10_000),
          maxAttempts,
          baseDelayMs: 250,
          maxDelayMs: 2500,
          circuitBreaker,
          signal
        }
      );
      if (!resp.ok) {
        errors.push(`HTTP ${resp.status} from ${target.url}`);
        continue;
      }
      const text = await resp.text();
      if (target.kind === 'maven-xml') {
        const versions = parseMavenMetadataXml(text);
        if (versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'maven-metadata-xml', availableVersions: versions, quarantinedVersions: [], versionTimestamps: {}, errors };
        }
      } else if (target.kind === 'npm-json') {
        const parsed = parseNpmRegistryMetadata(JSON.parse(text));
        if (parsed.versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'npm-registry-json', availableVersions: parsed.versions, quarantinedVersions: [], versionTimestamps: parsed.versionTimestamps, errors };
        }
      } else if (target.kind === 'pypi-json' || target.kind === 'pypi-simple') {
        const parsed = parsePypiRegistryMetadata(target.kind === 'pypi-json' ? JSON.parse(text) : text);
        if (parsed.versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: target.kind, availableVersions: parsed.versions, quarantinedVersions: [], versionTimestamps: parsed.versionTimestamps, errors };
        }
      }
    } catch (err) {
      errors.push(`${resolvedNexusUrl} (${target.kind}): ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      if (err?.circuitOpen || err?.code === 'CIRCUIT_OPEN') break;
    }
  }

  return {
    queried: false,
    registryUrl: resolvedNexusUrl,
    source: 'nexus-error',
    availableVersions: [],
    quarantinedVersions: [],
    versionTimestamps: {},
    errors
  };
}

/**
 * Queries one or MULTIPLE internal/external Nexus or Artifactory registries IN PARALLEL
 * (REST API v1 / Maven metadata XML / npm registry JSON / PyPI Simple) OR offline `--nexus-map` /
 * `NEXUS_VERSION_CACHE_DIR` on a best-effort basis, merging all available non-quarantined versions
 * while conservatively honoring any quarantine flag from any configured internal Nexus Firewall.
 */
export async function queryNexusAvailableVersions({
  ecosystem = null,
  packageKey,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  cacheDir = process.env.NEXUS_VERSION_CACHE_DIR,
  baseDir = process.cwd(),
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
  maxAttempts = 3,
  circuitBreaker = null,
  signal = null,
  env = process.env,
  cache = null
} = {}) {
  const pkg = String(packageKey || '').trim();
  const resolvedUrls = parseNexusUrls({ nexusUrl, nexusUrls, env });
  const cacheKey = `${ecosystem || ''}::${pkg.toLowerCase()}::${resolvedUrls.join('|')}`;

  return withSingleFlight(cache, cacheKey, async () => {
    const offline = lookupOfflineNexusEntry(pkg, { nexusVersionMap, cacheDir, baseDir });
    if (offline) {
      const qSet = new Set((offline.quarantinedVersions || []).map(String));
      const avail = Array.from(new Set((offline.availableVersions || []).map(String)))
        .filter((v) => !qSet.has(v))
        .sort(compareVersions);
      return {
        queried: true,
        source: offline.source,
        packageKey: pkg,
        availableVersions: avail,
        quarantinedVersions: Array.from(qSet).sort(compareVersions),
        versionTimestamps: offline.versionTimestamps || {},
        registrySources: [{ url: 'offline-map', source: offline.source, availableCount: avail.length, quarantinedCount: qSet.size }],
        warning: null
      };
    }

    if (resolvedUrls.length === 0 || typeof fetchImpl !== 'function') {
      return {
        queried: false,
        source: 'not-configured',
        packageKey: pkg,
        availableVersions: [],
        quarantinedVersions: [],
        versionTimestamps: {},
        registrySources: [],
        warning: resolvedUrls.length > 0 ? 'HTTP fetch unavailable' : 'NEXUS_URL / NEXUS_URLS not configured (using reliable advisory source directly)'
      };
    }

    // Check persistent 6h TTL disk cache before hitting live corporate Nexus
    const diskHit = cacheDir ? readTtlDiskCache(cacheDir, 'nexus', cacheKey, { ttlMs: NEXUS_TTL_MS }) : null;
    if (diskHit) return diskHit;

    const headers = buildNexusAuthHeaders(env);
    const perRegistry = await Promise.all(
      resolvedUrls.map((url) =>
        querySingleRegistryUrl({ ecosystem, pkg, resolvedNexusUrl: url, headers, fetchImpl, timeoutMs, circuitBreaker, signal, maxAttempts })
      )
    );

    const succeeded = perRegistry.filter((r) => r.queried);
    const allErrors = perRegistry.flatMap((r) => r.errors || []);
    const quarSet = new Set();
    const availSet = new Set();
    const mergedTimestamps = {};
    const registrySources = [];

    for (const r of succeeded) {
      for (const q of r.quarantinedVersions || []) quarSet.add(String(q));
      for (const a of r.availableVersions || []) availSet.add(String(a));
      Object.assign(mergedTimestamps, r.versionTimestamps || {});
      registrySources.push({
        url: r.registryUrl,
        source: r.source,
        availableCount: (r.availableVersions || []).length,
        quarantinedCount: (r.quarantinedVersions || []).length
      });
    }

    if (succeeded.length > 0) {
      // Fail-safe across multiple corporate Nexus registries: if ANY internal Nexus Firewall quarantined a version, exclude it!
      const availableVersions = Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions);
      const res = {
        queried: true,
        source: succeeded.length > 1 ? `multi-registry(${succeeded.map((s) => s.source).join('+')})` : succeeded[0].source,
        packageKey: pkg,
        availableVersions,
        quarantinedVersions: Array.from(quarSet).sort(compareVersions),
        versionTimestamps: mergedTimestamps,
        registrySources,
        warning: allErrors.length > 0 && succeeded.length < resolvedUrls.length ? `Partial registry reachability: ${allErrors.join('; ')}` : null
      };
      if (cacheDir) writeTtlDiskCache(cacheDir, 'nexus', cacheKey, res, { ttlMs: NEXUS_TTL_MS });
      return res;
    }

    return {
      queried: false,
      source: 'nexus-error',
      packageKey: pkg,
      availableVersions: [],
      quarantinedVersions: [],
      versionTimestamps: {},
      registrySources: [],
      warning: `Best-effort registry query failed across ${resolvedUrls.length} registry(ies) for ${pkg}: ${allErrors.join('; ')}`
    };
  });
}

/**
 * Parallel batch triage across multiple packages against one or multiple internal Nexus/Artifactory registries.
 */
export async function queryNexusAvailableVersionsBatch(
  items = [],
  { concurrency = 6, cache = new Map(), ...options } = {}
) {
  const uniqueEntries = [];
  const seen = new Set();
  for (const item of items || []) {
    const pkg = String(item?.packageKey || item || '').trim();
    if (!pkg) continue;
    const eco = item?.ecosystem || options.ecosystem || null;
    const key = `${eco || ''}::${pkg.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    uniqueEntries.push({ packageKey: pkg, ecosystem: eco, key });
  }

  const resultsByKey = new Map();
  const limit = Math.max(1, Number(concurrency) || 6);
  let cursor = 0;

  async function worker() {
    while (cursor < uniqueEntries.length) {
      const entry = uniqueEntries[cursor++];
      const res = await queryNexusAvailableVersions({
        ...options,
        ecosystem: entry.ecosystem,
        packageKey: entry.packageKey,
        cache
      });
      resultsByKey.set(entry.key, res);
      resultsByKey.set(entry.packageKey.toLowerCase(), res);
    }
  }

  const slots = Math.min(limit, uniqueEntries.length);
  await Promise.all(Array.from({ length: slots }, () => worker()));
  return { resultsByKey, cache, queriedCount: uniqueEntries.length };
}

/**
 * Compares reliable external CVE fix versions against available (non-quarantined) internal Nexus versions
 * using the strict remediation priority:
 *   1. Minor / Patch Quick Win (same-major, EOL-safe >= 3m, verified in reliable source AND available in Nexus)
 *   2. Major Upgrade (lowest EOL-safe major verified in reliable source AND available in Nexus)
 *   3. No Available Fix (either no upstream fix exists OR reliable fix is missing/quarantined in internal Nexus)
 */
export function reconcileFixWithNexus({
  packageKey,
  installedVersion,
  reliableFixedVersions = [],
  nexusInfo = null,
  quarantinedVersions = [],
  minEolMonths = 3,
  minReleaseAgeHours = 72,
  enforceCooldown = false,
  referenceDate = null,
  eolCatalog = null
}) {
  const installed = parseVersion(installedVersion || '0.0.0');
  const reliableSorted = Array.from(new Set((reliableFixedVersions || []).filter(Boolean))).sort(compareVersions);
  const nexusQueried = Boolean(nexusInfo?.queried);
  const nexusAvailSet = new Set((nexusInfo?.availableVersions || []).map(String));
  const nexusQuarSet = new Set([
    ...(nexusInfo?.quarantinedVersions || []).map(String),
    ...(quarantinedVersions || []).map(String)
  ]);
  const versionTimestamps = nexusInfo?.versionTimestamps || {};
  const nowMs = referenceDate ? new Date(`${referenceDate}T23:59:59Z`).getTime() : Date.now();

  const checkReleaseAge = (ver) => {
    const iso = versionTimestamps[ver];
    if (!iso) return { known: false, mature: true, ageHours: null, publishedAt: null };
    const pubMs = Date.parse(iso);
    if (Number.isNaN(pubMs)) return { known: false, mature: true, ageHours: null, publishedAt: iso };
    const ageHours = Math.max(0, Math.round((nowMs - pubMs) / (1000 * 60 * 60)));
    return { known: true, mature: ageHours >= minReleaseAgeHours, ageHours, publishedAt: iso };
  };

  const eolSafeReliable = [];
  const rejectedImminentEol = [];
  for (const ver of reliableSorted) {
    if (installedVersion && compareVersions(ver, installedVersion) <= 0) continue;
    const eol = evaluateEolHorizon(packageKey, ver, { referenceDate, minEolMonths, eolCatalog });
    if (!eol.safe) {
      rejectedImminentEol.push({ version: ver, eolDate: eol.eolDate, remainingDays: eol.remainingDays });
    } else {
      eolSafeReliable.push({ version: ver, eolDate: eol.eolDate, remainingDays: eol.remainingDays });
    }
  }

  // Filter against Nexus availability/quarantine & optional supply-chain release-age cooldown
  const nexusMatched = [];
  const unavailableOrQuarantinedInNexus = [];
  const supplyChainWarnings = [];
  for (const cand of eolSafeReliable) {
    const isQuarantined = nexusQuarSet.has(cand.version);
    const isAvailable = !nexusQueried || nexusAvailSet.has(cand.version);
    const ageCheck = checkReleaseAge(cand.version);
    if (ageCheck.known && !ageCheck.mature) {
      supplyChainWarnings.push({
        version: cand.version,
        ageHours: ageCheck.ageHours,
        minReleaseAgeHours,
        publishedAt: ageCheck.publishedAt,
        warning: `Supply-chain cooldown: ${packageKey}@${cand.version} was published ${ageCheck.ageHours}h ago (< ${minReleaseAgeHours}h policy).`
      });
    }
    if (isQuarantined || !isAvailable) {
      unavailableOrQuarantinedInNexus.push({
        version: cand.version,
        reason: isQuarantined ? 'quarantined-in-nexus' : 'not-found-in-nexus'
      });
    } else if (enforceCooldown && ageCheck.known && !ageCheck.mature) {
      unavailableOrQuarantinedInNexus.push({
        version: cand.version,
        reason: `cooldown-lt-${minReleaseAgeHours}h`
      });
    } else {
      nexusMatched.push({ ...cand, releaseAgeHours: ageCheck.ageHours });
    }
  }

  const pickBest = (candidates) => {
    const sameMajor = candidates.filter((c) => parseVersion(c.version).major === installed.major);
    if (sameMajor.length > 0) {
      return { chosen: sameMajor[sameMajor.length - 1], upgradeKind: 'SAME_MAJOR' };
    }
    const higherMajor = candidates.filter((c) => parseVersion(c.version).major > installed.major);
    if (higherMajor.length > 0) {
      const minNextMajor = parseVersion(higherMajor[0].version).major;
      const sameNext = higherMajor.filter((c) => parseVersion(c.version).major === minNextMajor);
      return { chosen: sameNext[sameNext.length - 1], upgradeKind: 'MAJOR' };
    }
    return { chosen: null, upgradeKind: 'NONE' };
  };

  const matchedPick = pickBest(nexusMatched);
  const reliableOnlyPick = pickBest(eolSafeReliable);

  if (matchedPick.chosen) {
    const highestReliable = reliableOnlyPick.chosen?.version || matchedPick.chosen.version;
    const downgradedForNexus = nexusQueried && highestReliable !== matchedPick.chosen.version;
    return {
      status: nexusQueried
        ? downgradedForNexus
          ? 'MATCHED_OLDER_NEXUS_VERSION'
          : 'MATCHED_RELIABLE_AND_NEXUS'
        : 'RELIABLE_SOURCE_ONLY',
      selectedVersion: matchedPick.chosen.version,
      upgradeKind: matchedPick.upgradeKind,
      selectedEolDate: matchedPick.chosen.eolDate,
      reliableCandidateVersions: eolSafeReliable.map((c) => c.version),
      nexusAvailableVersions: nexusInfo?.availableVersions || [],
      nexusQuarantinedVersions: Array.from(nexusQuarSet),
      unavailableOrQuarantinedInNexus,
      supplyChainWarnings,
      rejectedImminentEol,
      note: downgradedForNexus
        ? `Reliable source recommends ${highestReliable}, which is unavailable/quarantined in internal Nexus; selected best available non-quarantined Nexus fix ${matchedPick.chosen.version}.`
        : nexusQueried
          ? `Confirmed ${matchedPick.chosen.version} in both external reliable advisory source and internal Nexus (non-quarantined).`
          : `Selected ${matchedPick.chosen.version} from reliable advisory source (internal Nexus search not configured/offline).`
    };
  }

  // No reliable fix is available in internal Nexus (either no upstream fix OR all external fixes are missing/quarantined in Nexus)
  const blockedByNexusGap = nexusQueried && eolSafeReliable.length > 0;
  return {
    status: blockedByNexusGap ? 'RELIABLE_FIX_MISSING_IN_NEXUS' : 'NO_FIX_AVAILABLE',
    selectedVersion: null,
    upgradeKind: 'NONE',
    selectedEolDate: null,
    reliableCandidateVersions: eolSafeReliable.map((c) => c.version),
    nexusAvailableVersions: nexusInfo?.availableVersions || [],
    nexusQuarantinedVersions: Array.from(nexusQuarSet),
    unavailableOrQuarantinedInNexus,
    rejectedImminentEol,
    note: blockedByNexusGap
      ? `External reliable source has fix(es) (${eolSafeReliable.map((c) => c.version).join(', ')}), but none are currently available/unquarantined in internal Nexus — escalate to Track E / request Nexus mirror sync or quarantine review.`
      : 'No upstream EOL-safe fix exists in external reliable sources or internal Nexus — route to Track E remediation plan + seam tests.'
  };
}
