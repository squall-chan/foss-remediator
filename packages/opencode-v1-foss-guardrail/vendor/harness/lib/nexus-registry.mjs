import fs from 'node:fs';
import path from 'node:path';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';
import { readTtlDiskCache, withSingleFlight, writeTtlDiskCache } from './perf-cache.mjs';
import { fetchWithResilience } from './resilience.mjs';

const NEXUS_TTL_MS = 6 * 60 * 60 * 1000; // 6h persistent disk TTL for Nexus/Artifactory availability snapshots
const _originRestUnsupported = new Set(); // Remember Artifactory/raw mirror origins returning 404/405 for Nexus REST v1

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

  // 1. Nexus Repository REST API v1 search (with &sort=version + assets[].lastModified extraction + pagination up to 5 pages)
  const versionTimestamps = {};
  let searchUrl;
  if ((ecosystem === 'java-maven' || ecosystem === 'java-gradle') && pkg.includes(':')) {
    const [groupId, artifactId] = pkg.split(':');
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?maven.groupId=${encodeURIComponent(groupId)}&maven.artifactId=${encodeURIComponent(artifactId)}&sort=version`;
  } else {
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?name=${encodeURIComponent(pkg)}&sort=version`;
  }

  if (!_originRestUnsupported.has(resolvedNexusUrl)) {
    try {
      let pageUrl = searchUrl;
      let pages = 0;
      let restOk = false;
      while (pageUrl && pages < 5) {
        pages += 1;
        const resp = await fetchWithResilience(
          pageUrl,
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
          restOk = true;
          const json = JSON.parse(await resp.text());
          for (const item of json.items || []) {
            const ver = item.version;
            if (!ver) continue;
            const verStr = String(ver);
            const isQuarantined = Boolean(
              item.quarantined ||
                String(item.repository || '').toLowerCase().includes('quarantine') ||
                (item.assets || []).some((a) => a.quarantined || String(a.path || '').includes('-quarantine'))
            );
            for (const asset of item.assets || []) {
              const lm = asset?.lastModified || asset?.blobCreated || null;
              if (lm && (!versionTimestamps[verStr] || String(lm) > String(versionTimestamps[verStr]))) {
                versionTimestamps[verStr] = String(lm);
              }
            }
            if (isQuarantined) quarSet.add(verStr);
            else availSet.add(verStr);
          }
          pageUrl = json.continuationToken
            ? `${searchUrl}&continuationToken=${encodeURIComponent(String(json.continuationToken))}`
            : null;
        } else {
          if (pages === 1 && (resp.status === 404 || resp.status === 405)) {
            _originRestUnsupported.add(resolvedNexusUrl);
          }
          errors.push(`HTTP ${resp.status} from ${pageUrl}`);
          break;
        }
      }
      if (restOk && (availSet.size > 0 || quarSet.size > 0)) {
        return {
          queried: true,
          registryUrl: resolvedNexusUrl,
          source: 'nexus-rest-v1',
          availableVersions: Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions),
          quarantinedVersions: Array.from(quarSet).sort(compareVersions),
          versionTimestamps,
          errors
        };
      }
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
  } else if (ecosystem === 'go-mod') {
    const escapedGo = pkg.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);
    fallbackTargets.push({ kind: 'go-proxy-list', url: `${resolvedNexusUrl}/${escapedGo}/@v/list` });
  } else if (ecosystem === 'dotnet-nuget') {
    fallbackTargets.push({ kind: 'nuget-flat', url: `${resolvedNexusUrl}/v3-flatcontainer/${encodeURIComponent(pkg.toLowerCase())}/index.json` });
  } else if (ecosystem === 'rust-cargo') {
    fallbackTargets.push({ kind: 'crates-api', url: `${resolvedNexusUrl}/api/v1/crates/${encodeURIComponent(pkg)}` });
  } else if (ecosystem === 'ruby-bundler') {
    fallbackTargets.push({ kind: 'rubygems-api', url: `${resolvedNexusUrl}/api/v1/versions/${encodeURIComponent(pkg)}.json` });
  } else if (ecosystem === 'php-composer' && pkg.includes('/')) {
    fallbackTargets.push({ kind: 'composer-p2', url: `${resolvedNexusUrl}/p2/${pkg.toLowerCase()}.json` });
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
      } else if (target.kind === 'go-proxy-list') {
        const versions = Array.from(new Set(text.split(/\r?\n/).map((s) => s.trim().replace(/^v/, '')).filter(Boolean))).sort(compareVersions);
        if (versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'go-proxy-list', availableVersions: versions, quarantinedVersions: [], versionTimestamps: {}, errors };
        }
      } else if (target.kind === 'nuget-flat') {
        const json = JSON.parse(text);
        const versions = Array.from(new Set((json.versions || []).map(String))).sort(compareVersions);
        if (versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'nuget-flatcontainer', availableVersions: versions, quarantinedVersions: [], versionTimestamps: {}, errors };
        }
      } else if (target.kind === 'crates-api') {
        const json = JSON.parse(text);
        const tsMap = {};
        const versions = [];
        for (const v of json.versions || []) {
          if (!v?.num || v.yanked) continue;
          versions.push(String(v.num));
          if (v.created_at) tsMap[String(v.num)] = String(v.created_at);
        }
        if (versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'crates-api', availableVersions: Array.from(new Set(versions)).sort(compareVersions), quarantinedVersions: [], versionTimestamps: tsMap, errors };
        }
      } else if (target.kind === 'rubygems-api') {
        const arr = JSON.parse(text);
        const tsMap = {};
        const versions = [];
        for (const v of Array.isArray(arr) ? arr : []) {
          if (!v?.number || v.yanked) continue;
          versions.push(String(v.number));
          if (v.created_at) tsMap[String(v.number)] = String(v.created_at);
        }
        if (versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'rubygems-api', availableVersions: Array.from(new Set(versions)).sort(compareVersions), quarantinedVersions: [], versionTimestamps: tsMap, errors };
        }
      } else if (target.kind === 'composer-p2') {
        const json = JSON.parse(text);
        const entries = json?.packages?.[pkg.toLowerCase()] || json?.packages?.[pkg] || [];
        const tsMap = {};
        const versions = [];
        for (const v of Array.isArray(entries) ? entries : []) {
          const num = String(v?.version || '').replace(/^v/, '');
          if (!num || /dev/i.test(num)) continue;
          versions.push(num);
          if (v.time) tsMap[num] = String(v.time);
        }
        if (versions.length > 0) {
          return { queried: true, registryUrl: resolvedNexusUrl, source: 'composer-p2', availableVersions: Array.from(new Set(versions)).sort(compareVersions), quarantinedVersions: [], versionTimestamps: tsMap, errors };
        }
      }
    } catch (err) {
      errors.push(`${resolvedNexusUrl} (${target.kind}): ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      if (err?.circuitOpen || err?.code === 'CIRCUIT_OPEN') break;
    }
  }

  const allNotFound404 =
    errors.length > 0 && errors.every((e) => /\bHTTP 404\b/i.test(String(e)));
  return {
    queried: allNotFound404,
    packageNotFoundInNexus: allNotFound404,
    registryUrl: resolvedNexusUrl,
    source: allNotFound404 ? 'nexus-404-not-found' : 'nexus-error',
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
  { concurrency = 16, cache = new Map(), ...options } = {}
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
  const limit = Math.max(1, Number(concurrency) || 16);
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

function isPrereleaseVersion(ver) {
  return /-(?:alpha|beta|rc|cr|m\d+|snapshot|preview|dev|pre)/i.test(String(ver || ''));
}

/**
 * Builds a verified, deterministic, newest-first candidate ladder of non-quarantined,
 * EOL-safe (>= minEolMonths) same-major versions available in internal Nexus for ANY package
 * (both direct CVE targets and implicated companion/transitive packages during build recovery).
 */
export function buildNexusMinorCandidateLadder({
  packageKey,
  installedVersion = null,
  minSafeVersion = null,
  nexusInfo = null,
  quarantinedVersions = [],
  minEolMonths = 3,
  minReleaseAgeHours = 72,
  enforceCooldown = true,
  isKev = false,
  referenceDate = null,
  eolCatalog = null,
  allowPrerelease = false
} = {}) {
  const effectiveEnforceCooldown = Boolean(enforceCooldown) && !Boolean(isKev);
  const installed = installedVersion ? parseVersion(installedVersion) : null;
  const minFloor = minSafeVersion || installedVersion || null;
  const floorMajor = minFloor ? parseVersion(minFloor).major : installed?.major ?? null;
  const allowPre = allowPrerelease || (installedVersion ? isPrereleaseVersion(installedVersion) : false);
  const nexusAvail = Array.from(new Set((nexusInfo?.availableVersions || []).map(String))).sort(compareVersions);
  const nexusQuarSet = new Set([
    ...(nexusInfo?.quarantinedVersions || []).map(String),
    ...(quarantinedVersions || []).map(String)
  ]);
  const versionTimestamps = nexusInfo?.versionTimestamps || {};
  const nowMs =
    referenceDate instanceof Date
      ? referenceDate.getTime()
      : referenceDate
        ? new Date(String(referenceDate).includes('T') ? String(referenceDate) : `${referenceDate}T23:59:59Z`).getTime()
        : Date.now();

  const ladder = [];
  const rejected = [];

  for (const ver of nexusAvail) {
    if (!allowPre && isPrereleaseVersion(ver)) continue;
    if (nexusQuarSet.has(ver)) {
      rejected.push({ version: ver, reason: 'quarantined-in-nexus' });
      continue;
    }
    const pv = parseVersion(ver);
    if (floorMajor !== null && pv.major !== floorMajor) continue;
    if (minFloor && compareVersions(ver, minFloor) < 0) continue;
    if (installedVersion && !minSafeVersion && compareVersions(ver, installedVersion) <= 0) continue;

    const eol = evaluateEolHorizon(packageKey, ver, { referenceDate, minEolMonths, eolCatalog });
    if (!eol.safe) {
      rejected.push({ version: ver, reason: 'imminent-eol', eolDate: eol.eolDate, remainingDays: eol.remainingDays });
      continue;
    }

    const iso = versionTimestamps[ver];
    let ageHours = null;
    if (iso) {
      const pubMs = Date.parse(iso);
      if (!Number.isNaN(pubMs)) {
        ageHours = Math.max(0, Math.round((nowMs - pubMs) / (1000 * 60 * 60)));
        if (effectiveEnforceCooldown && ageHours < minReleaseAgeHours) {
          rejected.push({ version: ver, reason: `cooldown-lt-${minReleaseAgeHours}h`, ageHours });
          continue;
        }
      }
    }

    ladder.push({
      version: ver,
      eolDate: eol.eolDate,
      remainingDays: eol.remainingDays,
      releaseAgeHours: ageHours
    });
  }

  // Sort newest-first so index 0 is the latest available non-quarantined minor/patch,
  // and subsequent indices provide safe step-down fallbacks still >= minFloor.
  ladder.sort((a, b) => compareVersions(b.version, a.version));
  return {
    packageKey,
    installedVersion,
    minSafeVersion: minFloor,
    latestSafeMinor: ladder[0]?.version || null,
    candidates: ladder,
    versions: ladder.map((c) => c.version),
    rejected
  };
}

/**
 * Builds a canonical, human-clickable public upstream registry URL for an external fix version
 * so developers & Nexus administrators can verify and mirror/unblock the exact upstream release.
 */
export function buildExternalPackageUrl(ecosystem, packageKey, version = null) {
  const pkg = String(packageKey || '').trim();
  const ver = version ? String(version).trim() : null;
  if (!pkg) return null;
  const eco = String(ecosystem || '').toLowerCase();

  if (eco === 'java-maven' || eco === 'java-gradle' || (!eco && pkg.includes(':'))) {
    const [g, a] = pkg.split(':');
    if (g && a) {
      return ver
        ? `https://central.sonatype.com/artifact/${encodeURIComponent(g)}/${encodeURIComponent(a)}/${encodeURIComponent(ver)}`
        : `https://central.sonatype.com/artifact/${encodeURIComponent(g)}/${encodeURIComponent(a)}`;
    }
  }
  if (eco === 'node-npm') {
    const encPkg = pkg.startsWith('@') ? `@${pkg.slice(1).split('/').map(encodeURIComponent).join('/')}` : encodeURIComponent(pkg);
    return ver ? `https://www.npmjs.com/package/${encPkg}/v/${encodeURIComponent(ver)}` : `https://www.npmjs.com/package/${encPkg}`;
  }
  if (eco === 'python-pip') {
    return ver ? `https://pypi.org/project/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}/` : `https://pypi.org/project/${encodeURIComponent(pkg)}/`;
  }
  if (eco === 'go-mod') {
    const vTag = ver ? (ver.startsWith('v') ? ver : `v${ver}`) : null;
    return vTag ? `https://pkg.go.dev/${pkg}@${encodeURIComponent(vTag)}` : `https://pkg.go.dev/${pkg}`;
  }
  if (eco === 'dotnet-nuget') {
    return ver
      ? `https://www.nuget.org/packages/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}`
      : `https://www.nuget.org/packages/${encodeURIComponent(pkg)}`;
  }
  if (eco === 'rust-cargo') {
    return ver ? `https://crates.io/crates/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}` : `https://crates.io/crates/${encodeURIComponent(pkg)}`;
  }
  if (eco === 'ruby-bundler') {
    return ver
      ? `https://rubygems.org/gems/${encodeURIComponent(pkg)}/versions/${encodeURIComponent(ver)}`
      : `https://rubygems.org/gems/${encodeURIComponent(pkg)}`;
  }
  if (eco === 'php-composer') {
    return `https://packagist.org/packages/${pkg}${ver ? `#${encodeURIComponent(ver)}` : ''}`;
  }
  return null;
}

/**
 * Best-effort public registry lookup (Maven Central / npmjs / PyPI / Go Proxy / NuGet / crates.io /
 * RubyGems / Packagist) used ONLY when internal Nexus/Artifactory cannot supply a non-quarantined fix
 * version and network access is allowed. Never modifies internal builds; records verified external version + URL.
 */
export async function queryExternalPublicRegistryFix({
  ecosystem,
  packageKey,
  installedVersion = null,
  minFixFloor = null,
  allowNetwork = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = 6000,
  circuitBreaker = null,
  signal = null
} = {}) {
  const pkg = String(packageKey || '').trim();
  const eco = String(ecosystem || '').toLowerCase() || (pkg.includes(':') ? 'java-maven' : '');
  const fallbackUrl = buildExternalPackageUrl(eco, pkg, minFixFloor || null);
  if (!pkg || !allowNetwork || typeof fetchImpl !== 'function') {
    return {
      queried: false,
      source: 'external-registry-not-queried',
      packageKey: pkg,
      externalFixVersion: minFixFloor || null,
      externalFixUrl: fallbackUrl,
      availableVersions: []
    };
  }

  let publicRegUrl = null;
  if (eco === 'java-maven' || eco === 'java-gradle') publicRegUrl = 'https://repo1.maven.org/maven2';
  else if (eco === 'node-npm') publicRegUrl = 'https://registry.npmjs.org';
  else if (eco === 'python-pip') publicRegUrl = 'https://pypi.org';
  else if (eco === 'go-mod') publicRegUrl = 'https://proxy.golang.org';
  else if (eco === 'dotnet-nuget') publicRegUrl = 'https://api.nuget.org';
  else if (eco === 'rust-cargo') publicRegUrl = 'https://crates.io';
  else if (eco === 'ruby-bundler') publicRegUrl = 'https://rubygems.org';
  else if (eco === 'php-composer') publicRegUrl = 'https://repo.packagist.org';

  if (!publicRegUrl) {
    return {
      queried: false,
      source: 'external-registry-unsupported-ecosystem',
      packageKey: pkg,
      externalFixVersion: minFixFloor || null,
      externalFixUrl: fallbackUrl,
      availableVersions: []
    };
  }

  const res = await querySingleRegistryUrl({
    ecosystem: eco,
    pkg,
    resolvedNexusUrl: publicRegUrl,
    headers: { Accept: 'application/json, application/xml, text/plain, */*' },
    fetchImpl,
    timeoutMs,
    circuitBreaker,
    signal,
    maxAttempts: 2
  });

  const avail = (res.availableVersions || []).filter((v) => !isPrereleaseVersion(v));
  const instP = installedVersion ? parseVersion(installedVersion) : null;
  // P0-3 Guard: NEVER fabricate an "external fix" from installedVersion when no advisory confirms a fix floor!
  if (!minFixFloor) {
    return {
      queried: false,
      source: 'no-confirmed-fix-floor',
      packageKey: pkg,
      externalFixVersion: null,
      externalFixUrl: null,
      availableVersions: avail
    };
  }
  const floor = minFixFloor;
  const qualifies = avail.filter((v) => compareVersions(v, floor) >= 0 && (!installedVersion || compareVersions(v, installedVersion) > 0));
  const sameMajor = instP ? qualifies.filter((v) => parseVersion(v).major === instP.major) : [];
  const chosen =
    sameMajor.length > 0
      ? sameMajor[sameMajor.length - 1]
      : qualifies.length > 0
        ? qualifies[qualifies.length - 1]
        : minFixFloor;

  return {
    queried: Boolean(res.queried),
    source: res.queried ? `public-registry(${res.source})` : 'public-registry-unreachable',
    packageKey: pkg,
    externalFixVersion: chosen,
    externalFixUrl: chosen ? buildExternalPackageUrl(eco, pkg, chosen) : null,
    availableVersions: avail
  };
}

/**
 * Compares reliable external/IQ CVE fix versions against available (non-quarantined) internal Nexus versions
 * using the strict remediation priority:
 *   1. Minor / Patch Quick Win (same-major, EOL-safe >= 3m, >= min reliable fix floor, available & non-quarantined in Nexus)
 *   2. Major Upgrade (lowest EOL-safe major >= min reliable major fix floor, available & non-quarantined in Nexus)
 *   3. No Available Fix (either no upstream fix exists OR no non-quarantined fix >= floor exists in internal Nexus —
 *      in which case `externalFixVersion` and `externalFixUrl` are recorded STRICTLY RECORD-ONLY, NEVER applied!)
 *
 * Also returns `sameMajorCandidateLadder` & `majorCandidateLadder` (newest-first) so build-failure recovery
 * can deterministically step up/down across verified non-quarantined Nexus versions without hallucination.
 */
export function reconcileFixWithNexus({
  ecosystem = null,
  packageKey,
  installedVersion,
  reliableFixedVersions = [],
  internalFixedVersions = [],
  externalFixedVersions = [],
  strictInternalOnly = false,
  advisoryReferences = [],
  nexusInfo = null,
  quarantinedVersions = [],
  minEolMonths = 3,
  minReleaseAgeHours = 72,
  enforceCooldown = true,
  isKev = false,
  referenceDate = null,
  eolCatalog = null
}) {
  const effectiveEnforceCooldown = Boolean(enforceCooldown) && !Boolean(isKev);
  const installed = parseVersion(installedVersion || '0.0.0');
  const internalSet = new Set((internalFixedVersions || []).filter(Boolean).map(String));
  const externalOnlySet = new Set(
    (externalFixedVersions || []).filter((v) => v && !internalSet.has(String(v))).map(String)
  );
  const reliableSorted = Array.from(
    new Set([...(reliableFixedVersions || []), ...(internalFixedVersions || []), ...(externalFixedVersions || [])].filter(Boolean))
  ).sort(compareVersions);
  const nexusQueried = Boolean(nexusInfo?.queried);
  const nexusAvailSet = new Set((nexusInfo?.availableVersions || []).map(String));
  const nexusQuarSet = new Set([
    ...(nexusInfo?.quarantinedVersions || []).map(String),
    ...(quarantinedVersions || []).map(String)
  ]);
  const versionTimestamps = nexusInfo?.versionTimestamps || {};
  const nowMs =
    referenceDate instanceof Date
      ? referenceDate.getTime()
      : referenceDate
        ? new Date(String(referenceDate).includes('T') ? String(referenceDate) : `${referenceDate}T23:59:59Z`).getTime()
        : Date.now();
  const allowPre = isPrereleaseVersion(installedVersion) || reliableSorted.some(isPrereleaseVersion);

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
  let minSameMajorFixFloor = null;
  const minMajorFixFloorByMajor = new Map();

  for (const ver of reliableSorted) {
    if (installedVersion && compareVersions(ver, installedVersion) <= 0) continue;
    const pv = parseVersion(ver);
    if (pv.major === installed.major && !minSameMajorFixFloor) {
      minSameMajorFixFloor = ver;
    } else if (pv.major > installed.major && !minMajorFixFloorByMajor.has(pv.major)) {
      minMajorFixFloorByMajor.set(pv.major, ver);
    }
    const eol = evaluateEolHorizon(packageKey, ver, { referenceDate, minEolMonths, eolCatalog });
    if (!eol.safe) {
      rejectedImminentEol.push({ version: ver, eolDate: eol.eolDate, remainingDays: eol.remainingDays });
    } else {
      eolSafeReliable.push({ version: ver, eolDate: eol.eolDate, remainingDays: eol.remainingDays });
    }
  }

  const hasNexusInventoryEvidence = nexusQueried && (nexusAvailSet.size > 0 || nexusQuarSet.size > 0);
  const nexusConfirmedMissing = Boolean(nexusInfo?.packageNotFoundInNexus);
  // Filter explicitly listed reliable fixes against Nexus availability/quarantine, provenance & cooldown
  const nexusMatched = [];
  const matchedVersionSet = new Set();
  const unavailableOrQuarantinedInNexus = [];
  const supplyChainWarnings = [];
  const findQualifiedNexusMatch = (targetVer) => {
    if (nexusAvailSet.has(targetVer)) return targetVer;
    // Match Maven qualifiers such as `4.1.115` <-> `4.1.115.Final` or `2.15.4` <-> `2.15.4.RELEASE`
    for (const av of nexusAvailSet) {
      if (compareVersions(av, targetVer) === 0 && !nexusQuarSet.has(av)) return av;
    }
    return null;
  };
  for (const cand of eolSafeReliable) {
    const matchedAvailVer = hasNexusInventoryEvidence ? findQualifiedNexusMatch(cand.version) : null;
    const isQuarantined = nexusQuarSet.has(cand.version) || (matchedAvailVer ? nexusQuarSet.has(matchedAvailVer) : false);
    const isExternalOnlyCandidate = externalOnlySet.has(cand.version) && !internalSet.has(cand.version);
    const blockedByStrictInternal =
      Boolean(strictInternalOnly) &&
      isExternalOnlyCandidate &&
      !matchedAvailVer;
    const isAvailable =
      !blockedByStrictInternal &&
      !nexusConfirmedMissing &&
      (!hasNexusInventoryEvidence || Boolean(matchedAvailVer));
    const resolvedVer = matchedAvailVer || cand.version;
    const ageCheck = checkReleaseAge(resolvedVer);
    if (ageCheck.known && !ageCheck.mature) {
      supplyChainWarnings.push({
        version: resolvedVer,
        ageHours: ageCheck.ageHours,
        minReleaseAgeHours,
        publishedAt: ageCheck.publishedAt,
        warning: `Supply-chain cooldown: ${packageKey}@${resolvedVer} was published ${ageCheck.ageHours}h ago (< ${minReleaseAgeHours}h policy).`
      });
    }
    if (isQuarantined || !isAvailable) {
      unavailableOrQuarantinedInNexus.push({
        version: cand.version,
        reason: isQuarantined ? 'quarantined-in-nexus' : 'not-found-in-nexus'
      });
    } else if (effectiveEnforceCooldown && ageCheck.known && !ageCheck.mature) {
      unavailableOrQuarantinedInNexus.push({
        version: resolvedVer,
        reason: `cooldown-lt-${minReleaseAgeHours}h`
      });
    } else {
      nexusMatched.push({ ...cand, version: resolvedVer, releaseAgeHours: ageCheck.ageHours, source: 'reliable-exact' });
      matchedVersionSet.add(resolvedVer);
    }
  }

  // Range-aware Nexus expansion: include ANY non-quarantined, EOL-safe Nexus release >= min fix floor
  // within the same major (or >= min major fix floor for higher majors) so pruned/quarantined floor
  // versions do NOT falsely fail when newer safe minor/patch versions sit in internal Nexus!
  const nexusExpandedCandidates = [];
  if (nexusQueried && (minSameMajorFixFloor || minMajorFixFloorByMajor.size > 0)) {
    const sortedAvail = Array.from(nexusAvailSet).sort(compareVersions);
    for (const ver of sortedAvail) {
      if (matchedVersionSet.has(ver) || nexusQuarSet.has(ver)) continue;
      if (!allowPre && isPrereleaseVersion(ver)) continue;
      if (installedVersion && compareVersions(ver, installedVersion) <= 0) continue;

      const pv = parseVersion(ver);
      const qualifiesSameMajor =
        Boolean(minSameMajorFixFloor) &&
        pv.major === installed.major &&
        compareVersions(ver, minSameMajorFixFloor) >= 0;
      const majorFloor = minMajorFixFloorByMajor.get(pv.major);
      const qualifiesHigherMajor = Boolean(majorFloor) && compareVersions(ver, majorFloor) >= 0;
      if (!qualifiesSameMajor && !qualifiesHigherMajor) continue;

      const eol = evaluateEolHorizon(packageKey, ver, { referenceDate, minEolMonths, eolCatalog });
      if (!eol.safe) continue;
      const ageCheck = checkReleaseAge(ver);
      if (effectiveEnforceCooldown && ageCheck.known && !ageCheck.mature) continue;

      const entry = {
        version: ver,
        eolDate: eol.eolDate,
        remainingDays: eol.remainingDays,
        releaseAgeHours: ageCheck.ageHours,
        source: qualifiesSameMajor ? 'nexus-expanded-same-major' : 'nexus-expanded-major'
      };
      nexusMatched.push(entry);
      matchedVersionSet.add(ver);
      nexusExpandedCandidates.push(ver);
    }
    nexusMatched.sort((a, b) => compareVersions(a.version, b.version));
  }

  const sameMajorCandidateLadder = nexusMatched
    .filter((c) => parseVersion(c.version).major === installed.major)
    .sort((a, b) => compareVersions(b.version, a.version))
    .map((c) => c.version);
  const majorCandidateLadder = nexusMatched
    .filter((c) => parseVersion(c.version).major > installed.major)
    .sort((a, b) => compareVersions(a.version, b.version))
    .map((c) => c.version);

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
    // An internal/reconciled fix version WAS found -> NEVER query or emit an external-only fix!
    const highestReliable = reliableOnlyPick.chosen?.version || matchedPick.chosen.version;
    const expandedToNewer = nexusQueried && matchedPick.chosen.source?.startsWith('nexus-expanded');
    const downgradedForNexus =
      nexusQueried && !expandedToNewer && compareVersions(matchedPick.chosen.version, highestReliable) < 0;
    return {
      status: nexusQueried
        ? expandedToNewer
          ? 'MATCHED_NEWER_NEXUS_MINOR'
          : downgradedForNexus
            ? 'MATCHED_OLDER_NEXUS_VERSION'
            : 'MATCHED_RELIABLE_AND_NEXUS'
        : 'RELIABLE_SOURCE_ONLY',
      selectedVersion: matchedPick.chosen.version,
      upgradeKind: matchedPick.upgradeKind,
      selectedEolDate: matchedPick.chosen.eolDate,
      externalFixVersion: null,
      externalFixUpgradeKind: 'NONE',
      externalFixUrl: null,
      externalRegistryUrl: null,
      externalAdvisoryUrls: [],
      externalFixRecordOnly: false,
      reliableCandidateVersions: eolSafeReliable.map((c) => c.version),
      nexusAvailableVersions: nexusInfo?.availableVersions || [],
      nexusQuarantinedVersions: Array.from(nexusQuarSet),
      nexusExpandedCandidates,
      sameMajorCandidateLadder,
      majorCandidateLadder,
      minSameMajorFixFloor,
      unavailableOrQuarantinedInNexus,
      supplyChainWarnings,
      rejectedImminentEol,
      note: expandedToNewer
        ? `Minimum reliable fix ${minSameMajorFixFloor || highestReliable} was superseded/unavailable in Nexus; sourced latest non-quarantined EOL-safe Nexus release ${matchedPick.chosen.version} (ladder: ${sameMajorCandidateLadder.join(', ') || majorCandidateLadder.join(', ')}).`
        : downgradedForNexus
          ? `Advisory recommends ${highestReliable}, which is unavailable/quarantined in internal Nexus; selected best available non-quarantined internal Nexus fix ${matchedPick.chosen.version}.`
          : nexusQueried
            ? `Confirmed ${matchedPick.chosen.version} in both reliable advisory source and internal Nexus (non-quarantined).`
            : `Selected ${matchedPick.chosen.version} from reliable advisory source (internal Nexus search not configured/offline).`
    };
  }

  // ONLY when NO internal fix is available in internal Nexus/repo:
  // Record best-effort external fix version + clickable URL strictly as RECORD-ONLY (selectedVersion = null, NEVER applied!)
  const externalFixVersion = reliableOnlyPick.chosen?.version || null;
  const externalFixUpgradeKind = reliableOnlyPick.chosen ? reliableOnlyPick.upgradeKind : 'NONE';
  const externalRegistryUrl = externalFixVersion ? buildExternalPackageUrl(ecosystem, packageKey, externalFixVersion) : null;
  const externalAdvisoryUrls = Array.from(
    new Set((advisoryReferences || []).filter((u) => typeof u === 'string' && /^https?:\/\//i.test(u.trim())).map((u) => u.trim()))
  );
  const externalFixUrl = externalRegistryUrl || externalAdvisoryUrls[0] || null;

  const blockedByNexusGap = (nexusQueried || nexusConfirmedMissing || Boolean(strictInternalOnly)) && eolSafeReliable.length > 0;
  return {
    status: blockedByNexusGap ? 'RELIABLE_FIX_MISSING_IN_NEXUS' : 'NO_FIX_AVAILABLE',
    selectedVersion: null,
    upgradeKind: 'NONE',
    selectedEolDate: null,
    externalFixVersion,
    externalFixUpgradeKind,
    externalFixUrl,
    externalRegistryUrl,
    externalAdvisoryUrls,
    externalFixRecordOnly: Boolean(externalFixVersion || externalFixUrl),
    reliableCandidateVersions: eolSafeReliable.map((c) => c.version),
    nexusAvailableVersions: nexusInfo?.availableVersions || [],
    nexusQuarantinedVersions: Array.from(nexusQuarSet),
    nexusExpandedCandidates,
    sameMajorCandidateLadder,
    majorCandidateLadder,
    minSameMajorFixFloor,
    unavailableOrQuarantinedInNexus,
    rejectedImminentEol,
    note: blockedByNexusGap
      ? `No internal Nexus fix is available. RECORD-ONLY external reliable fix: ${externalFixVersion || eolSafeReliable[0].version}${externalFixUrl ? ` (${externalFixUrl})` : ''} — NOT applied to manifests/code; request internal Nexus mirror sync / quarantine review.`
      : 'No internal or upstream EOL-safe fix exists — route to Track E remediation plan + seam tests.'
  };
}

const STDLIB_REPLACEMENT_PATTERNS = [
  /^java\.(?:net|util|io|nio|security|time|text)\./i,
  /^javax\.(?:net\.ssl|crypto)\./i,
  /^node:/i,
  /^(?:urllib(?:\.parse|\.request)?|http\.client|ssl|hashlib|hmac|secrets|json|re|pathlib)$/i,
  /^(?:net\/http|crypto\/[a-z0-9]+|encoding\/json|net\/url)$/i,
  /^System\.(?:Net\.Http|Text\.Json|Security\.Cryptography)/i,
  /\b(?:standard\s+library|stdlib|built-in|native\s+URL)\b/i
];

export function isRuntimeStdlibReplacement(pkg) {
  const s = String(pkg || '').trim();
  if (!s) return false;
  return STDLIB_REPLACEMENT_PATTERNS.some((re) => re.test(s));
}

export function normalizeReplacementPackageKey(rawPkg) {
  const raw = String(rawPkg || '').trim();
  if (!raw) return { raw: '', packageKey: '', requestedVersion: null, purlType: null };

  // Strip trailing parenthetical notes like "(Confluence page:123)"
  const cleaned = raw.replace(/\s*\([^)]*\)\s*$/, '').trim();

  if (cleaned.startsWith('pkg:')) {
    const m = cleaned.match(/^pkg:([^/]+)\/([^@#?]+)(?:@([^#?]+))?/i);
    if (m) {
      const purlType = m[1].toLowerCase();
      const body = decodeURIComponent(m[2]);
      const requestedVersion = m[3] ? decodeURIComponent(m[3]) : null;
      if (purlType === 'maven') {
        const parts = body.split('/').filter(Boolean);
        const packageKey = parts.length >= 2 ? `${parts[0]}:${parts.slice(1).join(':')}` : body;
        return { raw: cleaned, packageKey, requestedVersion, purlType };
      }
      return { raw: cleaned, packageKey: body, requestedVersion, purlType };
    }
  }

  // Maven group:artifact:version
  const mvn3 = cleaned.match(/^([a-z0-9_.-]+:[a-z0-9_.-]+):([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9.]+)?)$/i);
  if (mvn3) {
    return { raw: cleaned, packageKey: mvn3[1], requestedVersion: mvn3[2], purlType: 'maven' };
  }

  // Scoped or unscoped package@version
  const atIdx = cleaned.lastIndexOf('@');
  if (atIdx > 0 && /^[0-9]/.test(cleaned.slice(atIdx + 1))) {
    return {
      raw: cleaned,
      packageKey: cleaned.slice(0, atIdx),
      requestedVersion: cleaned.slice(atIdx + 1),
      purlType: null
    };
  }

  return { raw: cleaned, packageKey: cleaned, requestedVersion: null, purlType: null };
}

/**
 * Treats Internal Nexus as the GOLDEN SOURCE OF TRUTH for `ApprovedReplacementLibrary`
 * availability, quarantine state, and latest EOL-safe version.
 * Confluence wiki entries are treated strictly as non-authoritative SOP/guidance hints
 * and are rejected/demoted whenever Nexus shows them quarantined or absent!
 */
export async function verifyReplacementLibraryAgainstNexus({
  replacement,
  ecosystem = null,
  nexusInfo = null,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  nexusCache = null,
  strictNexusCatalog = false,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  offline = false,
  baseDir = process.cwd(),
  circuitBreaker = null,
  signal = null
} = {}) {
  const norm = normalizeReplacementPackageKey(replacement);
  if (!norm.packageKey) {
    return {
      replacement: '',
      packageKey: '',
      nexusVerificationStatus: 'INVALID_CANDIDATE',
      verifiedInNexus: false,
      goldenVersion: null,
      availableVersions: [],
      quarantinedVersions: [],
      authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
      note: 'Empty replacement candidate.'
    };
  }

  if (isRuntimeStdlibReplacement(norm.packageKey) || isRuntimeStdlibReplacement(norm.raw)) {
    return {
      replacement: norm.raw,
      packageKey: norm.packageKey,
      nexusVerificationStatus: 'STDLIB_BUILTIN',
      verifiedInNexus: true,
      goldenVersion: 'runtime-stdlib',
      availableVersions: ['runtime-stdlib'],
      quarantinedVersions: [],
      authoritativeSource: 'LANGUAGE_RUNTIME_STDLIB',
      note: `${norm.packageKey} is built into the language standard library (zero external Nexus artifact required).`
    };
  }

  let info = nexusInfo;
  if (!info) {
    // Check offline map by normalized packageKey OR raw PURL string first
    const directMap = {};
    if (nexusVersionMap && typeof nexusVersionMap === 'object') {
      const hit =
        nexusVersionMap[norm.packageKey] ||
        nexusVersionMap[norm.packageKey.toLowerCase()] ||
        nexusVersionMap[norm.raw] ||
        nexusVersionMap[norm.raw.toLowerCase()];
      if (hit !== undefined) {
        directMap[norm.packageKey] = hit;
      }
    }
    const effectiveEco =
      ecosystem ||
      (norm.purlType === 'maven' ? 'java-maven' : norm.purlType === 'npm' ? 'node-npm' : norm.purlType === 'pypi' ? 'python-pip' : null);

    info = await queryNexusAvailableVersions({
      ecosystem: effectiveEco,
      packageKey: norm.packageKey,
      nexusUrl: offline ? null : nexusUrl,
      nexusUrls: offline ? null : nexusUrls,
      nexusVersionMap: directMap,
      baseDir,
      circuitBreaker,
      signal,
      ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {}),
      cache: nexusCache || new Map()
    });
    if (!info.queried && strictNexusCatalog) {
      info = { queried: true, source: 'strict-nexus-catalog', availableVersions: [], quarantinedVersions: [], versionTimestamps: {} };
    }
  }

  if (!info?.queried) {
    return {
      replacement: norm.raw,
      packageKey: norm.packageKey,
      requestedVersion: norm.requestedVersion,
      nexusVerificationStatus: 'NEXUS_UNVERIFIED_OFFLINE',
      verifiedInNexus: false,
      goldenVersion: null,
      availableVersions: [],
      quarantinedVersions: [],
      authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
      note: `Internal Nexus was not queried/reachable for ${norm.packageKey}; treat any Confluence entry strictly as non-authoritative SOP guidance until verified against internal Nexus.`
    };
  }

  const quarSet = new Set((info.quarantinedVersions || []).map(String));
  const nonQuarAvail = Array.from(new Set((info.availableVersions || []).map(String)))
    .filter((v) => !quarSet.has(v) && !isPrereleaseVersion(v))
    .sort(compareVersions);

  // If Confluence pinned a specific version and Nexus quarantined it -> explicitly flag stale/quarantined!
  if (norm.requestedVersion && quarSet.has(norm.requestedVersion)) {
    const eolSafeNonQuar = nonQuarAvail.filter((v) => evaluateEolHorizon(norm.packageKey, v, { referenceDate, minEolMonths, eolCatalog }).safe);
    if (eolSafeNonQuar.length === 0) {
      return {
        replacement: norm.raw,
        packageKey: norm.packageKey,
        requestedVersion: norm.requestedVersion,
        nexusVerificationStatus: 'STALE_OR_QUARANTINED_IN_NEXUS',
        verifiedInNexus: false,
        goldenVersion: null,
        availableVersions: [],
        quarantinedVersions: Array.from(quarSet),
        authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
        note: `STALE GUIDANCE: ${norm.packageKey}@${norm.requestedVersion} is QUARANTINED in internal Nexus and no non-quarantined EOL-safe version is available.`
      };
    }
    const golden = eolSafeNonQuar[eolSafeNonQuar.length - 1];
    return {
      replacement: norm.raw,
      packageKey: norm.packageKey,
      requestedVersion: norm.requestedVersion,
      nexusVerificationStatus: 'NEXUS_VERIFIED_GOLDEN',
      verifiedInNexus: true,
      supersededStalePin: true,
      goldenVersion: golden,
      availableVersions: eolSafeNonQuar.reverse(),
      quarantinedVersions: Array.from(quarSet),
      authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
      note: `Internal Nexus Golden Source superseded stale quarantined pin ${norm.requestedVersion} with latest non-quarantined EOL-safe release ${norm.packageKey}@${golden}.`
    };
  }

  const eolSafeAvail = nonQuarAvail.filter((v) =>
    evaluateEolHorizon(norm.packageKey, v, { referenceDate, minEolMonths, eolCatalog }).safe
  );

  if (eolSafeAvail.length > 0) {
    const newestFirst = [...eolSafeAvail].reverse();
    const golden = newestFirst[0];
    return {
      replacement: norm.raw,
      packageKey: norm.packageKey,
      requestedVersion: norm.requestedVersion,
      nexusVerificationStatus: 'NEXUS_VERIFIED_GOLDEN',
      verifiedInNexus: true,
      goldenVersion: golden,
      availableVersions: newestFirst,
      quarantinedVersions: Array.from(quarSet),
      authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
      note: `Confirmed in Internal Nexus Golden Source: ${norm.packageKey}@${golden} is available, non-quarantined, and EOL-safe (>= ${minEolMonths}m).`
    };
  }

  if (quarSet.size > 0) {
    return {
      replacement: norm.raw,
      packageKey: norm.packageKey,
      requestedVersion: norm.requestedVersion,
      nexusVerificationStatus: 'STALE_OR_QUARANTINED_IN_NEXUS',
      verifiedInNexus: false,
      goldenVersion: null,
      availableVersions: [],
      quarantinedVersions: Array.from(quarSet),
      authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
      note: `STALE GUIDANCE REJECTED BY NEXUS: ${norm.packageKey} has only quarantined/EOL versions in internal Nexus (${Array.from(quarSet).join(', ')}) — do NOT adopt.`
    };
  }

  return {
    replacement: norm.raw,
    packageKey: norm.packageKey,
    requestedVersion: norm.requestedVersion,
    nexusVerificationStatus: 'MISSING_IN_NEXUS_UNVERIFIED',
    verifiedInNexus: false,
    goldenVersion: null,
    availableVersions: [],
    quarantinedVersions: [],
    authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
    note: `STALE GUIDANCE REJECTED BY NEXUS: ${norm.packageKey} has 0 non-quarantined EOL-safe versions in internal Nexus — update stale Confluence guidance or select a Nexus-verified alternative.`
  };
}

/**
 * Resolves the authoritative Track E `ApprovedReplacementLibrary` by treating **Internal Nexus as
 * the Golden Source of Truth** and **Confluence as non-authoritative SOP/guidance hints only**:
 *   1. Live-checks Confluence guidance hint (if present) against Internal Nexus.
 *   2. If Confluence hint is QUARANTINED or MISSING in Nexus, flags `staleConfluenceWarning`, rejects
 *      the stale entry, and scans `candidateAlternatives` to promote the highest-ranked Nexus-verified
 *      golden replacement (or runtime stdlib built-in) to Option 1 instead!
 *   3. If Nexus is offline/unconfigured, preserves Confluence hint strictly as `ADVISORY_GUIDANCE_ONLY`
 *      (`NEXUS_UNVERIFIED_OFFLINE`) requiring live Nexus verification before adoption.
 */
export async function resolveGoldenApprovedReplacement({
  confluenceHint = null,
  candidateAlternatives = [],
  ecosystem = null,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  nexusCache = null,
  strictNexusCatalog = false,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  offline = false,
  baseDir = process.cwd(),
  circuitBreaker = null,
  signal = null
} = {}) {
  const evaluatedCandidates = [];
  let staleConfluenceWarning = null;
  let selected = null;

  const verifyOpts = {
    ecosystem,
    nexusUrl,
    nexusUrls,
    nexusVersionMap,
    nexusFetchImpl,
    nexusCache: nexusCache || new Map(),
    strictNexusCatalog,
    minEolMonths,
    referenceDate,
    eolCatalog,
    offline,
    baseDir,
    circuitBreaker,
    signal
  };

  if (confluenceHint?.approvedPkg) {
    const check = await verifyReplacementLibraryAgainstNexus({
      ...verifyOpts,
      replacement: confluenceHint.approvedPkg
    });
    const entry = {
      ...confluenceHint,
      sourceRole: 'CONFLUENCE_SOP_GUIDANCE_HINT',
      authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
      nexusVerificationStatus: check.nexusVerificationStatus,
      verifiedInNexus: check.verifiedInNexus,
      goldenVersion: check.goldenVersion,
      availableVersions: check.availableVersions,
      quarantinedVersions: check.quarantinedVersions,
      nexusNote: check.note,
      supersededStalePin: Boolean(check.supersededStalePin)
    };
    evaluatedCandidates.push(entry);

    if (check.verifiedInNexus) {
      selected = entry;
    } else if (
      check.nexusVerificationStatus === 'STALE_OR_QUARANTINED_IN_NEXUS' ||
      check.nexusVerificationStatus === 'MISSING_IN_NEXUS_UNVERIFIED'
    ) {
      staleConfluenceWarning = {
        deprecatedPkg: confluenceHint.deprecatedPkg || null,
        staleConfluencePkg: confluenceHint.approvedPkg,
        confluencePageId: confluenceHint.provenance?.pageId || null,
        confluencePageVersion: confluenceHint.provenance?.pageVersion || null,
        nexusStatus: check.nexusVerificationStatus,
        reason: check.note
      };
    } else if (check.nexusVerificationStatus === 'NEXUS_UNVERIFIED_OFFLINE') {
      // Nexus could not be queried (offline); keep as advisory SOP hint ONLY if no stdlib/Nexus-verified alternative wins
      selected = { ...entry, advisoryOnly: true };
    }
  }

  // If Confluence hint was absent, stale/quarantined, missing in Nexus, or unverified offline, evaluate candidate alternatives in parallel against Nexus!
  if (!selected || !selected.verifiedInNexus) {
    const filteredAlts = (candidateAlternatives || [])
      .map((alt) => String(alt || '').trim())
      .filter((altStr) => altStr && !(confluenceHint?.approvedPkg && altStr.toLowerCase() === String(confluenceHint.approvedPkg).toLowerCase()));

    const altChecks = await Promise.all(
      filteredAlts.map(async (altStr) => {
        const check = await verifyReplacementLibraryAgainstNexus({
          ...verifyOpts,
          replacement: altStr
        });
        return { altStr, check };
      })
    );

    for (const { altStr, check } of altChecks) {
      const entry = {
        approvedPkg: check.packageKey || altStr,
        purl: altStr,
        notes: check.note,
        sourceRole: check.nexusVerificationStatus === 'STDLIB_BUILTIN' ? 'LANGUAGE_RUNTIME_STDLIB' : 'NEXUS_GOLDEN_CANDIDATE',
        authoritativeSource: check.authoritativeSource,
        nexusVerificationStatus: check.nexusVerificationStatus,
        verifiedInNexus: check.verifiedInNexus,
        goldenVersion: check.goldenVersion,
        availableVersions: check.availableVersions,
        quarantinedVersions: check.quarantinedVersions,
        nexusNote: check.note
      };
      evaluatedCandidates.push(entry);
      if (check.verifiedInNexus) {
        selected = entry;
        break;
      }
    }
  }

  return {
    authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
    selected,
    staleConfluenceWarning,
    evaluatedCandidates
  };
}

const _fleetPomXmlCache = new Map();

/**
 * Fetches a Maven `.pom` XML once per unique `(groupId:artifactId, version)` across the fleet
 * from (1) in-memory fleet cache, (2) offline `pomMap`, (3) local `~/.m2/repository`, (4) TTL disk cache,
 * or (5) internal Nexus / Artifactory / Maven registries via single-flight coalesced HTTP GET.
 *
 * Used by `maven-bom-resolver.mjs` to resolve N-level corporate Parent POM inheritance chains at
 * 0 LLM tokens without running 200 separate `mvn help:effective-pom` invocations.
 */
const _fleetPomInFlightCache = new Map();

export async function fetchMavenPomFromRegistries(
  packageKey,
  version,
  {
    nexusUrl = null,
    nexusUrls = null,
    m2RepoDir = null,
    pomMap = null,
    diskCacheDir = null,
    fetchImpl = globalThis.fetch,
    timeoutMs = 8000,
    circuitBreaker = null,
    signal = null,
    env = process.env
  } = {}
) {
  if (!packageKey || !version || !String(packageKey).includes(':')) {
    return { found: false, pomXml: null, source: null, url: null };
  }
  const [groupId, artifactId] = String(packageKey).trim().split(':');
  const ver = String(version).trim();
  const gavKey = `${groupId}:${artifactId}@${ver}`;

  // 1. Offline pomMap (highest priority for deterministic tests & pre-fetched air-gapped bundles)
  if (pomMap) {
    const mapped = pomMap[gavKey] || pomMap[gavKey.toLowerCase()];
    if (mapped) {
      return { found: true, pomXml: String(mapped), source: 'pom-map', url: null };
    }
  }

  // 2. Local ~/.m2/repository
  const resolvedM2 = m2RepoDir || env.MAVEN_REPO_LOCAL || null;
  if (resolvedM2) {
    const localPomPath = path.join(resolvedM2, ...groupId.split('.'), artifactId, ver, `${artifactId}-${ver}.pom`);
    if (fs.existsSync(localPomPath)) {
      try {
        return {
          found: true,
          pomXml: fs.readFileSync(localPomPath, 'utf8'),
          source: 'local-m2-repo',
          url: localPomPath
        };
      } catch {
        // fall through
      }
    }
  }

  const registries = parseNexusUrls({ nexusUrl, nexusUrls, env });
  const cacheKey = `${gavKey}::${registries.join(',')}`;
  if (_fleetPomXmlCache.has(cacheKey)) {
    return _fleetPomXmlCache.get(cacheKey);
  }

  // 3. Persistent TTL disk cache
  if (diskCacheDir) {
    const cached = readTtlDiskCache(diskCacheDir, 'maven-poms', cacheKey, { ttlMs: NEXUS_TTL_MS });
    if (cached?.found && cached.pomXml) {
      _fleetPomXmlCache.set(cacheKey, cached);
      return cached;
    }
  }

  if (registries.length === 0 || typeof fetchImpl !== 'function') {
    return { found: false, pomXml: null, source: null, url: null };
  }

  // 4. Single-flight coalesced HTTP GET across configured Nexus / Artifactory / Maven registries
  return withSingleFlight(_fleetPomInFlightCache, `maven-pom:${cacheKey}`, async () => {
    const headers = { ...buildNexusAuthHeaders(env), Accept: 'application/xml, text/xml, */*' };
    const relPath = `${groupId.replace(/\./g, '/')}/${artifactId}/${ver}/${artifactId}-${ver}.pom`;
    for (const reg of registries) {
      const url = `${reg}/${relPath}`;
      try {
        const resp = await fetchWithResilience(
          url,
          { method: 'GET', headers },
          {
            fetchImpl,
            timeoutMs,
            totalBudgetMs: Math.max(timeoutMs, 10_000),
            maxAttempts: 2,
            baseDelayMs: 200,
            maxDelayMs: 1500,
            circuitBreaker,
            signal
          }
        );
        if (resp.ok) {
          const text = await resp.text();
          if (text && /<project[\s>]/i.test(text)) {
            const out = { found: true, pomXml: text, source: 'nexus-pom-http', url };
            _fleetPomXmlCache.set(cacheKey, out);
            if (diskCacheDir) writeTtlDiskCache(diskCacheDir, 'maven-poms', cacheKey, out, { ttlMs: NEXUS_TTL_MS });
            return out;
          }
        }
      } catch {
        // try next registry
      }
    }
    const miss = { found: false, pomXml: null, source: 'not-found', url: null };
    return miss;
  });
}

export function clearFleetPomCache() {
  _fleetPomXmlCache.clear();
  _fleetPomInFlightCache.clear();
}
