import fs from 'node:fs';
import path from 'node:path';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';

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
        source: 'nexus-cache'
      };
    }
  }
  return null;
}

/**
 * Queries internal Nexus Repository (REST API v1 / Maven metadata / npm registry / PyPI simple index)
 * OR offline `--nexus-map` / `NEXUS_VERSION_CACHE_DIR` on a best-effort basis to discover which
 * non-quarantined versions of a package are actually available for build.
 */
export async function queryNexusAvailableVersions({
  ecosystem = null,
  packageKey,
  nexusUrl = null,
  nexusVersionMap = {},
  cacheDir = process.env.NEXUS_VERSION_CACHE_DIR,
  baseDir = process.cwd(),
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
  env = process.env,
  cache = null
} = {}) {
  const pkg = String(packageKey || '').trim();
  const cacheKey = `${ecosystem || ''}::${pkg.toLowerCase()}`;
  if (cache && cache.has(cacheKey)) {
    return cache.get(cacheKey);
  }

  const offline = lookupOfflineNexusEntry(pkg, { nexusVersionMap, cacheDir, baseDir });
  if (offline) {
    const qSet = new Set((offline.quarantinedVersions || []).map(String));
    const avail = Array.from(new Set((offline.availableVersions || []).map(String)))
      .filter((v) => !qSet.has(v))
      .sort(compareVersions);
    const res = {
      queried: true,
      source: offline.source,
      packageKey: pkg,
      availableVersions: avail,
      quarantinedVersions: Array.from(qSet).sort(compareVersions),
      warning: null
    };
    if (cache) cache.set(cacheKey, res);
    return res;
  }

  const resolvedNexusUrl = String(nexusUrl || env.NEXUS_URL || '').trim().replace(/\/+$/, '');
  if (!resolvedNexusUrl || typeof fetchImpl !== 'function') {
    const res = {
      queried: false,
      source: 'not-configured',
      packageKey: pkg,
      availableVersions: [],
      quarantinedVersions: [],
      warning: resolvedNexusUrl ? 'HTTP fetch unavailable' : 'NEXUS_URL not configured (using reliable advisory source directly)'
    };
    if (cache) cache.set(cacheKey, res);
    return res;
  }

  const headers = buildNexusAuthHeaders(env);
  const availSet = new Set();
  const quarSet = new Set();
  const errors = [];

  // Build Nexus Repository v1 search URL
  let searchUrl;
  if ((ecosystem === 'java-maven' || ecosystem === 'java-gradle') && pkg.includes(':')) {
    const [groupId, artifactId] = pkg.split(':');
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?maven.groupId=${encodeURIComponent(groupId)}&maven.artifactId=${encodeURIComponent(artifactId)}`;
  } else {
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?name=${encodeURIComponent(pkg)}`;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let resp;
    try {
      resp = await fetchImpl(searchUrl, { method: 'GET', headers, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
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
      const res = {
        queried: true,
        source: 'nexus-rest-v1',
        packageKey: pkg,
        availableVersions: Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions),
        quarantinedVersions: Array.from(quarSet).sort(compareVersions),
        warning: null
      };
      if (cache) cache.set(cacheKey, res);
      return res;
    }
    errors.push(`HTTP ${resp.status} from ${searchUrl}`);
  } catch (err) {
    errors.push(`${err.name === 'AbortError' ? 'timeout' : err.message}`);
  }

  const res = {
    queried: false,
    source: 'nexus-error',
    packageKey: pkg,
    availableVersions: [],
    quarantinedVersions: [],
    warning: `Best-effort Nexus version query failed for ${pkg}: ${errors.join('; ')}`
  };
  if (cache) cache.set(cacheKey, res);
  return res;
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

  // Filter against Nexus availability/quarantine when Nexus was queried or explicit quarantines are known
  const nexusMatched = [];
  const unavailableOrQuarantinedInNexus = [];
  for (const cand of eolSafeReliable) {
    const isQuarantined = nexusQuarSet.has(cand.version);
    const isAvailable = !nexusQueried || nexusAvailSet.has(cand.version);
    if (isQuarantined || !isAvailable) {
      unavailableOrQuarantinedInNexus.push({
        version: cand.version,
        reason: isQuarantined ? 'quarantined-in-nexus' : 'not-found-in-nexus'
      });
    } else {
      nexusMatched.push(cand);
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
