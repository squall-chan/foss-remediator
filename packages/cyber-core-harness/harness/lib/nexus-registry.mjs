import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';
import { readTtlDiskCache, withSingleFlight, writeTtlDiskCache } from './perf-cache.mjs';
import { fetchWithResilience } from './resilience.mjs';
import { loadRsiRuntimeTuningOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';
import {
  extractAdaptiveRegistryItems,
  getCanonicalProp,
  isPlausiblePackageVersion,
  safeJsonParse
} from './payload-adapter.mjs';

const NEXUS_TTL_MS = 6 * 60 * 60 * 1000; // 6h persistent disk TTL for Nexus/Artifactory availability snapshots
const _originRestUnsupported = new Set(); // Remember Artifactory/raw mirror origins returning 404/405 for Nexus REST v1
const _originHealthState = new Map(); // origin -> { ewmaMs, consecutiveFailures, openUntilMs, successCount, failureCount, rateLimitedUntilMs }
const _originSemaphores = new Map(); // origin -> { active, max, queue }

const DEFAULT_MAX_CONCURRENT_PER_ORIGIN = Math.max(2, Number(process.env.FOSS_NEXUS_MAX_PER_ORIGIN) || 6);
const ORIGIN_CIRCUIT_THRESHOLD = 3;
const ORIGIN_CIRCUIT_COOLDOWN_MS = 30_000;

function extractOriginKey(rawUrl) {
  try {
    return new URL(String(rawUrl || '')).origin.toLowerCase();
  } catch {
    return String(rawUrl || '').trim().toLowerCase().replace(/\/+$/, '');
  }
}

export function resetMultiNexusOriginHealth() {
  _originHealthState.clear();
  _originSemaphores.clear();
  _originRestUnsupported.clear();
}

export function getMultiNexusHealthSnapshot() {
  const now = Date.now();
  const out = {};
  for (const [origin, st] of _originHealthState.entries()) {
    const sem = _originSemaphores.get(origin);
    out[origin] = {
      ewmaMs: Math.round(st.ewmaMs),
      consecutiveFailures: st.consecutiveFailures,
      successCount: st.successCount,
      failureCount: st.failureCount,
      circuitOpen: now < st.openUntilMs,
      rateLimited: now < st.rateLimitedUntilMs,
      adaptiveLimit: st.adaptiveLimit ?? sem?.max ?? DEFAULT_MAX_CONCURRENT_PER_ORIGIN,
      activeSockets: sem?.active ?? 0,
      queuedSockets: sem?.queue?.length ?? 0
    };
  }
  return out;
}

function getOrCreateOriginHealth(rawUrl) {
  const origin = extractOriginKey(rawUrl);
  let st = _originHealthState.get(origin);
  if (!st) {
    const baseCap = process.env.FOSS_NEXUS_MAX_PER_ORIGIN
      ? DEFAULT_MAX_CONCURRENT_PER_ORIGIN
      : loadRsiRuntimeTuningOverlay()?.maxPerOrigin ?? DEFAULT_MAX_CONCURRENT_PER_ORIGIN;
    st = {
      ewmaMs: 120,
      consecutiveFailures: 0,
      consecutiveFastHealthy: 0,
      openUntilMs: 0,
      rateLimitedUntilMs: 0,
      successCount: 0,
      failureCount: 0,
      adaptiveLimit: baseCap
    };
    _originHealthState.set(origin, st);
  }
  return st;
}

function isOriginCircuitOpen(rawUrl, now = Date.now()) {
  const st = _originHealthState.get(extractOriginKey(rawUrl));
  if (!st) return false;
  return now < st.openUntilMs || now < st.rateLimitedUntilMs;
}

function pumpOriginSemaphore(sem) {
  if (!sem) return;
  while (sem.active < sem.max && sem.queue.length > 0) {
    const next = sem.queue.shift();
    if (next) {
      sem.active += 1;
      next();
    }
  }
}

export function recordOriginOutcome(rawUrl, { ok = true, latencyMs = 100, rateLimited = false, retryAfterMs = null } = {}) {
  const origin = extractOriginKey(rawUrl);
  const st = getOrCreateOriginHealth(rawUrl);
  const sem = _originSemaphores.get(origin);
  const now = Date.now();
  const maxAdaptiveCap = 16;
  const minAdaptiveCap = 2;

  if (ok) {
    st.successCount += 1;
    st.consecutiveFailures = 0;
    st.openUntilMs = 0;
    st.ewmaMs = st.successCount === 1 ? Math.max(1, latencyMs) : st.ewmaMs * 0.7 + Math.max(1, latencyMs) * 0.3;
    // Dynamically adapt per-origin semaphore independently: fast healthy mirrors scale UP,
    // sluggish regional mirrors gently back off without affecting fast healthy origins!
    if (st.ewmaMs <= 350) {
      st.consecutiveFastHealthy = (st.consecutiveFastHealthy || 0) + 1;
      if (st.consecutiveFastHealthy >= 4 && st.adaptiveLimit < maxAdaptiveCap) {
        st.consecutiveFastHealthy = 0;
        st.adaptiveLimit = Math.min(maxAdaptiveCap, st.adaptiveLimit + 1);
      }
    } else if (st.ewmaMs >= 2000 && st.adaptiveLimit > minAdaptiveCap) {
      st.consecutiveFastHealthy = 0;
      st.adaptiveLimit = Math.max(minAdaptiveCap, st.adaptiveLimit - 1);
    }
  } else {
    st.failureCount += 1;
    st.consecutiveFailures += 1;
    st.consecutiveFastHealthy = 0;
    if (rateLimited) {
      st.rateLimitedUntilMs = now + Math.min(60_000, Math.max(5_000, Number(retryAfterMs) || 15_000));
      st.adaptiveLimit = Math.max(minAdaptiveCap, Math.floor((st.adaptiveLimit || 6) / 2));
    } else if (st.consecutiveFailures >= ORIGIN_CIRCUIT_THRESHOLD) {
      st.openUntilMs = now + ORIGIN_CIRCUIT_COOLDOWN_MS;
      st.adaptiveLimit = minAdaptiveCap;
    } else if (st.adaptiveLimit > minAdaptiveCap) {
      st.adaptiveLimit = Math.max(minAdaptiveCap, st.adaptiveLimit - 1);
    }
  }

  if (sem && !sem.explicitOverride) {
    sem.max = st.adaptiveLimit;
    pumpOriginSemaphore(sem);
  }
}

/**
 * Per-origin runtime-adaptive bounded async semaphore: prevents `N parallel apps × K mirrors`
 * from flooding any single internal Nexus host while letting fast healthy mirrors scale up
 * dynamically (up to 16) and isolating slow/429 mirrors independently (down to 2)!
 */
export async function withOriginSemaphore(rawUrl, fn, maxPerOrigin = undefined) {
  const origin = extractOriginKey(rawUrl);
  const st = getOrCreateOriginHealth(rawUrl);
  const explicitOverride = maxPerOrigin != null && Number.isFinite(Number(maxPerOrigin));
  const cap = explicitOverride
    ? Math.max(1, Math.floor(Number(maxPerOrigin)))
    : Math.max(2, Number(st.adaptiveLimit) || DEFAULT_MAX_CONCURRENT_PER_ORIGIN);
  let sem = _originSemaphores.get(origin);
  if (!sem) {
    sem = { active: 0, max: cap, queue: [], explicitOverride };
    _originSemaphores.set(origin, sem);
  } else {
    sem.explicitOverride = explicitOverride;
    sem.max = cap;
  }
  if (sem.active < sem.max) {
    sem.active += 1;
  } else {
    await new Promise((resolve) => sem.queue.push(resolve));
  }
  try {
    return await fn();
  } finally {
    sem.active = Math.max(0, sem.active - 1);
    pumpOriginSemaphore(sem);
  }
}

const ECO_URL_HINTS = Object.freeze({
  'java-maven': /(?:\/|^)(?:maven|m2|libs-|jcenter|central|releases|snapshots|java)(?:[-_/]|$)/i,
  'java-gradle': /(?:\/|^)(?:maven|m2|gradle|libs-|jcenter|central|releases|java)(?:[-_/]|$)/i,
  'node-npm': /(?:\/|^)(?:npm|node|yarn|pnpm)(?:[-_/]|$)/i,
  'python-pip': /(?:\/|^)(?:pypi|pip|python|simple)(?:[-_/]|$)/i,
  'dotnet-nuget': /(?:\/|^)(?:nuget|v3-flatcontainer|dotnet)(?:[-_/]|$)/i,
  'go-mod': /(?:\/|^)(?:go|goproxy|golang)(?:[-_/]|$)/i,
  'rust-cargo': /(?:\/|^)(?:cargo|crates)(?:[-_/]|$)/i,
  'ruby-bundler': /(?:\/|^)(?:rubygems?|gems?|bundler)(?:[-_/]|$)/i,
  'php-composer': /(?:\/|^)(?:composer|packagist|php)(?:[-_/]|$)/i
});

/**
 * Filters and ranks multiple internal Nexus/Artifactory URLs by ecosystem path affinity + EWMA health:
 *   - Generic / root / multi-format URLs (no explicit foreign ecosystem token in path) stay eligible for ALL ecosystems.
 *   - Explicitly typed foreign URLs (e.g. `/repository/npm-group` when querying Maven) are skipped to eliminate wasted 404 noise.
 *   - Ranks healthy origins fastest-EWMA-first, placing tripped/slow origins last.
 */
export function filterAndRankRegistriesForEcosystem(urls = [], ecosystem = null) {
  const unique = Array.from(new Set((urls || []).map((u) => String(u || '').trim().replace(/\/+$/, '')).filter(Boolean)));
  if (unique.length <= 1) return unique;
  const eco = String(ecosystem || '').toLowerCase();
  const matchingHint = ECO_URL_HINTS[eco] || null;
  const otherHints = Object.entries(ECO_URL_HINTS)
    .filter(([k]) => {
      if (!eco) return false;
      if (k === eco) return false;
      if ((eco === 'java-maven' && k === 'java-gradle') || (eco === 'java-gradle' && k === 'java-maven')) return false;
      return true;
    })
    .map(([, re]) => re);

  const filtered = matchingHint
    ? unique.filter((rawUrl) => {
        let pathname = rawUrl;
        try {
          pathname = new URL(rawUrl).pathname || '/';
        } catch {
          pathname = rawUrl;
        }
        if (matchingHint.test(pathname)) return true;
        // Keep generic / root / multi-format URLs unless path explicitly names another ecosystem!
        const explicitlyForeign = otherHints.some((re) => re.test(pathname));
        return !explicitlyForeign;
      })
    : unique;

  const candidates = filtered.length > 0 ? filtered : unique;
  const now = Date.now();
  return [...candidates].sort((a, b) => {
    const aOpen = isOriginCircuitOpen(a, now) ? 1 : 0;
    const bOpen = isOriginCircuitOpen(b, now) ? 1 : 0;
    if (aOpen !== bOpen) return aOpen - bOpen;
    const ha = _originHealthState.get(extractOriginKey(a));
    const hb = _originHealthState.get(extractOriginKey(b));
    return (ha?.ewmaMs ?? 120) - (hb?.ewmaMs ?? 120);
  });
}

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
  const versions = new Set();
  const raw = String(xmlText || '');
  for (const m of raw.matchAll(/<version>\s*([^<\s]+)\s*<\/version>/gi)) {
    const v = m[1].trim();
    if (isPlausiblePackageVersion(v)) versions.add(v);
  }
  for (const tag of ['release', 'latest']) {
    const m = raw.match(new RegExp(`<${tag}>\\s*([^<\\s]+)\\s*<\\/${tag}>`, 'i'));
    if (m && isPlausiblePackageVersion(m[1].trim())) versions.add(m[1].trim());
  }
  return Array.from(versions).sort(compareVersions);
}

export function parseNpmRegistryMetadata(json) {
  if (!json || typeof json !== 'object') return { versions: [], versionTimestamps: {} };
  const versionSet = new Set();
  if (Array.isArray(json.versions)) {
    for (const v of json.versions) {
      const sv = typeof v === 'object' ? v?.version : v;
      if (isPlausiblePackageVersion(sv)) versionSet.add(String(sv).trim());
    }
  } else if (json.versions && typeof json.versions === 'object') {
    for (const k of Object.keys(json.versions)) {
      if (isPlausiblePackageVersion(k)) versionSet.add(k.trim());
    }
  }
  const distTags = json['dist-tags'] || json.distTags || null;
  if (distTags && typeof distTags === 'object') {
    for (const tv of Object.values(distTags)) {
      if (isPlausiblePackageVersion(tv)) versionSet.add(String(tv).trim());
    }
  }
  const versionTimestamps = {};
  const timeObj = json.time || json.timestamps || json.versionTimestamps || {};
  if (timeObj && typeof timeObj === 'object') {
    for (const [ver, iso] of Object.entries(timeObj)) {
      if (ver !== 'created' && ver !== 'modified' && typeof iso === 'string' && isPlausiblePackageVersion(ver)) {
        versionTimestamps[ver] = iso;
      }
    }
  }
  return { versions: Array.from(versionSet).sort(compareVersions), versionTimestamps };
}

export function parsePypiRegistryMetadata(textOrJson) {
  const versionTimestamps = {};
  const versions = new Set();
  const extractVerFromWheelOrTar = (filename) => {
    const m = String(filename || '').match(/-([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-z0-9._-]*)?)\.(?:whl|tar\.gz|zip|tgz)/i);
    if (!m) return null;
    const cleaned = m[1].replace(/-(?:py[23]|none|any|cp\d+|pp\d+).*$/i, '').trim();
    return isPlausiblePackageVersion(cleaned) ? cleaned : null;
  };
  if (typeof textOrJson === 'object' && textOrJson !== null) {
    if (textOrJson.releases && typeof textOrJson.releases === 'object') {
      for (const [ver, files] of Object.entries(textOrJson.releases)) {
        if (!isPlausiblePackageVersion(ver)) continue;
        versions.add(ver);
        const firstUpload = Array.isArray(files)
          ? files.find((f) => f?.upload_time_iso_8601 || f?.upload_time || f?.['upload-time'])
          : null;
        const ts = firstUpload?.upload_time_iso_8601 || firstUpload?.upload_time || firstUpload?.['upload-time'] || null;
        if (ts) versionTimestamps[ver] = String(ts);
      }
    }
    // PEP 691 JSON Simple Repository API (`{ meta, files: [{ filename, "upload-time" }] }`)
    if (Array.isArray(textOrJson.files)) {
      for (const f of textOrJson.files) {
        const ver = extractVerFromWheelOrTar(f?.filename || f?.url || f?.name);
        if (!ver) continue;
        versions.add(ver);
        const ts = f?.['upload-time'] || f?.upload_time_iso_8601 || f?.upload_time || null;
        if (ts && !versionTimestamps[ver]) versionTimestamps[ver] = String(ts);
      }
    }
    if (isPlausiblePackageVersion(textOrJson.info?.version)) {
      versions.add(String(textOrJson.info.version).trim());
    }
    if (versions.size > 0) {
      return { versions: Array.from(versions).sort(compareVersions), versionTimestamps };
    }
  }
  // PEP 503 Simple HTML index fallback
  for (const m of String(textOrJson || '').matchAll(/-([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-z0-9._-]*)?)\.(?:whl|tar\.gz|zip|tgz)/gi)) {
    const cleaned = m[1].replace(/-(?:py[23]|none|any|cp\d+|pp\d+).*$/i, '').trim();
    if (isPlausiblePackageVersion(cleaned)) versions.add(cleaned);
  }
  return { versions: Array.from(versions).sort(compareVersions), versionTimestamps };
}

const PUBLIC_REGISTRY_HOST_RE =
  /(?:^|\.)(?:repo1?\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.(?:com|org)|search\.maven\.org|registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|proxy\.golang\.org|pkg\.go\.dev|api\.nuget\.org|nuget\.org|crates\.io|index\.crates\.io|rubygems\.org|repo\.packagist\.org|packagist\.org)$/i;

export function isPublicRegistryUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    return PUBLIC_REGISTRY_HOST_RE.test(u.hostname);
  } catch {
    return false;
  }
}

/**
 * Extracts internal scoped npm registry mappings (`@scope:registry=https://...`) from repo `.npmrc`
 * (and optional user `~/.npmrc`) — URLs ONLY (NEVER auth tokens or passwords, GR-004).
 */
export function extractScopedNpmRegistries({
  repoDir = null,
  includeHostUserConfigs = false,
  homeDir = null
} = {}) {
  const scoped = {};
  const readNpmrc = (filePath) => {
    if (!filePath || !fs.existsSync(filePath)) return;
    try {
      for (const line of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
        const stripped = line.replace(/^\s*#.*$/, '').trim();
        if (!stripped) continue;
        const m = stripped.match(/^(@[a-z0-9._-]+):registry\s*=\s*(https?:\/\/\S+)/i);
        if (!m) continue;
        const scope = m[1].toLowerCase();
        const url = m[2].trim().replace(/\/+$/, '');
        if (!url || url.includes('${') || isPublicRegistryUrl(url)) continue;
        if (!scoped[scope]) scoped[scope] = url;
      }
    } catch {
      // ignore unreadable .npmrc
    }
  };
  if (repoDir && fs.existsSync(repoDir)) {
    readNpmrc(path.join(repoDir, '.npmrc'));
  }
  const resolvedHome = homeDir || (includeHostUserConfigs ? os.homedir() : null);
  if (resolvedHome) {
    readNpmrc(path.join(resolvedHome, '.npmrc'));
  }
  return scoped;
}

/**
 * Discovers ALL configured internal Nexus / Artifactory / corporate mirror registry URLs by merging:
 *   1. Explicit CLI/API `--nexus-urls` / `--nexus-url`
 *   2. Environment `NEXUS_URLS` / `NEXUS_URL` / internal `GOPROXY` entries
 *   3. `toolchainSetup.nexusUrls` + `Agent.md` / Confluence `sdlcContext.nexusUrls`
 *   4. ALL repo-local polyglot build configs (root + nested `pom.xml`, `.mvn/settings.xml`,
 *      Gradle `build.gradle*`/`settings.gradle*`, Node `.npmrc` including `@scope:registry=` / `.yarnrc.yml` /
 *      `package.json`, Python `pip.conf`/`pip.ini`/`pyproject.toml`/`requirements.txt`,
 *      .NET `NuGet.Config`, Rust `.cargo/config.toml`, Ruby `Gemfile`, PHP `composer.json`)
 *   5. Optional Maven `settings.xml` (`m2SettingsPath` or `FOSS_M2_SETTINGS_XML`) and optional host
 *      user configs (`~/.m2/settings.xml`, `~/.npmrc`, `~/.config/pip/pip.conf`, `~/.nuget/NuGet/NuGet.Config`,
 *      `~/.gradle/init.gradle`) — URL tags ONLY (zero credentials, GR-004).
 *
 * Never treats a single internal Nexus source as the whole picture; filters out public internet hosts.
 */
export function discoverInternalRegistryUrls({
  repoDir = null,
  sdlcContext = null,
  toolchainSetup = null,
  nexusUrl = null,
  nexusUrls = null,
  m2SettingsPath = process.env.FOSS_M2_SETTINGS_XML || null,
  includeHostUserConfigs = false,
  homeDir = null,
  env = process.env
} = {}) {
  const discovered = new Set();

  const addIfInternal = (raw) => {
    const cleaned = String(raw || '').trim().replace(/^['"]|['"]$/g, '').replace(/\/+$/, '');
    if (!cleaned || !/^https?:\/\//i.test(cleaned)) return;
    if (cleaned.includes('${')) return;
    if (isPublicRegistryUrl(cleaned)) return;
    discovered.add(cleaned);
  };

  for (const u of parseNexusUrls({ nexusUrl, nexusUrls, env })) addIfInternal(u);
  if (env?.GOPROXY) {
    for (const part of String(env.GOPROXY).split(/[,;\s]+/)) {
      if (/^https?:\/\//i.test(part.trim())) addIfInternal(part.trim());
    }
  }

  for (const u of toolchainSetup?.nexusUrls || []) addIfInternal(u);
  for (const u of sdlcContext?.agentNexusUrls || []) addIfInternal(u);
  for (const u of sdlcContext?.nexusUrls || []) addIfInternal(u);
  for (const u of sdlcContext?.confluenceNexusUrls || []) addIfInternal(u);
  if (sdlcContext?.cyberToolUrls?.nexus) addIfInternal(sdlcContext.cyberToolUrls.nexus);

  const extractXmlRepoUrls = (xml) => {
    const stripped = String(xml || '').replace(/<!--[\s\S]*?-->/g, '');
    for (const blockRe of [
      /<repositories>([\s\S]*?)<\/repositories>/gi,
      /<pluginRepositories>([\s\S]*?)<\/pluginRepositories>/gi,
      /<mirrors>([\s\S]*?)<\/mirrors>/gi
    ]) {
      for (const bm of stripped.matchAll(blockRe)) {
        for (const um of bm[1].matchAll(/<url>\s*(https?:\/\/[^<\s]+)\s*<\/url>/gi)) {
          addIfInternal(um[1]);
        }
      }
    }
  };

  const extractGradleRepoUrls = (text) => {
    const cleaned = String(text || '');
    for (const m of cleaned.matchAll(/\b(?:url\s*(?:=|\()?\s*(?:uri\s*\(\s*)?['"]|(?:maven|ivy)\s*\{\s*url\s*['"])(https?:\/\/[^'"\s)]+)/gi)) {
      addIfInternal(m[1]);
    }
  };

  const extractNpmrcUrls = (text) => {
    for (const line of String(text || '').split(/\r?\n/)) {
      if (/^\s*#/.test(line)) continue;
      const m = line.match(/^\s*(?:@[a-z0-9._-]+:)?registry\s*=\s*(https?:\/\/\S+)/i);
      if (m) addIfInternal(m[1]);
    }
  };

  const extractPipUrls = (text) => {
    for (const line of String(text || '').split(/\r?\n/)) {
      const m = line.match(/(?:^|\s)(?:--)?(?:extra-)?index-url\s*[=\s]\s*(https?:\/\/\S+)/i);
      if (m) addIfInternal(m[1]);
    }
  };

  const extractNugetConfigUrls = (xml) => {
    const stripped = String(xml || '').replace(/<!--[\s\S]*?-->/g, '');
    for (const m of stripped.matchAll(/<add\s+[^>]*value\s*=\s*["'](https?:\/\/[^"'\s]+)["']/gi)) {
      addIfInternal(m[1]);
    }
  };

  const safeRead = (p) => {
    try {
      return p && fs.existsSync(p) && fs.statSync(p).isFile() ? fs.readFileSync(p, 'utf8') : null;
    } catch {
      return null;
    }
  };

  if (repoDir && fs.existsSync(repoDir)) {
    // Root & shallow submodule pom.xml + repo-local Maven settings.xml
    const rootPom = safeRead(path.join(repoDir, 'pom.xml'));
    if (rootPom) {
      extractXmlRepoUrls(rootPom);
      for (const modMatch of rootPom.matchAll(/<module>\s*([^<\s]+)\s*<\/module>/gi)) {
        const subPom = safeRead(path.join(repoDir, modMatch[1], 'pom.xml'));
        if (subPom) extractXmlRepoUrls(subPom);
      }
    }
    for (const localSettings of [path.join(repoDir, '.mvn', 'settings.xml'), path.join(repoDir, 'settings.xml')]) {
      const raw = safeRead(localSettings);
      if (raw) extractXmlRepoUrls(raw);
    }

    // Gradle build & settings scripts
    for (const gf of ['build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts']) {
      const raw = safeRead(path.join(repoDir, gf));
      if (raw) extractGradleRepoUrls(raw);
    }

    // Node: .npmrc (default + @scope:registry), .yarnrc.yml, package.json publishConfig.registry
    const npmrcRaw = safeRead(path.join(repoDir, '.npmrc'));
    if (npmrcRaw) extractNpmrcUrls(npmrcRaw);
    const yarnrcRaw = safeRead(path.join(repoDir, '.yarnrc.yml'));
    if (yarnrcRaw) {
      for (const m of yarnrcRaw.matchAll(/npmRegistryServer\s*:\s*["']?(https?:\/\/[^\s"']+)/gi)) {
        addIfInternal(m[1]);
      }
    }
    const pkgJsonRaw = safeRead(path.join(repoDir, 'package.json'));
    if (pkgJsonRaw) {
      try {
        const pkg = JSON.parse(pkgJsonRaw);
        if (pkg?.publishConfig?.registry) addIfInternal(pkg.publishConfig.registry);
      } catch {
        // ignore invalid package.json
      }
    }

    // Python: pip.conf, pip.ini, requirements.txt, pyproject.toml
    for (const pf of ['pip.conf', 'pip.ini', 'requirements.txt']) {
      const raw = safeRead(path.join(repoDir, pf));
      if (raw) extractPipUrls(raw);
    }
    const pyprojRaw = safeRead(path.join(repoDir, 'pyproject.toml'));
    if (pyprojRaw) {
      for (const m of pyprojRaw.matchAll(/\burl\s*=\s*["'](https?:\/\/[^"'\s]+)["']/gi)) {
        addIfInternal(m[1]);
      }
    }

    // .NET NuGet.Config / nuget.config
    for (const nf of ['NuGet.Config', 'nuget.config']) {
      const raw = safeRead(path.join(repoDir, nf));
      if (raw) extractNugetConfigUrls(raw);
    }

    // Rust .cargo/config.toml
    const cargoRaw = safeRead(path.join(repoDir, '.cargo', 'config.toml'));
    if (cargoRaw) {
      for (const m of cargoRaw.matchAll(/\bindex\s*=\s*["'](?:sparse\+)?(https?:\/\/[^"'\s]+)["']/gi)) {
        addIfInternal(m[1]);
      }
    }

    // Ruby Gemfile & PHP composer.json
    const gemfileRaw = safeRead(path.join(repoDir, 'Gemfile'));
    if (gemfileRaw) {
      for (const m of gemfileRaw.matchAll(/^\s*source\s+["'](https?:\/\/[^"'\s]+)["']/gim)) {
        addIfInternal(m[1]);
      }
    }
    const composerRaw = safeRead(path.join(repoDir, 'composer.json'));
    if (composerRaw) {
      try {
        const comp = JSON.parse(composerRaw);
        const repos = Array.isArray(comp?.repositories)
          ? comp.repositories
          : comp?.repositories && typeof comp.repositories === 'object'
            ? Object.values(comp.repositories)
            : [];
        for (const r of repos) {
          if (r?.url) addIfInternal(r.url);
        }
      } catch {
        // ignore malformed composer.json
      }
    }
  }

  if (m2SettingsPath) {
    const raw = safeRead(m2SettingsPath);
    if (raw) extractXmlRepoUrls(raw);
  }

  // Optional host user configs (URLs ONLY — zero credentials per GR-004)
  const resolvedHome = homeDir || (includeHostUserConfigs ? os.homedir() : null);
  if (resolvedHome) {
    const userM2 = safeRead(path.join(resolvedHome, '.m2', 'settings.xml'));
    if (userM2) extractXmlRepoUrls(userM2);
    const userNpmrc = safeRead(path.join(resolvedHome, '.npmrc'));
    if (userNpmrc) extractNpmrcUrls(userNpmrc);
    for (const p of [
      path.join(resolvedHome, '.config', 'pip', 'pip.conf'),
      path.join(resolvedHome, '.pip', 'pip.conf'),
      path.join(resolvedHome, 'pip', 'pip.ini')
    ]) {
      const raw = safeRead(p);
      if (raw) extractPipUrls(raw);
    }
    for (const p of [
      path.join(resolvedHome, '.nuget', 'NuGet', 'NuGet.Config'),
      path.join(resolvedHome, 'AppData', 'Roaming', 'NuGet', 'NuGet.Config')
    ]) {
      const raw = safeRead(p);
      if (raw) extractNugetConfigUrls(raw);
    }
    const userGradle = safeRead(path.join(resolvedHome, '.gradle', 'init.gradle'));
    if (userGradle) extractGradleRepoUrls(userGradle);
  }

  return Array.from(discovered);
}

/**
 * Parses one or more internal/external Nexus/Artifactory registry URLs from CLI flags AND env vars
 * (`--nexus-urls`, comma/semicolon-separated `--nexus-url`, `NEXUS_URLS`, `NEXUS_URL`).
 * Merges CLI + env sources (explicit-first order, deduplicated) so supplying a single `--nexus-url`
 * NEVER discards additional internal Nexus sources configured in `NEXUS_URLS` / `NEXUS_URL`!
 */
export function parseNexusUrls({ nexusUrl = null, nexusUrls = null, env = process.env, strictExplicitOnly = false } = {}) {
  const rawList = [];
  if (Array.isArray(nexusUrls)) rawList.push(...nexusUrls);
  else if (typeof nexusUrls === 'string') rawList.push(nexusUrls);
  if (Array.isArray(nexusUrl)) rawList.push(...nexusUrl);
  else if (typeof nexusUrl === 'string') rawList.push(nexusUrl);
  if (!strictExplicitOnly || rawList.length === 0) {
    if (env?.NEXUS_URLS) rawList.push(env.NEXUS_URLS);
    if (env?.NEXUS_URL) rawList.push(env.NEXUS_URL);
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
  let restSucceeded = false;
  let restTruncated = false;
  let searchUrl;
  if ((ecosystem === 'java-maven' || ecosystem === 'java-gradle') && pkg.includes(':')) {
    const [groupId, artifactId] = pkg.split(':');
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?maven.groupId=${encodeURIComponent(groupId)}&maven.artifactId=${encodeURIComponent(artifactId)}&sort=version`;
  } else {
    searchUrl = `${resolvedNexusUrl}/service/rest/v1/search?name=${encodeURIComponent(pkg)}&sort=version`;
  }

  if (!_originRestUnsupported.has(resolvedNexusUrl) && !isPublicRegistryUrl(resolvedNexusUrl)) {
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
          const parsedRest = safeJsonParse(await resp.text());
          if (!parsedRest.ok || !parsedRest.data) {
            errors.push(`Non-JSON response from ${pageUrl}: ${parsedRest.error}`);
            break;
          }
          restOk = true;
          const adaptedPage = extractAdaptiveRegistryItems(parsedRest.data);
          for (const qv of adaptedPage.quarantinedVersions) quarSet.add(qv);
          for (const av of adaptedPage.availableVersions) availSet.add(av);
          for (const [verStr, lm] of Object.entries(adaptedPage.versionTimestamps || {})) {
            if (!versionTimestamps[verStr] || String(lm) > String(versionTimestamps[verStr])) {
              versionTimestamps[verStr] = String(lm);
            }
          }
          pageUrl = adaptedPage.continuationToken
            ? `${searchUrl}&continuationToken=${encodeURIComponent(adaptedPage.continuationToken)}`
            : null;
        } else {
          if (pages === 1 && (resp.status === 404 || resp.status === 405)) {
            _originRestUnsupported.add(resolvedNexusUrl);
          }
          errors.push(`HTTP ${resp.status} from ${pageUrl}`);
          break;
        }
      }
      restSucceeded = restOk;
      restTruncated = Boolean(restOk && pageUrl);
      // Fast return ONLY when REST completed without pagination truncation; if truncated (e.g. >250 versions),
      // continue to protocol fallback (maven-metadata.xml / npm JSON / PyPI JSON) and MERGE so newest versions
      // past page 5 are NEVER missed!
      if (restOk && !restTruncated && (availSet.size > 0 || quarSet.size > 0)) {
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
    if (resolvedNexusUrl.includes('repo1.maven.org')) {
      fallbackTargets.push({
        kind: 'maven-central-solr',
        url: `https://search.maven.org/solrsearch/select?q=${encodeURIComponent(`g:"${g}" AND a:"${a}"`)}&core=gav&rows=100&wt=json`
      });
    }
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
      const mergeProtocolResult = (protocolSource, protoVersions, protoTs = {}) => {
        for (const v of protoVersions || []) availSet.add(String(v));
        Object.assign(versionTimestamps, protoTs || {});
        return {
          queried: true,
          registryUrl: resolvedNexusUrl,
          source: restTruncated ? `nexus-rest-v1+${protocolSource}` : protocolSource,
          availableVersions: Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions),
          quarantinedVersions: Array.from(quarSet).sort(compareVersions),
          versionTimestamps,
          errors
        };
      };
      if (target.kind === 'maven-xml') {
        const versions = parseMavenMetadataXml(text);
        if (versions.length > 0) return mergeProtocolResult('maven-metadata-xml', versions);
      } else if (target.kind === 'maven-central-solr') {
        const parsedJson = safeJsonParse(text);
        const docs = Array.isArray(parsedJson.data?.response?.docs) ? parsedJson.data.response.docs : [];
        const tsMap = {};
        const verSet = new Set();
        for (const doc of docs) {
          const v = doc?.v || doc?.latestVersion;
          if (!isPlausiblePackageVersion(v)) continue;
          const clean = String(v).trim();
          verSet.add(clean);
          if (doc?.timestamp && Number.isFinite(Number(doc.timestamp))) {
            tsMap[clean] = new Date(Number(doc.timestamp)).toISOString();
          }
        }
        const versions = Array.from(verSet).sort(compareVersions);
        if (versions.length > 0) return mergeProtocolResult('maven-central-solr', versions, tsMap);
      } else if (target.kind === 'npm-json') {
        const parsedJson = safeJsonParse(text);
        if (!parsedJson.ok) { errors.push(`Non-JSON npm response from ${target.url}`); continue; }
        const parsed = parseNpmRegistryMetadata(parsedJson.data);
        if (parsed.versions.length > 0) return mergeProtocolResult('npm-registry-json', parsed.versions, parsed.versionTimestamps);
      } else if (target.kind === 'pypi-json' || target.kind === 'pypi-simple') {
        const parsedJson = safeJsonParse(text);
        const input = parsedJson.ok ? parsedJson.data : text;
        const parsed = parsePypiRegistryMetadata(input);
        if (parsed.versions.length > 0) return mergeProtocolResult(target.kind, parsed.versions, parsed.versionTimestamps);
      } else if (target.kind === 'go-proxy-list') {
        const versions = Array.from(
          new Set(
            text
              .split(/\r?\n/)
              .map((s) => s.trim().replace(/^v/, ''))
              .filter((v) => isPlausiblePackageVersion(v))
          )
        ).sort(compareVersions);
        if (versions.length > 0) return mergeProtocolResult('go-proxy-list', versions);
      } else if (target.kind === 'nuget-flat') {
        const parsedJson = safeJsonParse(text);
        if (!parsedJson.ok || !parsedJson.data) { errors.push(`Non-JSON NuGet response from ${target.url}`); continue; }
        const json = parsedJson.data;
        const verSet = new Set();
        for (const v of json.versions || []) {
          if (isPlausiblePackageVersion(v)) verSet.add(String(v).trim());
        }
        // NuGet v3 Registration Index shape (`items[].items[].catalogEntry.version`)
        for (const page of json.items || []) {
          for (const leaf of page?.items || []) {
            const cv = leaf?.catalogEntry?.version || leaf?.version;
            if (isPlausiblePackageVersion(cv)) verSet.add(String(cv).trim());
          }
        }
        const versions = Array.from(verSet).sort(compareVersions);
        if (versions.length > 0) return mergeProtocolResult('nuget-flatcontainer', versions);
      } else if (target.kind === 'crates-api') {
        const parsedJson = safeJsonParse(text);
        if (!parsedJson.ok || !parsedJson.data) { errors.push(`Non-JSON crates response from ${target.url}`); continue; }
        const json = parsedJson.data;
        const tsMap = {};
        const versions = [];
        for (const v of json.versions || []) {
          if (!v || typeof v !== 'object') continue;
          const yanked = Boolean(getCanonicalProp(v, ['yanked', 'is_yanked']).value);
          const num = getCanonicalProp(v, ['num', 'version', 'number']).value;
          if (!isPlausiblePackageVersion(num) || yanked) continue;
          const clean = String(num).trim();
          versions.push(clean);
          const ts = getCanonicalProp(v, ['created_at', 'createdAt', 'published_at']).value;
          if (ts) tsMap[clean] = String(ts);
        }
        if (versions.length > 0) return mergeProtocolResult('crates-api', versions, tsMap);
      } else if (target.kind === 'rubygems-api') {
        const parsedJson = safeJsonParse(text);
        if (!parsedJson.ok || !parsedJson.data) { errors.push(`Non-JSON rubygems response from ${target.url}`); continue; }
        const arr = Array.isArray(parsedJson.data) ? parsedJson.data : parsedJson.data?.versions || [];
        const tsMap = {};
        const versions = [];
        for (const v of Array.isArray(arr) ? arr : []) {
          if (!v || typeof v !== 'object') continue;
          const yanked = Boolean(getCanonicalProp(v, ['yanked', 'is_yanked']).value);
          const num = getCanonicalProp(v, ['number', 'version', 'num']).value;
          if (!isPlausiblePackageVersion(num) || yanked) continue;
          const clean = String(num).trim();
          versions.push(clean);
          const ts = getCanonicalProp(v, ['created_at', 'createdAt', 'built_at']).value;
          if (ts) tsMap[clean] = String(ts);
        }
        if (versions.length > 0) return mergeProtocolResult('rubygems-api', versions, tsMap);
      } else if (target.kind === 'composer-p2') {
        const parsedJson = safeJsonParse(text);
        if (!parsedJson.ok || !parsedJson.data) { errors.push(`Non-JSON composer response from ${target.url}`); continue; }
        const json = parsedJson.data;
        const entries = json?.packages?.[pkg.toLowerCase()] || json?.packages?.[pkg] || [];
        const tsMap = {};
        const versions = [];
        for (const v of Array.isArray(entries) ? entries : []) {
          const num = String(v?.version || v?.version_normalized || '').replace(/^v/, '').trim();
          if (!isPlausiblePackageVersion(num) || /dev/i.test(num)) continue;
          versions.push(num);
          if (v.time) tsMap[num] = String(v.time);
        }
        if (versions.length > 0) return mergeProtocolResult('composer-p2', versions, tsMap);
      }
    } catch (err) {
      errors.push(`${resolvedNexusUrl} (${target.kind}): ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      if (err?.circuitOpen || err?.code === 'CIRCUIT_OPEN') break;
    }
  }

  // If truncated REST search succeeded with items even though protocol fallback failed, return merged REST data
  if (restSucceeded && (availSet.size > 0 || quarSet.size > 0)) {
    return {
      queried: true,
      registryUrl: resolvedNexusUrl,
      source: restTruncated ? 'nexus-rest-v1-truncated' : 'nexus-rest-v1',
      availableVersions: Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions),
      quarantinedVersions: Array.from(quarSet).sort(compareVersions),
      versionTimestamps,
      errors
    };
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
  cache = null,
  maxPerOrigin = DEFAULT_MAX_CONCURRENT_PER_ORIGIN,
  useOriginHealthCircuit = true
} = {}) {
  const pkg = String(packageKey || '').trim();
  const rawUrls = parseNexusUrls({ nexusUrl, nexusUrls, env });
  const resolvedUrls = filterAndRankRegistriesForEcosystem(rawUrls, ecosystem);
  // Canonicalize cache key alphabetically so dynamic EWMA latency re-ranking NEVER causes cache misses!
  const canonicalUrlKey = [...resolvedUrls].sort().join('|');
  const cacheKey = `${ecosystem || ''}::${pkg.toLowerCase()}::${canonicalUrlKey}`;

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
        configuredRegistries: ['offline-map'],
        checkedRegistries: ['offline-map'],
        unreachableRegistries: [],
        allInternalRegistriesVerified: true,
        packageNotFoundInNexus: false,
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
        configuredRegistries: resolvedUrls,
        checkedRegistries: [],
        unreachableRegistries: resolvedUrls,
        allInternalRegistriesVerified: false,
        packageNotFoundInNexus: false,
        registrySources: [],
        warning: resolvedUrls.length > 0 ? 'HTTP fetch unavailable' : 'NEXUS_URL / NEXUS_URLS not configured (using reliable advisory source directly)'
      };
    }

    // Check persistent 6h TTL disk cache before hitting live corporate Nexus
    const diskHit = cacheDir ? readTtlDiskCache(cacheDir, 'nexus', cacheKey, { ttlMs: NEXUS_TTL_MS }) : null;
    if (diskHit) return diskHit;

    const headers = buildNexusAuthHeaders(env);
    const perRegistry = await Promise.all(
      resolvedUrls.map(async (url) => {
        if (useOriginHealthCircuit && isOriginCircuitOpen(url)) {
          return {
            queried: false,
            registryUrl: url,
            source: 'origin-circuit-open',
            availableVersions: [],
            quarantinedVersions: [],
            versionTimestamps: {},
            skippedCircuitOpen: true,
            latencyMs: 0,
            errors: [`${url}: skipped while per-origin circuit breaker is open`]
          };
        }
        return withOriginSemaphore(
          url,
          async () => {
            const t0 = Date.now();
            const r = await querySingleRegistryUrl({
              ecosystem,
              pkg,
              resolvedNexusUrl: url,
              headers,
              fetchImpl,
              timeoutMs,
              circuitBreaker,
              signal,
              maxAttempts
            });
            const latencyMs = Date.now() - t0;
            const rateLimited = (r.errors || []).some((e) => /\bHTTP 429\b/i.test(String(e)));
            if (useOriginHealthCircuit) {
              recordOriginOutcome(url, { ok: Boolean(r.queried), latencyMs, rateLimited });
            }
            return { ...r, latencyMs };
          },
          maxPerOrigin
        );
      })
    );

    const succeeded = perRegistry.filter((r) => r.queried);
    const failed = perRegistry.filter((r) => !r.queried);
    const allErrors = perRegistry.flatMap((r) => r.errors || []);
    const quarSet = new Set();
    const availSet = new Set();
    const mergedTimestamps = {};
    const registrySources = [];
    const versionRegistryMap = {};

    // Sort succeeded responses fastest-first so `versionRegistryMap[ver][0]` is the fastest healthy internal mirror!
    const succeededByLatency = [...succeeded].sort((a, b) => (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999));

    for (const r of succeededByLatency) {
      for (const q of r.quarantinedVersions || []) quarSet.add(String(q));
      for (const a of r.availableVersions || []) {
        const av = String(a);
        availSet.add(av);
        if (!versionRegistryMap[av]) versionRegistryMap[av] = [];
        if (!versionRegistryMap[av].includes(r.registryUrl)) versionRegistryMap[av].push(r.registryUrl);
      }
      Object.assign(mergedTimestamps, r.versionTimestamps || {});
      registrySources.push({
        url: r.registryUrl,
        source: r.source,
        availableCount: (r.availableVersions || []).length,
        quarantinedCount: (r.quarantinedVersions || []).length,
        latencyMs: r.latencyMs ?? null,
        notFound: Boolean(r.packageNotFoundInNexus)
      });
    }

    const checkedRegistries = succeededByLatency.map((r) => r.registryUrl);
    const unreachableRegistries = failed.map((r) => r.registryUrl);
    const allInternalRegistriesVerified = resolvedUrls.length > 0 && unreachableRegistries.length === 0;
    const allConfirmedNotFound =
      allInternalRegistriesVerified && perRegistry.every((r) => Boolean(r.packageNotFoundInNexus));

    if (succeeded.length > 0) {
      // Fail-safe across multiple corporate Nexus registries: if ANY internal Nexus Firewall quarantined a version, exclude it!
      const availableVersions = Array.from(availSet).filter((v) => !quarSet.has(v)).sort(compareVersions);
      for (const qv of quarSet) delete versionRegistryMap[qv];
      const res = {
        queried: true,
        source: succeeded.length > 1 ? `multi-registry(${succeeded.map((s) => s.source).join('+')})` : succeeded[0].source,
        packageKey: pkg,
        availableVersions,
        quarantinedVersions: Array.from(quarSet).sort(compareVersions),
        versionTimestamps: mergedTimestamps,
        versionRegistryMap,
        rankedHealthyRegistries: checkedRegistries,
        configuredRegistries: resolvedUrls,
        checkedRegistries,
        unreachableRegistries,
        allInternalRegistriesVerified,
        packageNotFoundInNexus: allConfirmedNotFound,
        registrySources,
        warning:
          unreachableRegistries.length > 0
            ? `Partial internal Nexus verification (${checkedRegistries.length}/${resolvedUrls.length} reached; unreachable: ${unreachableRegistries.join(', ')}): ${allErrors.join('; ')}`
            : null
      };
      if (cacheDir && allInternalRegistriesVerified) writeTtlDiskCache(cacheDir, 'nexus', cacheKey, res, { ttlMs: NEXUS_TTL_MS });
      return res;
    }

    return {
      queried: false,
      source: 'nexus-error',
      packageKey: pkg,
      availableVersions: [],
      quarantinedVersions: [],
      versionTimestamps: {},
      configuredRegistries: resolvedUrls,
      checkedRegistries: [],
      unreachableRegistries: resolvedUrls,
      allInternalRegistriesVerified: false,
      packageNotFoundInNexus: false,
      registrySources: [],
      warning: `Best-effort registry query failed across all ${resolvedUrls.length} internal registry(ies) for ${pkg}: ${allErrors.join('; ')}`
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
 * version satisfying the IQ advisory minimum requirement. Never modifies internal builds; records
 * BOTH latest external minor AND latest external major versions + their clickable upstream package URLs.
 * Supports single-flight coalescing via `cache` to eliminate duplicate external requests under high parallelism.
 */
export async function queryExternalPublicRegistryFix({
  ecosystem,
  packageKey,
  installedVersion = null,
  minFixFloor = null,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  allowNetwork = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = 6000,
  circuitBreaker = null,
  signal = null,
  cache = null
} = {}) {
  const pkg = String(packageKey || '').trim();
  const eco = String(ecosystem || '').toLowerCase() || (pkg.includes(':') ? 'java-maven' : '');
  const instP = installedVersion ? parseVersion(installedVersion) : null;
  const floorP = minFixFloor ? parseVersion(minFixFloor) : null;
  const fallbackIsSameMajor = Boolean(instP && floorP && floorP.major === instP.major);
  const fallbackIsHigherMajor = Boolean(instP && floorP && floorP.major > instP.major);
  const fallbackUrl = minFixFloor ? buildExternalPackageUrl(eco, pkg, minFixFloor) : null;

  if (!pkg || !allowNetwork || typeof fetchImpl !== 'function') {
    const extMinor = fallbackIsSameMajor ? minFixFloor : null;
    const extMajor = fallbackIsHigherMajor ? minFixFloor : null;
    return {
      queried: false,
      source: 'external-registry-not-queried',
      packageKey: pkg,
      externalFixVersion: minFixFloor || null,
      externalFixUrl: fallbackUrl,
      externalLatestMinorVersion: extMinor,
      externalLatestMajorVersion: extMajor,
      externalMinorPackageUrl: extMinor ? buildExternalPackageUrl(eco, pkg, extMinor) : null,
      externalMajorPackageUrl: extMajor ? buildExternalPackageUrl(eco, pkg, extMajor) : null,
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
    const extMinor = fallbackIsSameMajor ? minFixFloor : null;
    const extMajor = fallbackIsHigherMajor ? minFixFloor : null;
    return {
      queried: false,
      source: 'external-registry-unsupported-ecosystem',
      packageKey: pkg,
      externalFixVersion: minFixFloor || null,
      externalFixUrl: fallbackUrl,
      externalLatestMinorVersion: extMinor,
      externalLatestMajorVersion: extMajor,
      externalMinorPackageUrl: extMinor ? buildExternalPackageUrl(eco, pkg, extMinor) : null,
      externalMajorPackageUrl: extMajor ? buildExternalPackageUrl(eco, pkg, extMajor) : null,
      availableVersions: []
    };
  }

  // P0-3 Guard: NEVER fabricate an "external fix" from installedVersion when no advisory confirms a fix floor!
  if (!minFixFloor) {
    return {
      queried: false,
      source: 'no-confirmed-fix-floor',
      packageKey: pkg,
      externalFixVersion: null,
      externalFixUrl: null,
      externalLatestMinorVersion: null,
      externalLatestMajorVersion: null,
      externalMinorPackageUrl: null,
      externalMajorPackageUrl: null,
      availableVersions: []
    };
  }

  const sfKey = `external-pub::${eco}::${pkg.toLowerCase()}`;
  const res = await withSingleFlight(cache, sfKey, () =>
    querySingleRegistryUrl({
      ecosystem: eco,
      pkg,
      resolvedNexusUrl: publicRegUrl,
      headers: {
        Accept: 'application/json, application/xml, text/plain, */*',
        'User-Agent': 'foss-remediator/1.0'
      },
      fetchImpl,
      timeoutMs,
      circuitBreaker,
      signal,
      maxAttempts: 2
    })
  );

  const avail = (res.availableVersions || []).filter((v) => !isPrereleaseVersion(v)).sort(compareVersions);
  const floor = minFixFloor;
  const rawQualifies = avail.filter((v) => compareVersions(v, floor) >= 0 && (!installedVersion || compareVersions(v, installedVersion) > 0));
  const eolSafeQualifies = rawQualifies.filter(
    (v) => evaluateEolHorizon(pkg, v, { referenceDate, minEolMonths, eolCatalog }).safe
  );
  // Honor GR-009 (>= 3-month EOL) on external versions: prefer EOL-safe qualifying versions,
  // and NEVER return a still-vulnerable version (< minFixFloor) as an external fix!
  const qualifies = eolSafeQualifies.length > 0 ? eolSafeQualifies : rawQualifies;
  const sameMajorQualifying = instP ? qualifies.filter((v) => parseVersion(v).major === instP.major) : [];
  const higherMajorQualifying = instP ? qualifies.filter((v) => parseVersion(v).major > instP.major) : [];

  const externalLatestMinorVersion =
    sameMajorQualifying.length > 0
      ? sameMajorQualifying[sameMajorQualifying.length - 1]
      : fallbackIsSameMajor
        ? minFixFloor
        : null;
  const externalLatestMajorVersion =
    higherMajorQualifying.length > 0
      ? higherMajorQualifying[higherMajorQualifying.length - 1]
      : fallbackIsHigherMajor
        ? minFixFloor
        : null;

  const chosen =
    sameMajorQualifying.length > 0
      ? sameMajorQualifying[sameMajorQualifying.length - 1]
      : higherMajorQualifying.length > 0
        ? higherMajorQualifying[higherMajorQualifying.length - 1]
        : minFixFloor;

  return {
    queried: Boolean(res.queried),
    source: res.queried ? `public-registry(${res.source})` : 'public-registry-unreachable',
    packageKey: pkg,
    externalFixVersion: chosen,
    externalFixUrl: chosen ? buildExternalPackageUrl(eco, pkg, chosen) : null,
    externalLatestMinorVersion,
    externalLatestMajorVersion,
    externalMinorPackageUrl: externalLatestMinorVersion ? buildExternalPackageUrl(eco, pkg, externalLatestMinorVersion) : null,
    externalMajorPackageUrl: externalLatestMajorVersion ? buildExternalPackageUrl(eco, pkg, externalLatestMajorVersion) : null,
    externalMinorMeetsAdvisoryFloor: Boolean(
      externalLatestMinorVersion && compareVersions(externalLatestMinorVersion, floor) >= 0
    ),
    externalMajorMeetsAdvisoryFloor: Boolean(
      externalLatestMajorVersion && compareVersions(externalLatestMajorVersion, floor) >= 0
    ),
    availableVersions: avail
  };
}

/**
 * Directly probes EVERY configured internal Nexus / Artifactory server for an exact
 * `(packageKey, version)` before allowing that version to be labeled "external-only (record-only)".
 * Prevents false "missing in internal Nexus" verdicts caused by REST pagination limits,
 * unindexed proxy repositories, qualifier suffixes (`.Final`), or multi-server splits.
 */
export async function verifyVersionAcrossAllInternalNexus({
  ecosystem = null,
  packageKey,
  version,
  nexusUrl = null,
  nexusUrls = null,
  nexusInfo = null,
  quarantinedVersions = [],
  fetchImpl = globalThis.fetch,
  timeoutMs = 6000,
  circuitBreaker = null,
  signal = null,
  env = process.env,
  cache = null,
  maxPerOrigin = DEFAULT_MAX_CONCURRENT_PER_ORIGIN,
  useOriginHealthCircuit = true
} = {}) {
  const pkg = String(packageKey || '').trim();
  const ver = String(version || '').trim();
  const eco = String(ecosystem || '').toLowerCase() || (pkg.includes(':') ? 'java-maven' : '');
  const resolvedUrls = parseNexusUrls({ nexusUrl, nexusUrls, env }).filter((u) => !isPublicRegistryUrl(u));
  const mergedConfigured = filterAndRankRegistriesForEcosystem(
    [
      ...resolvedUrls,
      ...((nexusInfo?.configuredRegistries || []).filter((u) => u && u !== 'offline-map' && !isPublicRegistryUrl(u)))
    ],
    eco
  );

  const quarSet = new Set([
    ...(nexusInfo?.quarantinedVersions || []).map(String),
    ...(quarantinedVersions || []).map(String)
  ]);

  // 1. Check already-fetched internal Nexus inventory first (including qualifier equivalence e.g. 4.1.115 <-> 4.1.115.Final)
  let foundInInventory = null;
  let quarantinedInInternal = false;
  for (const qv of quarSet) {
    if (qv === ver || (ver && compareVersions(qv, ver) === 0)) {
      quarantinedInInternal = true;
    }
  }
  if (!quarantinedInInternal && ver) {
    for (const av of nexusInfo?.availableVersions || []) {
      if (av === ver || compareVersions(av, ver) === 0) {
        if (!quarSet.has(av)) {
          foundInInventory = av;
          break;
        }
      }
    }
  }

  // Offline-map-only mode (no live internal URLs configured)
  if (mergedConfigured.length === 0 || typeof fetchImpl !== 'function') {
    const offlineConfigured = (nexusInfo?.configuredRegistries || []).includes('offline-map');
    const allVerified = offlineConfigured ? Boolean(nexusInfo?.allInternalRegistriesVerified) : false;
    return {
      directProbeExecuted: false,
      packageKey: pkg,
      version: ver,
      foundInInternal: Boolean(foundInInventory && !quarantinedInInternal),
      quarantinedInInternal,
      foundVersion: foundInInventory && !quarantinedInInternal ? foundInInventory : null,
      foundRegistryUrl: foundInInventory ? nexusInfo?.registrySources?.[0]?.url || 'offline-map' : null,
      totalConfiguredRegistries: offlineConfigured ? 1 : mergedConfigured.length,
      configuredRegistries: offlineConfigured ? ['offline-map'] : mergedConfigured,
      checkedRegistries: offlineConfigured ? ['offline-map'] : [],
      unreachableRegistries: offlineConfigured ? [] : mergedConfigured,
      allInternalRegistriesVerified: allVerified,
      confirmedAbsentInAllInternal: !foundInInventory && allVerified
    };
  }

  const headers = buildNexusAuthHeaders(env);
  const probeOneRegistry = async (regUrl) => {
    const base = String(regUrl).replace(/\/+$/, '');
    let sawReachableResponse = false;
    let foundVer = null;
    let quarantined = false;
    const errors = [];

    // Probe A: Exact-version Nexus REST v1 search (bypasses multi-page truncation on popular artifacts!)
    if (!_originRestUnsupported.has(base)) {
      let exactSearchUrl;
      if ((eco === 'java-maven' || eco === 'java-gradle') && pkg.includes(':')) {
        const [g, a] = pkg.split(':');
        exactSearchUrl = `${base}/service/rest/v1/search?maven.groupId=${encodeURIComponent(g)}&maven.artifactId=${encodeURIComponent(a)}&version=${encodeURIComponent(ver)}`;
      } else {
        exactSearchUrl = `${base}/service/rest/v1/search?name=${encodeURIComponent(pkg)}&version=${encodeURIComponent(ver)}`;
      }
      try {
        const resp = await fetchWithResilience(
          exactSearchUrl,
          { method: 'GET', headers },
          { fetchImpl, timeoutMs, maxAttempts: 2, baseDelayMs: 150, maxDelayMs: 1000, circuitBreaker, signal }
        );
        if (resp.ok) {
          const parsedSearch = safeJsonParse(await resp.text());
          if (parsedSearch.ok && parsedSearch.data) {
            sawReachableResponse = true;
            const adapted = extractAdaptiveRegistryItems(parsedSearch.data);
            for (const qv of adapted.quarantinedVersions) {
              if (qv === ver || compareVersions(qv, ver) === 0) quarantined = true;
            }
            if (!quarantined) {
              for (const av of adapted.availableVersions) {
                if (av === ver || compareVersions(av, ver) === 0) {
                  foundVer = av;
                  break;
                }
              }
            }
            if (quarantined || foundVer) {
              return { regUrl: base, reachable: true, foundVer, quarantined, errors };
            }
          } else {
            errors.push(`Non-JSON exact-rest response from ${exactSearchUrl}`);
          }
        } else if (resp.status === 404 || resp.status === 405) {
          _originRestUnsupported.add(base);
        } else if (resp.status === 403) {
          sawReachableResponse = true;
          quarantined = true;
          return { regUrl: base, reachable: true, foundVer: null, quarantined: true, errors };
        } else {
          errors.push(`HTTP ${resp.status} from ${exactSearchUrl}`);
        }
      } catch (err) {
        errors.push(`${base} exact-rest: ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      }
    }

    // Probe B: Direct artifact/version endpoint on standard registry protocols (catches unindexed proxy/hosted repos!)
    const directUrls = [];
    if ((eco === 'java-maven' || eco === 'java-gradle') && pkg.includes(':')) {
      const [g, a] = pkg.split(':');
      directUrls.push({
        kind: 'maven-pom',
        url: `${base}/${g.replace(/\./g, '/')}/${encodeURIComponent(a)}/${encodeURIComponent(ver)}/${encodeURIComponent(a)}-${encodeURIComponent(ver)}.pom`
      });
    } else if (eco === 'node-npm') {
      const encPkg = pkg.startsWith('@') ? `@${pkg.slice(1).split('/').map(encodeURIComponent).join('/')}` : encodeURIComponent(pkg);
      directUrls.push({ kind: 'npm-ver', url: `${base}/${encPkg}/${encodeURIComponent(ver)}` });
      if (pkg.startsWith('@')) {
        directUrls.push({ kind: 'npm-packument', url: `${base}/${encodeURIComponent(pkg)}` });
      }
    } else if (eco === 'python-pip') {
      directUrls.push({ kind: 'pypi-ver', url: `${base}/pypi/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}/json` });
    } else if (eco === 'dotnet-nuget') {
      directUrls.push({ kind: 'nuget-flat', url: `${base}/v3-flatcontainer/${encodeURIComponent(pkg.toLowerCase())}/index.json` });
    } else if (eco === 'go-mod') {
      const escapedGo = pkg.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);
      const vTag = ver.startsWith('v') ? ver : `v${ver}`;
      directUrls.push({ kind: 'go-info', url: `${base}/${escapedGo}/@v/${encodeURIComponent(vTag)}.info` });
    } else if (eco === 'rust-cargo') {
      directUrls.push({ kind: 'crates-api', url: `${base}/api/v1/crates/${encodeURIComponent(pkg)}` });
    } else if (eco === 'ruby-bundler') {
      directUrls.push({ kind: 'rubygems-api', url: `${base}/api/v1/versions/${encodeURIComponent(pkg)}.json` });
    } else if (eco === 'php-composer' && pkg.includes('/')) {
      directUrls.push({ kind: 'composer-p2', url: `${base}/p2/${pkg.toLowerCase()}.json` });
    }

    for (const target of directUrls) {
      try {
        const resp = await fetchWithResilience(
          target.url,
          { method: 'GET', headers: { ...headers, 'User-Agent': 'foss-remediator/1.0' } },
          { fetchImpl, timeoutMs, maxAttempts: 2, baseDelayMs: 150, maxDelayMs: 1000, circuitBreaker, signal }
        );
        if (resp.status === 404) {
          sawReachableResponse = true;
          continue;
        }
        if (resp.status === 403) {
          sawReachableResponse = true;
          quarantined = true;
          return { regUrl: base, reachable: true, foundVer: null, quarantined: true, errors };
        }
        if (resp.ok) {
          sawReachableResponse = true;
          if (target.kind === 'nuget-flat') {
            const parsed = safeJsonParse(await resp.text());
            if (parsed.ok && parsed.data) {
              const allVers = [...(parsed.data.versions || [])];
              for (const pg of parsed.data.items || []) {
                for (const lf of pg?.items || []) {
                  if (lf?.catalogEntry?.version) allVers.push(lf.catalogEntry.version);
                }
              }
              const hit = allVers.find((v) => String(v) === ver || compareVersions(String(v), ver) === 0);
              if (hit) foundVer = String(hit);
            }
          } else if (target.kind === 'npm-packument') {
            const parsed = safeJsonParse(await resp.text());
            if (parsed.ok && parsed.data) {
              const meta = parseNpmRegistryMetadata(parsed.data);
              const hit = meta.versions.find((v) => v === ver || compareVersions(v, ver) === 0);
              if (hit) foundVer = hit;
            }
          } else if (target.kind === 'crates-api' || target.kind === 'rubygems-api' || target.kind === 'composer-p2') {
            const parsed = safeJsonParse(await resp.text());
            if (parsed.ok && parsed.data) {
              const arr =
                target.kind === 'composer-p2'
                  ? parsed.data?.packages?.[pkg.toLowerCase()] || parsed.data?.packages?.[pkg] || []
                  : Array.isArray(parsed.data)
                    ? parsed.data
                    : parsed.data?.versions || [];
              const hit = (Array.isArray(arr) ? arr : []).find((entry) => {
                if (!entry || entry.yanked || entry.is_yanked) return false;
                const cand = String(entry.num || entry.number || entry.version || '').replace(/^v/, '').trim();
                return cand && (cand === ver || compareVersions(cand, ver) === 0);
              });
              if (hit) foundVer = String(hit.num || hit.number || hit.version).replace(/^v/, '').trim();
            }
          } else {
            foundVer = ver;
          }
          if (foundVer) return { regUrl: base, reachable: true, foundVer, quarantined: false, errors };
        } else {
          errors.push(`HTTP ${resp.status} from ${target.url}`);
        }
      } catch (err) {
        errors.push(`${base} ${target.kind}: ${err.name === 'AbortError' ? 'timeout' : err.message}`);
      }
    }

    return { regUrl: base, reachable: sawReachableResponse, foundVer, quarantined, errors };
  };

  // Fast-path: if initial multi-Nexus inventory ALREADY verified ALL internal registries and confirmed
  // this exact version is present and non-quarantined, skip redundant live double-check round-trips!
  if (foundInInventory && !quarantinedInInternal && nexusInfo?.allInternalRegistriesVerified) {
    return {
      directProbeExecuted: false,
      packageKey: pkg,
      version: ver,
      foundInInternal: true,
      quarantinedInInternal: false,
      foundVersion: foundInInventory,
      foundRegistryUrl:
        nexusInfo?.versionRegistryMap?.[foundInInventory]?.[0] || nexusInfo?.registrySources?.[0]?.url || null,
      totalConfiguredRegistries: mergedConfigured.length,
      configuredRegistries: mergedConfigured,
      checkedRegistries: nexusInfo?.checkedRegistries || mergedConfigured,
      unreachableRegistries: [],
      allInternalRegistriesVerified: true,
      confirmedAbsentInAllInternal: false
    };
  }

  const canonicalProbeKey = [...mergedConfigured].sort().join('|');
  const probeSfKey = `verify-all-nexus::${eco}::${pkg.toLowerCase()}::${ver}::${canonicalProbeKey}`;
  return withSingleFlight(cache, probeSfKey, async () => {
    const probes = await Promise.all(
      mergedConfigured.map((regUrl) => {
        if (useOriginHealthCircuit && isOriginCircuitOpen(regUrl)) {
          return { regUrl, reachable: false, foundVer: null, quarantined: false, errors: [`${regUrl}: circuit open`] };
        }
        return withOriginSemaphore(
          regUrl,
          async () => {
            const t0 = Date.now();
            const r = await probeOneRegistry(regUrl);
            if (useOriginHealthCircuit) {
              recordOriginOutcome(regUrl, { ok: Boolean(r.reachable), latencyMs: Date.now() - t0 });
            }
            return r;
          },
          maxPerOrigin
        );
      })
    );
    const checkedRegistries = [];
    const unreachableRegistries = [];
    let foundVersion = foundInInventory || null;
    let foundRegistryUrl = foundInInventory ? nexusInfo?.versionRegistryMap?.[foundInInventory]?.[0] || nexusInfo?.registrySources?.[0]?.url || null : null;

    for (const p of probes) {
      if (p.reachable) checkedRegistries.push(p.regUrl);
      else unreachableRegistries.push(p.regUrl);
      if (p.quarantined) quarantinedInInternal = true;
      if (p.foundVer && !foundVersion) {
        foundVersion = p.foundVer;
        foundRegistryUrl = p.regUrl;
      }
    }

    // Fail-safe across all internal Nexus servers: if ANY internal Nexus server quarantined it, never promote!
    const foundInInternal = Boolean(foundVersion && !quarantinedInInternal);
    const allInternalRegistriesVerified = mergedConfigured.length > 0 && unreachableRegistries.length === 0;
    const confirmedAbsentInAllInternal = !foundInInternal && allInternalRegistriesVerified;

    return {
      directProbeExecuted: true,
      packageKey: pkg,
      version: ver,
      foundInInternal,
      quarantinedInInternal,
      foundVersion: foundInInternal ? foundVersion : null,
      foundRegistryUrl: foundInInternal ? foundRegistryUrl : null,
      totalConfiguredRegistries: mergedConfigured.length,
      configuredRegistries: mergedConfigured,
      checkedRegistries,
      unreachableRegistries,
      allInternalRegistriesVerified,
      confirmedAbsentInAllInternal
    };
  });
}

/**
 * Evaluates whether the LATEST non-quarantined, EOL-safe version(s) available in internal Nexus/Artifactory
 * already satisfy the minimum fix requirement from the Sonatype IQ advisory report.
 *
 * Principle #2 Gate: External reliable source lookups are ONLY permitted when the latest internal versions
 * CANNOT meet the advisory minimum requirement (or no advisory minimum requirement was reported).
 */
export function evaluateInternalMeetsAdvisoryMinimum({
  packageKey = '',
  installedVersion = null,
  advisoryMinRequirement = null,
  nexusInfo = null,
  quarantinedVersions = [],
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  allowPrerelease = false
} = {}) {
  const installed = installedVersion ? parseVersion(installedVersion) : null;
  const allowPre = allowPrerelease || (installedVersion ? isPrereleaseVersion(installedVersion) : false);
  const quarSet = new Set([
    ...(nexusInfo?.quarantinedVersions || []).map(String),
    ...(quarantinedVersions || []).map(String)
  ]);
  const nonQuar = Array.from(new Set((nexusInfo?.availableVersions || []).map(String)))
    .filter((v) => v && !quarSet.has(v) && (allowPre || !isPrereleaseVersion(v)))
    .sort(compareVersions);

  const eolSafe = nonQuar.filter(
    (v) => evaluateEolHorizon(packageKey, v, { referenceDate, minEolMonths, eolCatalog }).safe
  );
  const latestInternalRawVersion = nonQuar.length > 0 ? nonQuar[nonQuar.length - 1] : null;
  const latestInternalVersion = eolSafe.length > 0 ? eolSafe[eolSafe.length - 1] : null;
  const sameMajorSafe =
    installed != null ? eolSafe.filter((v) => parseVersion(v).major === installed.major) : [];
  const higherMajorSafe =
    installed != null ? eolSafe.filter((v) => parseVersion(v).major > installed.major) : [];
  const latestInternalSameMajorVersion = sameMajorSafe.length > 0 ? sameMajorSafe[sameMajorSafe.length - 1] : null;
  const latestInternalHigherMajorVersion = higherMajorSafe.length > 0 ? higherMajorSafe[higherMajorSafe.length - 1] : null;

  if (!advisoryMinRequirement) {
    return {
      advisoryMinRequirement: null,
      latestInternalVersion,
      latestInternalSameMajorVersion,
      internalLatestMinorVersion: latestInternalSameMajorVersion,
      internalLatestMajorVersion: latestInternalHigherMajorVersion,
      latestInternalRawVersion,
      internalMeetsAdvisoryRequirement: false,
      internalMeetsSameMajorRequirement: false,
      gapReason: 'NO_ADVISORY_MIN_REQUIREMENT'
    };
  }

  const meetsOverall = Boolean(latestInternalVersion && compareVersions(latestInternalVersion, advisoryMinRequirement) >= 0);
  const meetsSameMajor = Boolean(
    latestInternalSameMajorVersion &&
      installed != null &&
      parseVersion(advisoryMinRequirement).major === installed.major &&
      compareVersions(latestInternalSameMajorVersion, advisoryMinRequirement) >= 0
  );

  let gapReason = 'INTERNAL_MEETS_ADVISORY_MIN_REQUIREMENT';
  if (!meetsOverall) {
    if (latestInternalRawVersion && compareVersions(latestInternalRawVersion, advisoryMinRequirement) >= 0) {
      gapReason = 'INTERNAL_LATEST_IMMINENT_EOL';
    } else if (latestInternalVersion) {
      gapReason = 'INTERNAL_LATEST_BELOW_ADVISORY_MIN_REQUIREMENT';
    } else {
      gapReason = 'INTERNAL_NO_VERSIONS_REPORTED';
    }
  }

  return {
    advisoryMinRequirement: String(advisoryMinRequirement),
    latestInternalVersion,
    latestInternalSameMajorVersion,
    internalLatestMinorVersion: latestInternalSameMajorVersion,
    internalLatestMajorVersion: latestInternalHigherMajorVersion,
    latestInternalRawVersion,
    internalMeetsAdvisoryRequirement: meetsOverall,
    internalMeetsSameMajorRequirement: meetsSameMajor,
    gapReason
  };
}

/**
 * Shared finalization step for Principle #2:
 *   1. If an internal fix was already selected, skips external lookup entirely.
 *   2. Otherwise (ONLY when no internal fix exists AND a confirmed fix floor exists), performs best-effort
 *      external public registry lookup AND runs `verifyVersionAcrossAllInternalNexus()` across EVERY
 *      configured internal Nexus server!
 *   3. If ANY internal Nexus server actually hosts that exact non-quarantined EOL-safe version,
 *      PROMOTES it back to an internal fix (`externalFixRecordOnly: false`).
 *   4. Otherwise records `externalFixVersion` + clickable `externalFixUrl` (`externalFixRecordOnly: true`,
 *      `selectedVersion: null`) alongside `internalNexusExhaustion` audit proof (`confirmedAbsentInAllInternal`,
 *      `checkedRegistries`, `unreachableRegistries`).
 */
export async function finalizeExternalFixWithAllNexusDoubleCheck({
  reconciliation,
  ecosystem = null,
  packageKey,
  installedVersion = null,
  iqMinFixVersion = null,
  internalIqVersions = [],
  advisoryReferences = [],
  nexusInfo = null,
  nexusUrl = null,
  nexusUrls = null,
  quarantinedVersions = [],
  allowExternalNetwork = false,
  offline = false,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  fetchImpl = globalThis.fetch,
  circuitBreaker = null,
  signal = null,
  externalCache = null,
  env = process.env
} = {}) {
  if (!reconciliation || reconciliation.selectedVersion || !packageKey) {
    return reconciliation;
  }
  if (reconciliation.status !== 'RELIABLE_FIX_MISSING_IN_NEXUS' && reconciliation.status !== 'NO_FIX_AVAILABLE') {
    return reconciliation;
  }

  const appendReasoning = (base, step) => [
    ...(Array.isArray(base) ? base : []),
    step
  ];

  // Anti-False-No-Fix Guard: If internal Sonatype IQ ALREADY reported a minimum fix version (`iqMinFixVersion`),
  // verify it directly across ALL configured internal Nexus servers FIRST before ever falling back to external!
  const effectiveIqMin =
    iqMinFixVersion ||
    (Array.isArray(internalIqVersions) && internalIqVersions.length > 0
      ? [...internalIqVersions].sort(compareVersions)[0]
      : null);

  const internalGapCheck = evaluateInternalMeetsAdvisoryMinimum({
    packageKey,
    installedVersion,
    advisoryMinRequirement: effectiveIqMin || reconciliation.minSameMajorFixFloor || null,
    nexusInfo,
    quarantinedVersions,
    minEolMonths,
    referenceDate,
    eolCatalog
  });

  let iqProbe = null;
  if (effectiveIqMin) {
    const hasExplicitOfflineInventory =
      (nexusInfo?.configuredRegistries || []).includes('offline-map') &&
      ((nexusInfo?.availableVersions?.length || 0) > 0 || (nexusInfo?.quarantinedVersions?.length || 0) > 0);
    const offlineFoundInAvail =
      hasExplicitOfflineInventory &&
      (nexusInfo?.availableVersions || []).some((av) => av === effectiveIqMin || compareVersions(av, effectiveIqMin) === 0);
    const offlineQuarantined =
      (nexusInfo?.quarantinedVersions || []).some((qv) => qv === effectiveIqMin || compareVersions(qv, effectiveIqMin) === 0) ||
      (quarantinedVersions || []).some((qv) => qv === effectiveIqMin || compareVersions(qv, effectiveIqMin) === 0);

    iqProbe = !offline
      ? await verifyVersionAcrossAllInternalNexus({
          ecosystem,
          packageKey,
          version: effectiveIqMin,
          nexusUrl,
          nexusUrls,
          nexusInfo,
          quarantinedVersions,
          fetchImpl,
          circuitBreaker,
          signal,
          cache: externalCache,
          env
        })
      : {
          directProbeExecuted: false,
          packageKey,
          version: effectiveIqMin,
          foundInInternal: Boolean(offlineFoundInAvail && !offlineQuarantined),
          quarantinedInInternal: offlineQuarantined,
          foundVersion: offlineFoundInAvail && !offlineQuarantined ? effectiveIqMin : null,
          foundRegistryUrl: offlineFoundInAvail && !offlineQuarantined ? 'offline-map' : null,
          totalConfiguredRegistries: (nexusInfo?.configuredRegistries || []).length,
          configuredRegistries: nexusInfo?.configuredRegistries || [],
          checkedRegistries: nexusInfo?.checkedRegistries || [],
          unreachableRegistries: nexusInfo?.unreachableRegistries || [],
          allInternalRegistriesVerified: Boolean(nexusInfo?.allInternalRegistriesVerified),
          confirmedAbsentInAllInternal: Boolean(hasExplicitOfflineInventory && !offlineFoundInAvail)
        };

    const eol = evaluateEolHorizon(packageKey, iqProbe.foundVersion || effectiveIqMin, {
      referenceDate,
      minEolMonths,
      eolCatalog
    });
    const instMajor = installedVersion ? parseVersion(installedVersion).major : null;

    if (iqProbe.foundInInternal && !iqProbe.quarantinedInInternal && iqProbe.foundVersion && eol.safe) {
      const foundMajor = parseVersion(iqProbe.foundVersion).major;
      const isSameMaj = instMajor !== null && foundMajor === instMajor;
      return {
        ...reconciliation,
        status: 'CONFIRMED_IN_INTERNAL_NEXUS_DIRECT_PROBE',
        selectedVersion: iqProbe.foundVersion,
        upgradeKind: isSameMaj ? 'SAME_MAJOR' : 'MAJOR',
        selectedEolDate: eol.eolDate,
        iqMinFixVersion: effectiveIqMin,
        latestInternalVersion: iqProbe.foundVersion,
        latestInternalSameMajorVersion: isSameMaj ? iqProbe.foundVersion : internalGapCheck.latestInternalSameMajorVersion,
        internalLatestMinorVersion: isSameMaj ? iqProbe.foundVersion : internalGapCheck.internalLatestMinorVersion,
        internalLatestMajorVersion: !isSameMaj ? iqProbe.foundVersion : internalGapCheck.internalLatestMajorVersion,
        advisoryMinRequirement: effectiveIqMin,
        internalMeetsAdvisoryRequirement: true,
        externalLookupTriggered: false,
        externalLookupReason: 'SKIPPED_CONFIRMED_IN_INTERNAL_NEXUS_DIRECT_PROBE',
        externalFixVersion: null,
        externalFixUpgradeKind: 'NONE',
        externalFixUrl: null,
        externalLatestMinorVersion: null,
        externalLatestMajorVersion: null,
        externalMinorPackageUrl: null,
        externalMajorPackageUrl: null,
        externalTierCategory: 'NONE',
        externalRegistryUrl: null,
        externalAdvisoryUrls: [],
        externalFixRecordOnly: false,
        foundInternalRegistryUrl: iqProbe.foundRegistryUrl,
        internalNexusExhaustion: iqProbe,
        triageReasoning: appendReasoning(reconciliation.triageReasoning, {
          stage: 'DIRECT_INTERNAL_NEXUS_PROBE',
          decision: 'PROMOTED_INTERNAL',
          detail: `Direct exact-version probe located ${packageKey}@${iqProbe.foundVersion} in internal Nexus ${iqProbe.foundRegistryUrl}; skipped external lookup.`
        }),
        note: `Direct exact-version double-check confirmed Sonatype IQ minimum fix ${packageKey}@${iqProbe.foundVersion} IS available (non-quarantined) in internal Nexus ${iqProbe.foundRegistryUrl}.`
      };
    }

    // If Sonatype IQ gave an EOL-safe internal minimum fix AND it is NOT quarantined AND NOT confirmed absent across ALL configured internal Nexus servers
    // (e.g., Nexus unconfigured, offline, unindexed, or one/more internal servers unreachable), NEVER falsely report "no-fix internal"!
    if (!iqProbe.quarantinedInInternal && !iqProbe.confirmedAbsentInAllInternal && eol.safe) {
      const iqMajor = parseVersion(effectiveIqMin).major;
      const isSameMaj = instMajor !== null && iqMajor === instMajor;
      return {
        ...reconciliation,
        status: 'INTERNAL_SONATYPE_IQ_MIN_FIX_PRESERVED',
        selectedVersion: effectiveIqMin,
        upgradeKind: isSameMaj ? 'SAME_MAJOR' : 'MAJOR',
        selectedEolDate: eol.eolDate,
        iqMinFixVersion: effectiveIqMin,
        latestInternalVersion: internalGapCheck.latestInternalVersion || effectiveIqMin,
        latestInternalSameMajorVersion: isSameMaj ? effectiveIqMin : internalGapCheck.latestInternalSameMajorVersion,
        internalLatestMinorVersion: isSameMaj ? (internalGapCheck.internalLatestMinorVersion || effectiveIqMin) : internalGapCheck.internalLatestMinorVersion,
        internalLatestMajorVersion: !isSameMaj ? (internalGapCheck.internalLatestMajorVersion || effectiveIqMin) : internalGapCheck.internalLatestMajorVersion,
        advisoryMinRequirement: effectiveIqMin,
        internalMeetsAdvisoryRequirement: true,
        externalLookupTriggered: false,
        externalLookupReason: 'SKIPPED_INTERNAL_SONATYPE_IQ_MIN_FIX_PRESERVED',
        externalFixVersion: null,
        externalFixUpgradeKind: 'NONE',
        externalFixUrl: null,
        externalLatestMinorVersion: null,
        externalLatestMajorVersion: null,
        externalMinorPackageUrl: null,
        externalMajorPackageUrl: null,
        externalTierCategory: 'NONE',
        externalRegistryUrl: null,
        externalAdvisoryUrls: [],
        externalFixRecordOnly: false,
        internalNexusExhaustion: iqProbe,
        triageReasoning: appendReasoning(reconciliation.triageReasoning, {
          stage: 'ANTI_FALSE_NO_FIX_GUARD',
          decision: 'PRESERVED_INTERNAL_IQ_MIN_FIX',
          detail: `Preserved internal IQ minimum fix ${packageKey}@${effectiveIqMin} because it is not quarantined and not confirmed absent across all configured internal Nexus servers.`
        }),
        note: `Preserved internal Sonatype IQ minimum fix ${packageKey}@${effectiveIqMin} (not quarantined and not confirmed absent across all internal Nexus servers — avoided false no-fix internal report).`
      };
    }
  }

  // ONLY when the latest versions from internal CANNOT meet the minimum requirement from the advisory report:
  // perform best-effort external lookup via reliable sources + double-check across ALL internal Nexus servers!
  let extFixVer = reconciliation.externalFixVersion || null;
  let extFixUrl = reconciliation.externalFixUrl || null;
  let extLatestMinor = reconciliation.externalLatestMinorVersion || null;
  let extLatestMajor = reconciliation.externalLatestMajorVersion || null;
  let extMinorUrl = reconciliation.externalMinorPackageUrl || null;
  let extMajorUrl = reconciliation.externalMajorPackageUrl || null;
  let externalRegistrySource = reconciliation.externalRegistrySource || null;
  let externalLookupTriggered = false;
  const externalLookupReason = effectiveIqMin
    ? internalGapCheck.gapReason || 'INTERNAL_LATEST_BELOW_ADVISORY_MIN_REQUIREMENT'
    : 'NO_INTERNAL_FIX_AVAILABLE';
  const confirmedFixFloor =
    reconciliation.minSameMajorFixFloor ||
    effectiveIqMin ||
    reconciliation.advisoryMinRequirement ||
    extFixVer ||
    null;

  if (!offline && confirmedFixFloor && allowExternalNetwork && !internalGapCheck.internalMeetsAdvisoryRequirement) {
    externalLookupTriggered = true;
    try {
      const pubLookup = await queryExternalPublicRegistryFix({
        ecosystem,
        packageKey,
        installedVersion,
        minFixFloor: confirmedFixFloor,
        minEolMonths,
        referenceDate,
        eolCatalog,
        allowNetwork: true,
        fetchImpl,
        circuitBreaker,
        signal,
        cache: externalCache
      });
      if (pubLookup?.externalFixVersion) extFixVer = pubLookup.externalFixVersion;
      if (pubLookup?.externalFixUrl) extFixUrl = pubLookup.externalFixUrl;
      if (pubLookup?.externalLatestMinorVersion) extLatestMinor = pubLookup.externalLatestMinorVersion;
      if (pubLookup?.externalLatestMajorVersion) extLatestMajor = pubLookup.externalLatestMajorVersion;
      if (pubLookup?.externalMinorPackageUrl) extMinorUrl = pubLookup.externalMinorPackageUrl;
      if (pubLookup?.externalMajorPackageUrl) extMajorUrl = pubLookup.externalMajorPackageUrl;
      if (pubLookup?.source) externalRegistrySource = pubLookup.source;
    } catch {
      // best-effort; never abort triage
    }
  }

  // Ensure both external minor & major URLs are populated when versions are known
  if (extLatestMinor && !extMinorUrl) extMinorUrl = buildExternalPackageUrl(ecosystem, packageKey, extLatestMinor);
  if (extLatestMajor && !extMajorUrl) extMajorUrl = buildExternalPackageUrl(ecosystem, packageKey, extLatestMajor);

  // Mandatory double-check across ALL configured internal Nexus servers before marking External Record-Only!
  let exhaustion = null;
  if (extFixVer && !offline) {
    exhaustion = await verifyVersionAcrossAllInternalNexus({
      ecosystem,
      packageKey,
      version: extFixVer,
      nexusUrl,
      nexusUrls,
      nexusInfo,
      quarantinedVersions,
      fetchImpl,
      circuitBreaker,
      signal,
      env,
      cache: externalCache
    });

    if (exhaustion.foundInInternal && !exhaustion.quarantinedInInternal && exhaustion.foundVersion) {
      const eol = evaluateEolHorizon(packageKey, exhaustion.foundVersion, { referenceDate, minEolMonths, eolCatalog });
      if (eol.safe) {
        const instMajor = installedVersion ? parseVersion(installedVersion).major : null;
        const foundMajor = parseVersion(exhaustion.foundVersion).major;
        const isSameMaj = instMajor !== null && foundMajor === instMajor;
        return {
          ...reconciliation,
          status: 'CONFIRMED_IN_INTERNAL_NEXUS_DIRECT_PROBE',
          selectedVersion: exhaustion.foundVersion,
          upgradeKind: isSameMaj ? 'SAME_MAJOR' : 'MAJOR',
          selectedEolDate: eol.eolDate,
          iqMinFixVersion: effectiveIqMin || null,
          latestInternalVersion: exhaustion.foundVersion,
          latestInternalSameMajorVersion: isSameMaj ? exhaustion.foundVersion : internalGapCheck.latestInternalSameMajorVersion,
          internalLatestMinorVersion: isSameMaj ? exhaustion.foundVersion : internalGapCheck.internalLatestMinorVersion,
          internalLatestMajorVersion: !isSameMaj ? exhaustion.foundVersion : internalGapCheck.internalLatestMajorVersion,
          internalMeetsAdvisoryRequirement: true,
          externalLookupTriggered: false,
          externalLookupReason: 'PROMOTED_BACK_TO_INTERNAL_AFTER_ALL_NEXUS_DOUBLE_CHECK',
          externalFixVersion: null,
          externalFixUpgradeKind: 'NONE',
          externalFixUrl: null,
          externalLatestMinorVersion: null,
          externalLatestMajorVersion: null,
          externalMinorPackageUrl: null,
          externalMajorPackageUrl: null,
          externalTierCategory: 'NONE',
          externalRegistryUrl: null,
          externalAdvisoryUrls: [],
          externalFixRecordOnly: false,
          foundInternalRegistryUrl: exhaustion.foundRegistryUrl,
          internalNexusExhaustion: exhaustion,
          triageReasoning: appendReasoning(reconciliation.triageReasoning, {
            stage: 'ALL_INTERNAL_NEXUS_DOUBLE_CHECK',
            decision: 'PROMOTED_TO_INTERNAL',
            detail: `Exact-version probe confirmed ${packageKey}@${exhaustion.foundVersion} IS present & non-quarantined in internal Nexus ${exhaustion.foundRegistryUrl}; promoted from external back to internal.`
          }),
          note: `Direct exact-version double-check confirmed ${packageKey}@${exhaustion.foundVersion} IS available (non-quarantined) in internal Nexus ${exhaustion.foundRegistryUrl}; promoted from external candidate back to internal fix.`
        };
      }
    }
  } else if (nexusInfo) {
    const cfg = nexusInfo.configuredRegistries || [];
    const chk = nexusInfo.checkedRegistries || [];
    const unr = nexusInfo.unreachableRegistries || [];
    exhaustion = {
      directProbeExecuted: false,
      packageKey,
      version: extFixVer,
      foundInInternal: false,
      quarantinedInInternal: (nexusInfo.quarantinedVersions || []).length > 0,
      foundVersion: null,
      foundRegistryUrl: null,
      totalConfiguredRegistries: cfg.length,
      configuredRegistries: cfg,
      checkedRegistries: chk,
      unreachableRegistries: unr,
      allInternalRegistriesVerified: Boolean(nexusInfo.allInternalRegistriesVerified),
      confirmedAbsentInAllInternal: Boolean(nexusInfo.allInternalRegistriesVerified)
    };
  }

  if (!extFixUrl && extFixVer) {
    extFixUrl = buildExternalPackageUrl(ecosystem, packageKey, extFixVer);
  }
  const resolvedExtUrl = extFixUrl || extMinorUrl || extMajorUrl || (extFixVer ? (advisoryReferences || [])[0] || null : null);

  // Classify external-sourced tier category for separate record-only external tiers (`quick-wins-external/` vs `track-D-external/`)!
  const instMaj = installedVersion ? parseVersion(installedVersion).major : null;
  const extMinorQualifies = Boolean(
    extLatestMinor &&
      (!confirmedFixFloor || compareVersions(extLatestMinor, confirmedFixFloor) >= 0) &&
      evaluateEolHorizon(packageKey, extLatestMinor, { referenceDate, minEolMonths, eolCatalog }).safe
  );
  const extMajorQualifies = Boolean(
    extLatestMajor &&
      (!confirmedFixFloor || compareVersions(extLatestMajor, confirmedFixFloor) >= 0) &&
      evaluateEolHorizon(packageKey, extLatestMajor, { referenceDate, minEolMonths, eolCatalog }).safe
  );
  let externalTierCategory = 'EXTERNAL_TRACK_E_NOFIX_EOL';
  if (extMinorQualifies || (extFixVer && instMaj != null && parseVersion(extFixVer).major === instMaj)) {
    externalTierCategory = 'EXTERNAL_QUICK_WIN';
  } else if (extMajorQualifies || (extFixVer && instMaj != null && parseVersion(extFixVer).major > instMaj)) {
    externalTierCategory = 'EXTERNAL_TRACK_D_MAJOR';
  } else if (!extFixVer && !extLatestMinor && !extLatestMajor && !resolvedExtUrl) {
    externalTierCategory = 'EXTERNAL_TRACK_E_NOFIX_EOL';
  }

  const partialWarn =
    exhaustion && exhaustion.unreachableRegistries?.length > 0
      ? ` WARNING: ${exhaustion.unreachableRegistries.length}/${exhaustion.totalConfiguredRegistries} internal Nexus server(s) unreachable (${exhaustion.unreachableRegistries.join(', ')}) — cannot confirm absence across all internal registries.`
      : exhaustion?.confirmedAbsentInAllInternal
        ? ` Confirmed absent/quarantined across all ${exhaustion.totalConfiguredRegistries} configured internal Nexus server(s).`
        : '';

  return {
    ...reconciliation,
    selectedVersion: null,
    iqMinFixVersion: effectiveIqMin || null,
    latestInternalVersion: internalGapCheck.latestInternalVersion,
    latestInternalSameMajorVersion: internalGapCheck.latestInternalSameMajorVersion,
    internalLatestMinorVersion: internalGapCheck.internalLatestMinorVersion,
    internalLatestMajorVersion: internalGapCheck.internalLatestMajorVersion,
    advisoryMinRequirement: internalGapCheck.advisoryMinRequirement || confirmedFixFloor || null,
    internalMeetsAdvisoryRequirement: false,
    externalLookupTriggered: Boolean(externalLookupTriggered || extFixVer || extLatestMinor || extLatestMajor),
    externalLookupReason,
    externalFixVersion: extFixVer,
    externalFixUrl: resolvedExtUrl,
    externalLatestMinorVersion: extLatestMinor,
    externalLatestMajorVersion: extLatestMajor,
    externalMinorPackageUrl: extMinorUrl,
    externalMajorPackageUrl: extMajorUrl,
    externalTierCategory: Boolean(extFixVer || extLatestMinor || extLatestMajor || resolvedExtUrl) ? externalTierCategory : 'EXTERNAL_TRACK_E_NOFIX_EOL',
    externalFixRecordOnly: Boolean(extFixVer || extLatestMinor || extLatestMajor || resolvedExtUrl),
    externalRegistrySource,
    internalNexusExhaustion: exhaustion,
    triageReasoning: appendReasoning(reconciliation.triageReasoning, {
      stage: 'EXTERNAL_RECORD_ONLY_GATE',
      decision: externalTierCategory,
      detail: `Internal latest minor=${internalGapCheck.internalLatestMinorVersion || 'none'}, major=${internalGapCheck.internalLatestMajorVersion || 'none'} cannot satisfy IQ target=${effectiveIqMin || confirmedFixFloor || 'none'} (${externalLookupReason}). Recorded external minor=${extLatestMinor || 'none'}, major=${extLatestMajor || 'none'} strictly as RECORD-ONLY in ${externalTierCategory === 'EXTERNAL_QUICK_WIN' ? 'quick-wins-external/' : 'track-D-external/'}.`
    }),
    note: `${reconciliation.note || ''}${partialWarn}`.trim()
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
  const lowestHigherMajorFloor =
    minMajorFixFloorByMajor.size > 0
      ? Array.from(minMajorFixFloorByMajor.values()).sort(compareVersions)[0]
      : null;
  if (nexusQueried && (minSameMajorFixFloor || lowestHigherMajorFloor)) {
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
      const majorFloor = minMajorFixFloorByMajor.get(pv.major) || lowestHigherMajorFloor;
      const qualifiesHigherMajor =
        pv.major > installed.major &&
        Boolean(majorFloor) &&
        compareVersions(ver, majorFloor) >= 0;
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
  const minAdvisoryFloor =
    minSameMajorFixFloor ||
    (minMajorFixFloorByMajor.size > 0
      ? Array.from(minMajorFixFloorByMajor.values()).sort(compareVersions)[0]
      : null) ||
    (eolSafeReliable.length > 0 ? eolSafeReliable[0].version : null);
  const internalCoverage = evaluateInternalMeetsAdvisoryMinimum({
    packageKey,
    installedVersion,
    advisoryMinRequirement: minAdvisoryFloor,
    nexusInfo,
    quarantinedVersions,
    minEolMonths,
    referenceDate,
    eolCatalog,
    allowPrerelease: allowPre
  });

  const buildTriageReasoning = (outcomeDecision, summaryLine) => {
    const steps = [
      {
        stage: 'INPUT_BASELINE',
        decision: 'ANALYZED',
        detail: `${packageKey || 'unknown'} installed=${installedVersion || 'unknown'}, IQ/advisory min floor=${minAdvisoryFloor || 'none'}, internal Nexus queried=${nexusQueried} (${(nexusInfo?.availableVersions || []).length} avail, ${nexusQuarSet.size} quarantined).`
      },
      {
        stage: 'INTERNAL_NEXUS_COVERAGE',
        decision: internalCoverage.internalMeetsAdvisoryRequirement ? 'INTERNAL_SATISFIES_ADVISORY' : internalCoverage.gapReason,
        detail: `Internal latest minor=${internalCoverage.internalLatestMinorVersion || 'none'}, latest major=${internalCoverage.internalLatestMajorVersion || 'none'}${rejectedImminentEol.length ? `; rejected ${rejectedImminentEol.length} imminent-EOL (<${minEolMonths}m)` : ''}${unavailableOrQuarantinedInNexus.length ? `; rejected ${unavailableOrQuarantinedInNexus.length} unavailable/quarantined/cooldown` : ''}.`
      },
      {
        stage: 'RECONCILIATION_VERDICT',
        decision: outcomeDecision,
        detail: summaryLine
      }
    ];
    return steps;
  };

  if (matchedPick.chosen) {
    // An internal/reconciled fix version WAS found -> NEVER query or emit an external-only fix!
    const highestReliable = reliableOnlyPick.chosen?.version || matchedPick.chosen.version;
    const expandedToNewer = nexusQueried && matchedPick.chosen.source?.startsWith('nexus-expanded');
    const downgradedForNexus =
      nexusQueried && !expandedToNewer && compareVersions(matchedPick.chosen.version, highestReliable) < 0;
    const chosenIsSameMajor = matchedPick.upgradeKind === 'SAME_MAJOR';
    const resolvedInternalMinor =
      internalCoverage.internalLatestMinorVersion || (chosenIsSameMajor ? matchedPick.chosen.version : null);
    const resolvedInternalMajor =
      internalCoverage.internalLatestMajorVersion || (!chosenIsSameMajor ? matchedPick.chosen.version : null);
    const verdictNote = expandedToNewer
      ? `Minimum reliable fix ${minSameMajorFixFloor || highestReliable} was superseded/unavailable in Nexus; sourced latest non-quarantined EOL-safe Nexus release ${matchedPick.chosen.version} (ladder: ${sameMajorCandidateLadder.join(', ') || majorCandidateLadder.join(', ')}).`
      : downgradedForNexus
        ? `Advisory recommends ${highestReliable}, which is unavailable/quarantined in internal Nexus; selected best available non-quarantined internal Nexus fix ${matchedPick.chosen.version}.`
        : nexusQueried
          ? `Confirmed ${matchedPick.chosen.version} in both reliable advisory source and internal Nexus (non-quarantined).`
          : `Selected ${matchedPick.chosen.version} from reliable advisory source (internal Nexus search not configured/offline).`;
    return {
      status: nexusQueried
        ? expandedToNewer
          ? 'MATCHED_NEWER_NEXUS_MINOR'
          : downgradedForNexus
            ? 'MATCHED_OLDER_NEXUS_VERSION'
            : 'MATCHED_RELIABLE_AND_NEXUS'
        : 'RELIABLE_SOURCE_ONLY',
      selectedVersion: matchedPick.chosen.version,
      selectedRegistryUrl:
        nexusInfo?.versionRegistryMap?.[matchedPick.chosen.version]?.[0] ||
        nexusInfo?.rankedHealthyRegistries?.[0] ||
        nexusInfo?.registrySources?.[0]?.url ||
        null,
      winningRegistryUrls:
        nexusInfo?.versionRegistryMap?.[matchedPick.chosen.version] ||
        (nexusInfo?.rankedHealthyRegistries?.length ? [nexusInfo.rankedHealthyRegistries[0]] : []),
      upgradeKind: matchedPick.upgradeKind,
      selectedEolDate: matchedPick.chosen.eolDate,
      latestInternalVersion: internalCoverage.latestInternalVersion || matchedPick.chosen.version,
      latestInternalSameMajorVersion: resolvedInternalMinor,
      internalLatestMinorVersion: resolvedInternalMinor,
      internalLatestMajorVersion: resolvedInternalMajor,
      advisoryMinRequirement: minAdvisoryFloor,
      internalMeetsAdvisoryRequirement: true,
      externalLookupTriggered: false,
      externalLookupReason: 'SKIPPED_INTERNAL_MEETS_ADVISORY_MIN_REQUIREMENT',
      externalFixVersion: null,
      externalFixUpgradeKind: 'NONE',
      externalFixUrl: null,
      externalLatestMinorVersion: null,
      externalLatestMajorVersion: null,
      externalMinorPackageUrl: null,
      externalMajorPackageUrl: null,
      externalTierCategory: 'NONE',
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
      triageReasoning: buildTriageReasoning(`SELECTED_INTERNAL_${matchedPick.upgradeKind}`, verdictNote),
      note: verdictNote
    };
  }

  // ONLY when NO internal fix is available in internal Nexus/repo:
  // Record best-effort external minor & major versions + clickable URLs strictly as RECORD-ONLY (selectedVersion = null, NEVER applied!)
  const externalSameMajorCands = eolSafeReliable.filter((c) => parseVersion(c.version).major === installed.major);
  const externalHigherMajorCands = eolSafeReliable.filter((c) => parseVersion(c.version).major > installed.major);
  const externalLatestMinorVersion =
    externalSameMajorCands.length > 0 ? externalSameMajorCands[externalSameMajorCands.length - 1].version : null;
  const externalLatestMajorVersion =
    externalHigherMajorCands.length > 0 ? externalHigherMajorCands[externalHigherMajorCands.length - 1].version : null;
  const externalMinorPackageUrl = externalLatestMinorVersion
    ? buildExternalPackageUrl(ecosystem, packageKey, externalLatestMinorVersion)
    : null;
  const externalMajorPackageUrl = externalLatestMajorVersion
    ? buildExternalPackageUrl(ecosystem, packageKey, externalLatestMajorVersion)
    : null;

  const externalFixVersion = reliableOnlyPick.chosen?.version || null;
  const externalFixUpgradeKind = reliableOnlyPick.chosen ? reliableOnlyPick.upgradeKind : 'NONE';
  const externalRegistryUrl = externalFixVersion ? buildExternalPackageUrl(ecosystem, packageKey, externalFixVersion) : null;
  const externalAdvisoryUrls = Array.from(
    new Set((advisoryReferences || []).filter((u) => typeof u === 'string' && /^https?:\/\//i.test(u.trim())).map((u) => u.trim()))
  );
  const externalFixUrl = externalRegistryUrl || externalAdvisoryUrls[0] || null;
  const externalTierCategory = externalLatestMinorVersion
    ? 'EXTERNAL_QUICK_WIN'
    : externalLatestMajorVersion
      ? 'EXTERNAL_TRACK_D_MAJOR'
      : 'EXTERNAL_TRACK_E_NOFIX_EOL';

  const blockedByNexusGap = (nexusQueried || nexusConfirmedMissing || Boolean(strictInternalOnly)) && eolSafeReliable.length > 0;
  const gapNote = blockedByNexusGap
    ? `No internal Nexus fix is available. RECORD-ONLY external reliable fix: minor=${externalLatestMinorVersion || 'none'}, major=${externalLatestMajorVersion || 'none'}${externalFixUrl ? ` (${externalFixUrl})` : ''} — NOT applied to manifests/code; request internal Nexus mirror sync / quarantine review.`
    : 'No internal or upstream EOL-safe fix exists — route to Track E remediation plan + seam tests.';
  return {
    status: blockedByNexusGap ? 'RELIABLE_FIX_MISSING_IN_NEXUS' : 'NO_FIX_AVAILABLE',
    selectedVersion: null,
    upgradeKind: 'NONE',
    selectedEolDate: null,
    latestInternalVersion: internalCoverage.latestInternalVersion,
    latestInternalSameMajorVersion: internalCoverage.latestInternalSameMajorVersion,
    internalLatestMinorVersion: internalCoverage.internalLatestMinorVersion,
    internalLatestMajorVersion: internalCoverage.internalLatestMajorVersion,
    advisoryMinRequirement: minAdvisoryFloor,
    internalMeetsAdvisoryRequirement: false,
    externalLookupTriggered: Boolean(externalFixVersion || externalFixUrl),
    externalLookupReason: internalCoverage.gapReason,
    externalFixVersion,
    externalFixUpgradeKind,
    externalFixUrl,
    externalLatestMinorVersion,
    externalLatestMajorVersion,
    externalMinorPackageUrl,
    externalMajorPackageUrl,
    externalTierCategory,
    externalRegistryUrl,
    externalAdvisoryUrls,
    externalFixRecordOnly: Boolean(externalFixVersion || externalFixUrl || externalLatestMinorVersion || externalLatestMajorVersion),
    reliableCandidateVersions: eolSafeReliable.map((c) => c.version),
    nexusAvailableVersions: nexusInfo?.availableVersions || [],
    nexusQuarantinedVersions: Array.from(nexusQuarSet),
    nexusExpandedCandidates,
    sameMajorCandidateLadder,
    majorCandidateLadder,
    minSameMajorFixFloor,
    unavailableOrQuarantinedInNexus,
    rejectedImminentEol,
    triageReasoning: buildTriageReasoning(blockedByNexusGap ? externalTierCategory : 'NO_FIX_AVAILABLE', gapNote),
    note: gapNote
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

  const rawRegistries = parseNexusUrls({ nexusUrl, nexusUrls, env });
  const registries = filterAndRankRegistriesForEcosystem(rawRegistries, 'java-maven');
  const canonicalRegs = [...registries].sort().join(',');
  const cacheKey = `${gavKey}::${canonicalRegs}`;
  const memHit = _fleetPomXmlCache.get(cacheKey);
  if (memHit) {
    // Honor positive hits indefinitely during run; expire negative misses after 10 min
    if (memHit.found || (memHit.cachedAt && Date.now() - memHit.cachedAt < 10 * 60 * 1000)) {
      return memHit;
    }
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

  // 4. Single-flight coalesced HTTP GET across Maven-compatible Nexus / Artifactory registries (semaphore + circuit protected!)
  return withSingleFlight(_fleetPomInFlightCache, `maven-pom:${cacheKey}`, async () => {
    const headers = { ...buildNexusAuthHeaders(env), Accept: 'application/xml, text/xml, */*' };
    const relPath = `${groupId.replace(/\./g, '/')}/${artifactId}/${ver}/${artifactId}-${ver}.pom`;
    let allSawClean404 = true;
    for (const reg of registries) {
      if (isOriginCircuitOpen(reg)) {
        allSawClean404 = false;
        continue;
      }
      const url = `${reg}/${relPath}`;
      try {
        const res = await withOriginSemaphore(
          reg,
          async () => {
            const t0 = Date.now();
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
            recordOriginOutcome(reg, { ok: resp.ok || resp.status === 404, latencyMs: Date.now() - t0 });
            if (resp.ok) {
              const text = await resp.text();
              if (text && /<project[\s>]/i.test(text)) {
                return { found: true, pomXml: text, source: 'nexus-pom-http', url };
              }
            } else if (resp.status !== 404) {
              allSawClean404 = false;
            }
            return null;
          },
          DEFAULT_MAX_CONCURRENT_PER_ORIGIN
        );
        if (res?.found) {
          _fleetPomXmlCache.set(cacheKey, res);
          if (diskCacheDir) writeTtlDiskCache(diskCacheDir, 'maven-poms', cacheKey, res, { ttlMs: NEXUS_TTL_MS });
          return res;
        }
      } catch {
        allSawClean404 = false;
        recordOriginOutcome(reg, { ok: false, latencyMs: timeoutMs });
      }
    }
    const miss = { found: false, pomXml: null, source: 'not-found', url: null, cachedAt: Date.now() };
    if (allSawClean404) {
      if (_fleetPomXmlCache.size > 1000) _fleetPomXmlCache.clear();
      _fleetPomXmlCache.set(cacheKey, miss);
    }
    return miss;
  });
}

export function clearFleetPomCache() {
  _fleetPomXmlCache.clear();
  _fleetPomInFlightCache.clear();
}
