#!/usr/bin/env node
/**
 * Lightweight CVE Triage Router (Single-Repo, Sequential, Zero-Dependency, Stateless)
 *
 * Capabilities:
 *  1. Reads local SCA CSV/JSON (including Sonatype IQ exported JSON — harvesting next-non-failing,
 *     next-no-violations, next-no-security-violations, suggestedVersionChanges, per-issue minFixVersion /
 *     fixedVersions / vulnerableVersionRange, and policy violation remediation text) and computes canonical
 *     `iqMinFixVersion` and `iqMinSameMajorFixVersion`.
 *  2. Backfills Maven `installedVersion: managed` from `--scan-json` so same-major minor fixes
 *     reliably route to Tier 1 Quick Wins.
 *  3. Checks ALL configured internal Nexus / Artifactory URLs (`--nexus-urls`, `--nexus-url`,
 *     `NEXUS_URLS`, `NEXUS_URL`, and `Agent.md` when `--repo` is supplied — excluding public hosts)
 *     for Maven (`maven-metadata.xml` + exact `.pom` probe), npm, and PyPI, plus OSV.dev sequentially
 *     (or runs 100% `--offline`).
 *  4. ZERO FALSE NO-FIX INTERNAL GUARD & STRICT RECORD-ONLY EXTERNAL FIX RULE:
 *       - NEVER falsely reports "no-fix internal" when Sonatype IQ already reported an internal
 *         `iqMinFixVersion` that is not quarantined and not confirmed absent across all internal Nexus servers.
 *       - Skips external lookup whenever an internal IQ/Nexus minimum fix version exists.
 *       - ONLY when TRULY NO non-quarantined minimum fix version is available internally AND a confirmed
 *         upstream fix floor exists, double-checks that exact version across EVERY configured internal
 *         Nexus server (promoting back to internal if ANY internal server hosts it non-quarantined!), and
 *         otherwise records `externalFixVersion` + clickable `externalFixUrl` (`externalFixRecordOnly: true`,
 *         `selectedVersion: null`) alongside `internalNexusExhaustion` proof.
 *
 * Usage:
 *   node lite-triage.mjs --input <sca.csv|iq.json> [--repo .] [--ecosystem java-maven] [--scan-json scan.json]
 *                        [--nexus-urls https://nexus1,https://nexus2] [--offline] [--out triage.json]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compareVersions,
  isConcreteVersion,
  isSameMajor,
  parseCliArgs
} from './lite-utils.mjs';

const MIN_EOL_DAYS = 90;
const PUBLIC_HOST_RE =
  /(?:^|\.)(?:repo1?\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.(?:com|org)|search\.maven\.org|registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|proxy\.golang\.org|pkg\.go\.dev|api\.nuget\.org|nuget\.org|crates\.io|rubygems\.org|repo\.packagist\.org|packagist\.org)$/i;

function isPublicHost(rawUrl) {
  try {
    return PUBLIC_HOST_RE.test(new URL(String(rawUrl || '')).hostname);
  } catch {
    return false;
  }
}

export function collectInternalNexusUrls({ repoDir = null, nexusUrl = null, nexusUrls = null, env = process.env } = {}) {
  const out = new Set();
  const add = (raw) => {
    for (const part of String(raw || '').split(/[,;\r\n]+/)) {
      const u = part.trim().replace(/[.,;:/]+$/, '');
      if (u && /^https?:\/\//i.test(u) && !u.includes('${') && !isPublicHost(u)) out.add(u);
    }
  };
  if (Array.isArray(nexusUrls)) nexusUrls.forEach(add);
  else if (nexusUrls) add(nexusUrls);
  if (Array.isArray(nexusUrl)) nexusUrl.forEach(add);
  else if (nexusUrl) add(nexusUrl);
  if (out.size === 0) {
    if (env.NEXUS_URLS) add(env.NEXUS_URLS);
    if (env.NEXUS_URL) add(env.NEXUS_URL);
  }

  // Also auto-discover internal nexus_urls from Agent.md / AGENTS.md and pom.xml <repositories> when --repo is provided
  if (repoDir && fs.existsSync(repoDir)) {
    for (const name of ['Agent.md', 'AGENTS.md', 'AGENT.md']) {
      const p = path.join(repoDir, name);
      if (!fs.existsSync(p)) continue;
      for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
        if (/(?:^|[^a-z])(?:nexus|artifactory)[\s_-]*(?:repos?|registr(?:y|ies)|urls?|mirrors?)/i.test(line)) {
          for (const m of line.match(/https?:\/\/[^\s)>"'`,;]+/gi) || []) add(m);
        }
      }
    }
    const pomPath = path.join(repoDir, 'pom.xml');
    if (fs.existsSync(pomPath)) {
      const xml = fs.readFileSync(pomPath, 'utf8').replace(/<!--[\s\S]*?-->/g, '');
      for (const bm of xml.matchAll(/<repositories>([\s\S]*?)<\/repositories>/gi)) {
        for (const um of bm[1].matchAll(/<url>\s*(https?:\/\/[^<\s]+)\s*<\/url>/gi)) add(um[1]);
      }
    }
  }
  return [...out];
}

function mapOsvEco(ecosystem) {
  const e = String(ecosystem || '').toLowerCase();
  if (e === 'java-maven' || e === 'java-gradle') return 'Maven';
  if (e === 'node-npm') return 'npm';
  if (e === 'python-pip') return 'PyPI';
  if (e === 'go-mod') return 'Go';
  if (e === 'rust-cargo') return 'crates.io';
  if (e === 'dotnet-nuget') return 'NuGet';
  if (e === 'ruby-bundler') return 'RubyGems';
  if (e === 'php-composer') return 'Packagist';
  return null;
}

export function buildExternalPackageUrl(ecosystem, packageKey, version) {
  const eco = String(ecosystem || '').toLowerCase();
  const pkg = String(packageKey || '').trim();
  const ver = String(version || '').trim();
  if (!pkg || !ver) return null;
  if (eco === 'java-maven' || eco === 'java-gradle') {
    const [g, a] = pkg.split(':');
    if (g && a) return `https://central.sonatype.com/artifact/${encodeURIComponent(g)}/${encodeURIComponent(a)}/${encodeURIComponent(ver)}`;
  }
  if (eco === 'node-npm') return `https://www.npmjs.com/package/${pkg}/v/${encodeURIComponent(ver)}`;
  if (eco === 'python-pip') return `https://pypi.org/project/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}/`;
  if (eco === 'go-mod') return `https://pkg.go.dev/${pkg}@${ver.startsWith('v') ? ver : `v${ver}`}`;
  if (eco === 'dotnet-nuget') return `https://www.nuget.org/packages/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}`;
  if (eco === 'rust-cargo') return `https://crates.io/crates/${encodeURIComponent(pkg)}/${encodeURIComponent(ver)}`;
  if (eco === 'ruby-bundler') return `https://rubygems.org/gems/${encodeURIComponent(pkg)}/versions/${encodeURIComponent(ver)}`;
  if (eco === 'php-composer') return `https://packagist.org/packages/${pkg}#${encodeURIComponent(ver)}`;
  return null;
}

function parseSimpleCsv(raw) {
  const lines = String(raw || '').replace(/^\uFEFF/, '').split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return [];
  const splitRow = (line) => {
    const cells = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQ && line[i + 1] === '"') { cur += '"'; i++; }
        else inQ = !inQ;
      } else if (ch === ',' && !inQ) {
        cells.push(cur.trim()); cur = '';
      } else {
        cur += ch;
      }
    }
    cells.push(cur.trim());
    return cells;
  };
  const headers = splitRow(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9]+/g, '_'));
  return lines.slice(1).map((line) => {
    const vals = splitRow(line);
    const obj = {};
    headers.forEach((h, idx) => { obj[h] = vals[idx] ?? ''; });
    return {
      cveId: String(obj.cve_id || obj.cve || obj.vulnerability_id || '').toUpperCase(),
      packageKey: obj.package_key || obj.package || obj.component || obj.artifact || '',
      installedVersion: obj.installed_version || obj.version || obj.current_version || '',
      internalFixedVersions: (obj.internal_fixed_versions || obj.fixed_versions || obj.iq_recommended_version || '')
        .split(/[;|,]\s*/).filter(isConcreteVersion),
      severity: String(obj.severity || 'HIGH').toUpperCase(),
      kev: /^(?:true|1|yes)$/i.test(String(obj.kev || obj.cisa_kev || '')),
      source: 'LOCAL_CSV'
    };
  }).filter((r) => r.cveId && r.packageKey);
}

export function computeMinFixVersionsLite(candidates = [], installedVersion = null) {
  const unique = [...new Set((candidates || []).map((v) => String(v || '').trim()).filter(isConcreteVersion))].sort(compareVersions);
  const upgrades = isConcreteVersion(installedVersion)
    ? unique.filter((v) => compareVersions(v, installedVersion) > 0)
    : unique;
  const sameMajor = isConcreteVersion(installedVersion)
    ? upgrades.filter((v) => isSameMajor(installedVersion, v))
    : [];
  const minSameMajorFixVersion = sameMajor[0] || null;
  const minFixVersion = minSameMajorFixVersion || upgrades[0] || unique[0] || null;
  return { minFixVersion, minSameMajorFixVersion, sortedCandidates: upgrades.length > 0 ? upgrades : unique };
}

function extractVersionsFromRangeLite(rangeStr) {
  const out = [];
  const raw = String(rangeStr || '').trim();
  if (!raw) return out;
  for (const m of raw.matchAll(/,\s*([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)\s*\)/g)) {
    if (isConcreteVersion(m[1])) out.push(m[1].trim());
  }
  for (const m of raw.matchAll(/<\s*([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/g)) {
    if (isConcreteVersion(m[1])) out.push(m[1].trim());
  }
  return out;
}

export function extractIqExportRows(json) {
  const rows = [];
  const components = json?.components || json?.reportData?.components || [];
  for (const comp of components) {
    const id = comp.componentIdentifier?.coordinates || {};
    const pkgKey = id.groupId && id.artifactId ? `${id.groupId}:${id.artifactId}` : id.packageId || id.name || comp.displayName || '';
    const installed = id.version || comp.version || 'managed';
    const iqFixes = new Set();
    for (const key of [
      'next-non-failing',
      'next-no-violations',
      'next-no-security-violations',
      'next-non-failing-with-dependencies',
      'next-no-violations-with-dependencies',
      'next-no-security-violations-with-dependencies'
    ]) {
      const v = comp.remediation?.[key]?.componentIdentifier?.coordinates?.version || comp.recommendedVersions?.[key];
      if (isConcreteVersion(v)) iqFixes.add(String(v).trim());
    }
    for (const chg of comp.remediation?.versionChanges || comp.suggestedVersionChanges || []) {
      const v = chg?.data?.component?.componentIdentifier?.coordinates?.version || chg?.version;
      if (isConcreteVersion(v)) iqFixes.add(String(v).trim());
    }
    for (const pv of comp.policyViolations || comp.violations || []) {
      const text = `${pv?.reason || ''} ${pv?.explanation || ''} ${pv?.remediation || ''}`;
      for (const m of text.matchAll(/(?:fixed\s+in|upgrade\s+to|minimum\s+fix(?:\s+version)?|remediated\s+in)\s*(?:version\s*)?v?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/gi)) {
        if (isConcreteVersion(m[1])) iqFixes.add(m[1].trim());
      }
    }
    const issues = comp.securityData?.securityIssues || comp.vulnerabilities || [];
    for (const iss of issues) {
      const cveId = String(iss.reference || iss.cveId || iss.id || '').toUpperCase();
      if (!cveId) continue;
      const issueFixes = new Set(iqFixes);
      for (const fv of [
        ...(Array.isArray(iss.fixedVersions) ? iss.fixedVersions : []),
        iss.minFixVersion,
        iss.minimumFixVersion,
        iss.recommendedVersion,
        iss.remediationVersion,
        ...extractVersionsFromRangeLite(iss.vulnerableVersionRange || iss.versionRange)
      ]) {
        if (isConcreteVersion(fv)) issueFixes.add(String(fv).trim());
      }
      const minInfo = computeMinFixVersionsLite([...issueFixes], installed);
      rows.push({
        cveId,
        packageKey: pkgKey,
        installedVersion: installed,
        internalFixedVersions: minInfo.sortedCandidates,
        iqMinFixVersion: minInfo.minFixVersion,
        iqMinSameMajorFixVersion: minInfo.minSameMajorFixVersion,
        severity: String(iss.severityLabel || iss.severity || 'HIGH').toUpperCase(),
        kev: Boolean(iss.kev),
        iqReportUrl: json.reportHtmlUrl || json.reportUrl || null,
        source: 'SONATYPE_IQ_EXPORT'
      });
    }
  }
  return rows;
}

async function fetchJsonSafe(url, { method = 'GET', body = null, timeoutMs = 8000, fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== 'function') return null;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method,
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
      signal: ctrl.signal
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function queryOneInternalRegistry(nexusUrl, ecosystem, packageKey, { fetchImpl = globalThis.fetch, timeoutMs = 8000 } = {}) {
  const base = String(nexusUrl || '').replace(/\/+$/, '');
  const eco = String(ecosystem || '').toLowerCase();
  if (!base || !packageKey || typeof fetchImpl !== 'function') {
    return { url: base, reachable: false, versions: [], notFound: false, quarantined: false };
  }
  let targetUrl = null;
  if ((eco === 'java-maven' || eco === 'java-gradle') && packageKey.includes(':')) {
    const [g, a] = packageKey.split(':');
    targetUrl = `${base}/${g.replace(/\./g, '/')}/${encodeURIComponent(a)}/maven-metadata.xml`;
  } else if (eco === 'node-npm') {
    targetUrl = `${base}/${encodeURIComponent(packageKey)}`;
  } else if (eco === 'python-pip') {
    targetUrl = `${base}/pypi/${encodeURIComponent(packageKey)}/json`;
  }
  if (!targetUrl) return { url: base, reachable: false, versions: [], notFound: false, quarantined: false };

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(targetUrl, { signal: ctrl.signal });
    if (res.status === 404) return { url: base, reachable: true, versions: [], notFound: true, quarantined: false };
    if (res.status === 403) return { url: base, reachable: true, versions: [], notFound: false, quarantined: true };
    if (!res.ok) return { url: base, reachable: false, versions: [], notFound: false, quarantined: false };
    if (eco === 'java-maven' || eco === 'java-gradle') {
      const xml = await res.text();
      const versions = [...xml.matchAll(/<version>\s*([^<]+?)\s*<\/version>/gi)].map((m) => m[1].trim()).filter(isConcreteVersion);
      return { url: base, reachable: true, versions: [...new Set(versions)].sort(compareVersions), notFound: versions.length === 0, quarantined: false };
    }
    const json = JSON.parse(await res.text());
    const versions = eco === 'node-npm'
      ? Object.keys(json?.versions || {}).filter(isConcreteVersion)
      : Object.keys(json?.releases || {}).filter(isConcreteVersion);
    return { url: base, reachable: true, versions: [...new Set(versions)].sort(compareVersions), notFound: versions.length === 0, quarantined: false };
  } catch {
    return { url: base, reachable: false, versions: [], notFound: false, quarantined: false };
  } finally {
    clearTimeout(timer);
  }
}

async function probeExactVersionInAllInternalRegistries(nexusUrls, ecosystem, packageKey, version, { fetchImpl = globalThis.fetch, timeoutMs = 6000 } = {}) {
  const eco = String(ecosystem || '').toLowerCase();
  const checkedRegistries = [];
  const unreachableRegistries = [];
  let foundInInternal = false;
  let foundRegistryUrl = null;
  let quarantinedInInternal = false;

  for (const regUrl of nexusUrls) {
    const base = String(regUrl).replace(/\/+$/, '');
    let exactUrl = null;
    if ((eco === 'java-maven' || eco === 'java-gradle') && packageKey.includes(':')) {
      const [g, a] = packageKey.split(':');
      exactUrl = `${base}/${g.replace(/\./g, '/')}/${encodeURIComponent(a)}/${encodeURIComponent(version)}/${encodeURIComponent(a)}-${encodeURIComponent(version)}.pom`;
    } else if (eco === 'node-npm') {
      exactUrl = `${base}/${encodeURIComponent(packageKey)}/${encodeURIComponent(version)}`;
    } else if (eco === 'python-pip') {
      exactUrl = `${base}/pypi/${encodeURIComponent(packageKey)}/${encodeURIComponent(version)}/json`;
    }
    if (!exactUrl || typeof fetchImpl !== 'function') {
      unreachableRegistries.push(base);
      continue;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(exactUrl, { signal: ctrl.signal });
      if (res.status === 404) {
        checkedRegistries.push(base);
      } else if (res.status === 403) {
        checkedRegistries.push(base);
        quarantinedInInternal = true;
      } else if (res.ok) {
        checkedRegistries.push(base);
        if (!foundInInternal) {
          foundInInternal = true;
          foundRegistryUrl = base;
        }
      } else {
        unreachableRegistries.push(base);
      }
    } catch {
      unreachableRegistries.push(base);
    } finally {
      clearTimeout(timer);
    }
  }

  const allInternalRegistriesVerified = nexusUrls.length > 0 && unreachableRegistries.length === 0;
  return {
    totalConfiguredRegistries: nexusUrls.length,
    configuredRegistries: nexusUrls,
    checkedRegistries,
    unreachableRegistries,
    foundInInternal: foundInInternal && !quarantinedInInternal,
    quarantinedInInternal,
    foundRegistryUrl: foundInInternal && !quarantinedInInternal ? foundRegistryUrl : null,
    allInternalRegistriesVerified,
    confirmedAbsentInAllInternal: !(foundInInternal && !quarantinedInInternal) && allInternalRegistriesVerified
  };
}

async function queryOsvFixedVersions(cveId, ecosystem, packageKey, { fetchImpl = globalThis.fetch } = {}) {
  const json = await fetchJsonSafe(`https://api.osv.dev/v1/vulns/${encodeURIComponent(cveId)}`, { fetchImpl });
  if (!json) return { fixedVersions: [], advisoryUrl: null };
  const eco = mapOsvEco(ecosystem);
  const pkgLower = String(packageKey || '').toLowerCase();
  const fixed = new Set();
  for (const aff of json.affected || []) {
    const affEco = aff.package?.ecosystem || '';
    const affName = String(aff.package?.name || '').toLowerCase();
    if (eco && affEco && affEco.toLowerCase() !== eco.toLowerCase()) continue;
    if (pkgLower && affName && affName !== pkgLower && (!pkgLower.includes(':') || affName !== pkgLower.split(':')[1])) continue;
    for (const r of aff.ranges || []) {
      for (const ev of r.events || []) {
        if (isConcreteVersion(ev.fixed)) fixed.add(String(ev.fixed).trim());
      }
    }
  }
  return {
    fixedVersions: [...fixed].sort(compareVersions),
    advisoryUrl: `https://osv.dev/vulnerability/${encodeURIComponent(cveId)}`
  };
}

function classifySsvcLite({ kev, severity, reachable }) {
  if (kev && reachable) return 'Act';
  if (kev || severity === 'CRITICAL') return 'Attend';
  if (severity === 'HIGH') return 'Track*';
  return 'Track';
}

export async function runLiteTriage({
  rows = [],
  repoDir = null,
  ecosystem = 'java-maven',
  managedVersionMap = {},
  nexusUrl = null,
  nexusUrls = null,
  offline = false,
  fetchImpl = globalThis.fetch
} = {}) {
  const allInternalNexusUrls = collectInternalNexusUrls({ repoDir, nexusUrl, nexusUrls });
  const managedLower = new Map(
    Object.entries(managedVersionMap || {}).map(([k, v]) => [String(k).toLowerCase(), String(v)])
  );
  const dedup = new Map();
  for (const r of rows) {
    const key = `${String(r.cveId).toUpperCase()}::${String(r.packageKey).toLowerCase()}`;
    if (!dedup.has(key)) dedup.set(key, { ...r });
    else {
      const prev = dedup.get(key);
      prev.internalFixedVersions = [...new Set([...(prev.internalFixedVersions || []), ...(r.internalFixedVersions || [])])];
    }
  }

  const results = [];
  for (const item of dedup.values()) {
    let installed = item.installedVersion;
    if (!isConcreteVersion(installed)) {
      const backfilled = managedLower.get(String(item.packageKey).toLowerCase());
      if (isConcreteVersion(backfilled)) installed = backfilled;
    }

    const internalCandidates = [...(item.internalFixedVersions || [])].filter(isConcreteVersion).sort(compareVersions);
    const iqMinInfo = computeMinFixVersionsLite(internalCandidates, installed);
    const iqMinFixVersion = item.iqMinFixVersion || iqMinInfo.minFixVersion || null;
    const iqMinSameMajorFixVersion = item.iqMinSameMajorFixVersion || iqMinInfo.minSameMajorFixVersion || null;
    const perReg = !offline && allInternalNexusUrls.length > 0
      ? await Promise.all(allInternalNexusUrls.map((u) => queryOneInternalRegistry(u, ecosystem, item.packageKey, { fetchImpl })))
      : [];

    const reachableRegs = perReg.filter((r) => r.reachable);
    const unreachableRegs = perReg.filter((r) => !r.reachable);
    const mergedNexusVersions = [...new Set(reachableRegs.flatMap((r) => r.versions))].sort(compareVersions);
    const allConfirmedNotFound =
      allInternalNexusUrls.length > 0 &&
      unreachableRegs.length === 0 &&
      perReg.every((r) => r.notFound);

    const hasInternalMinor = Boolean(iqMinSameMajorFixVersion) || internalCandidates.some((v) => isSameMajor(installed, v));
    let osvInfo = { fixedVersions: [], advisoryUrl: null };
    if (!offline && (internalCandidates.length === 0 || !hasInternalMinor)) {
      osvInfo = await queryOsvFixedVersions(item.cveId, ecosystem, item.packageKey, { fetchImpl });
    }

    let eligibleInternal = [];
    if (reachableRegs.length > 0 && mergedNexusVersions.length > 0) {
      const floor = iqMinFixVersion || [...internalCandidates, ...osvInfo.fixedVersions].sort(compareVersions)[0] || null;
      if (floor) {
        eligibleInternal = mergedNexusVersions.filter((v) => compareVersions(v, floor) >= 0);
      }
    } else if (internalCandidates.length > 0 && !allConfirmedNotFound) {
      eligibleInternal = internalCandidates;
    }

    const internalMinor = eligibleInternal.filter((v) => isSameMajor(installed, v));
    const internalMajor = eligibleInternal.filter((v) => isConcreteVersion(v) && compareVersions(v, installed) > 0 && !isSameMajor(installed, v));

    let selectedVersion = null;
    let track = 'NO_FIX_REMEDIATION_PLAN';
    let tier = 'TIER_3';
    let externalFixVersion = null;
    let externalFixUrl = null;
    let externalFixRecordOnly = false;
    let internalNexusExhaustion = null;
    let rationale = '';

    if (internalMinor.length > 0) {
      selectedVersion = internalMinor[internalMinor.length - 1];
      track = 'MINOR_OR_PATCH_UPGRADE';
      tier = 'TIER_1';
      rationale = `Same-major internal minor/patch fix available (${installed} -> ${selectedVersion}; IQ min fix: ${iqMinFixVersion || selectedVersion}); verify >= ${MIN_EOL_DAYS}d OSS EOL before applying.`;
    } else if (internalMajor.length > 0) {
      selectedVersion = internalMajor[0];
      track = 'MAJOR_UPGRADE_DEEP_DIVE';
      tier = 'TIER_2';
      rationale = `Only major-version internal fix available (${installed} -> ${selectedVersion}; IQ min fix: ${iqMinFixVersion || selectedVersion}); requires Track D impact analysis (GR-007) + P1-P12 LLM tests.`;
    } else {
      // Anti-False-No-Fix Guard: if Sonatype IQ already reported `iqMinFixVersion`, probe it directly across ALL
      // internal Nexus servers first and preserve it unless confirmed 404 absent / 403 quarantined everywhere internally!
      if (iqMinFixVersion) {
        if (!offline && allInternalNexusUrls.length > 0) {
          internalNexusExhaustion = await probeExactVersionInAllInternalRegistries(
            allInternalNexusUrls,
            ecosystem,
            item.packageKey,
            iqMinFixVersion,
            { fetchImpl }
          );
          if (internalNexusExhaustion.foundInInternal) {
            selectedVersion = iqMinFixVersion;
            const sameMaj = isSameMajor(installed, selectedVersion);
            track = sameMaj ? 'MINOR_OR_PATCH_UPGRADE' : 'MAJOR_UPGRADE_DEEP_DIVE';
            tier = sameMaj ? 'TIER_1' : 'TIER_2';
            rationale = `Direct exact-version double-check confirmed Sonatype IQ minimum fix ${item.packageKey}@${selectedVersion} IS available in internal Nexus ${internalNexusExhaustion.foundRegistryUrl}.`;
          } else if (!internalNexusExhaustion.quarantinedInInternal && !internalNexusExhaustion.confirmedAbsentInAllInternal) {
            selectedVersion = iqMinFixVersion;
            const sameMaj = isSameMajor(installed, selectedVersion);
            track = sameMaj ? 'MINOR_OR_PATCH_UPGRADE' : 'MAJOR_UPGRADE_DEEP_DIVE';
            tier = sameMaj ? 'TIER_1' : 'TIER_2';
            rationale = `Preserved internal Sonatype IQ minimum fix ${item.packageKey}@${selectedVersion} (not quarantined and not confirmed absent across all internal Nexus servers — avoided false no-fix internal report).`;
          }
        } else {
          selectedVersion = iqMinFixVersion;
          const sameMaj = isSameMajor(installed, selectedVersion);
          track = sameMaj ? 'MINOR_OR_PATCH_UPGRADE' : 'MAJOR_UPGRADE_DEEP_DIVE';
          tier = sameMaj ? 'TIER_1' : 'TIER_2';
          rationale = `Preserved internal Sonatype IQ minimum fix ${item.packageKey}@${selectedVersion} (offline/no internal Nexus configured).`;
        }
      }

      // ONLY when TRULY NO non-quarantined minimum fix version is available internally:
      // best-effort external reliable lookup + exact-version double-check across all internal Nexus servers!
      if (!selectedVersion) {
        const confirmedUpstreamFloor = osvInfo.fixedVersions.filter(isConcreteVersion)[0] || iqMinFixVersion || null;
        if (confirmedUpstreamFloor) {
          if (!offline && allInternalNexusUrls.length > 0 && (!internalNexusExhaustion || confirmedUpstreamFloor !== iqMinFixVersion)) {
            internalNexusExhaustion = await probeExactVersionInAllInternalRegistries(
              allInternalNexusUrls,
              ecosystem,
              item.packageKey,
              confirmedUpstreamFloor,
              { fetchImpl }
            );
            if (internalNexusExhaustion.foundInInternal) {
              selectedVersion = confirmedUpstreamFloor;
              const sameMaj = isSameMajor(installed, selectedVersion);
              track = sameMaj ? 'MINOR_OR_PATCH_UPGRADE' : 'MAJOR_UPGRADE_DEEP_DIVE';
              tier = sameMaj ? 'TIER_1' : 'TIER_2';
              rationale = `Exact-version double-check confirmed ${item.packageKey}@${selectedVersion} IS available in internal Nexus ${internalNexusExhaustion.foundRegistryUrl}; promoted from external candidate back to internal fix.`;
            }
          }
          if (!selectedVersion) {
            externalFixVersion = confirmedUpstreamFloor;
            externalFixUrl = buildExternalPackageUrl(ecosystem, item.packageKey, confirmedUpstreamFloor) || osvInfo.advisoryUrl;
            externalFixRecordOnly = true;
            const exhaustNote =
              internalNexusExhaustion?.unreachableRegistries?.length > 0
                ? ` WARNING: ${internalNexusExhaustion.unreachableRegistries.length}/${internalNexusExhaustion.totalConfiguredRegistries} internal Nexus server(s) unreachable — cannot confirm absence across all internal registries.`
                : internalNexusExhaustion?.confirmedAbsentInAllInternal
                  ? ` Confirmed absent across all ${internalNexusExhaustion.totalConfiguredRegistries} configured internal Nexus server(s).`
                  : '';
            rationale = `No internal minimum fix version available. Recorded external upstream fix ${externalFixVersion} (RECORD-ONLY — DO NOT APPLY to manifests/code; request internal Nexus mirror/unblock).${exhaustNote}`;
          }
        } else {
          rationale = 'No internal or confirmed upstream fix version available (unpatched/EOL). Route to Track E Remove/Replace proposal (GR-008).';
        }
      }
    }

    results.push({
      cveId: item.cveId,
      packageKey: item.packageKey,
      ecosystem,
      installedVersion: installed || 'unknown',
      iqMinFixVersion,
      iqMinSameMajorFixVersion,
      severity: item.severity || 'HIGH',
      kev: Boolean(item.kev),
      ssvc: classifySsvcLite({ kev: item.kev, severity: item.severity, reachable: true }),
      track,
      tier,
      selectedVersion,
      externalFixVersion,
      externalFixUrl,
      externalFixRecordOnly,
      internalNexusExhaustion,
      iqReportUrl: item.iqReportUrl || null,
      eolRuleDays: MIN_EOL_DAYS,
      rationale
    });
  }

  return {
    mode: 'LITE_TRIAGE',
    ecosystem,
    offline: Boolean(offline),
    configuredInternalNexusUrls: allInternalNexusUrls,
    totalFindings: results.length,
    summary: {
      tier1QuickWins: results.filter((r) => r.tier === 'TIER_1').length,
      tier2Major: results.filter((r) => r.tier === 'TIER_2').length,
      tier3NoFixOrExternalRecordOnly: results.filter((r) => r.tier === 'TIER_3').length,
      externalRecordOnlyCount: results.filter((r) => r.externalFixRecordOnly).length
    },
    findings: results
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  let rows = [];
  if (flags.input) {
    const absIn = path.resolve(flags.input);
    const raw = fs.readFileSync(absIn, 'utf8');
    if (absIn.endsWith('.json')) {
      const parsed = JSON.parse(raw);
      rows = Array.isArray(parsed) ? parsed : parsed.components || parsed.reportData ? extractIqExportRows(parsed) : parsed.findings || [];
    } else {
      rows = parseSimpleCsv(raw);
    }
  } else if (flags.cve && flags.package) {
    rows = [
      {
        cveId: String(flags.cve).toUpperCase(),
        packageKey: String(flags.package),
        installedVersion: String(flags.installed || 'unknown'),
        internalFixedVersions: flags['internal-fixes'] ? String(flags['internal-fixes']).split(',').filter(isConcreteVersion) : [],
        severity: String(flags.severity || 'HIGH').toUpperCase(),
        kev: Boolean(flags.kev)
      }
    ];
  }

  const managedVersionMap = {};
  if (flags['scan-json'] && fs.existsSync(path.resolve(flags['scan-json']))) {
    const scanData = JSON.parse(fs.readFileSync(path.resolve(flags['scan-json']), 'utf8'));
    for (const c of scanData?.inventory?.components || []) {
      if (isConcreteVersion(c.installedVersion)) {
        managedVersionMap[c.packageKey] = c.installedVersion;
      }
    }
  }

  const out = await runLiteTriage({
    rows,
    repoDir: flags.repo || null,
    ecosystem: flags.ecosystem || 'java-maven',
    managedVersionMap,
    nexusUrl: flags['nexus-url'] || null,
    nexusUrls: flags['nexus-urls'] || null,
    offline: Boolean(flags.offline)
  });
  const json = JSON.stringify(out, null, 2);
  if (flags.out) {
    fs.mkdirSync(path.dirname(path.resolve(flags.out)), { recursive: true });
    fs.writeFileSync(path.resolve(flags.out), json + '\n', 'utf8');
  }
  process.stdout.write(json + '\n');
}
