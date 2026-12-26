import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readTtlDiskCache, writeTtlDiskCache } from './perf-cache.mjs';
import { TRACKS } from './state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '../data');

let _baseCatalogsCache = null;
const _overlayCatalogCache = new Map(); // cacheKey -> { mtimeSig, data }

function attachLowerEolMap(eolLifecycle) {
  const lowerMap = new Map();
  for (const [k, v] of Object.entries(eolLifecycle?.packages || {})) {
    lowerMap.set(String(k).toLowerCase(), v);
  }
  Object.defineProperty(eolLifecycle, '_lowerMap', { value: lowerMap, enumerable: false, configurable: true });
  return eolLifecycle;
}

function getBaseCatalogs() {
  if (!_baseCatalogsCache) {
    const eolLifecycle = attachLowerEolMap(JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'eol-lifecycle.json'), 'utf8')));
    _baseCatalogsCache = {
      cveCatalog: JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'cve-catalog.json'), 'utf8')),
      eolLifecycle,
      vulnerableSymbols: JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'vulnerable-symbols.json'), 'utf8'))
    };
  }
  return _baseCatalogsCache;
}

function statMtimeFast(filePath) {
  try {
    return fs.statSync(filePath).mtimeMs;
  } catch {
    return -1;
  }
}

export function loadCatalogData(overlayDir = null) {
  const base = getBaseCatalogs();
  const envCatalogDir = process.env.FOSS_CATALOG_DIR || '';
  const dirs = [envCatalogDir, overlayDir].filter(Boolean);
  if (dirs.length === 0) return base;

  const cacheKey = `${envCatalogDir}||${overlayDir || ''}`;
  const sigParts = [];
  const existingOverlays = [];
  for (const d of dirs) {
    const cveOverlay = path.join(d, 'cve-catalog.json');
    const eolOverlay = path.join(d, 'eol-lifecycle.json');
    const symOverlay = path.join(d, 'vulnerable-symbols.json');
    const mCve = statMtimeFast(cveOverlay);
    const mEol = statMtimeFast(eolOverlay);
    const mSym = statMtimeFast(symOverlay);
    sigParts.push(`${mCve}:${mEol}:${mSym}`);
    if (mCve >= 0 || mEol >= 0 || mSym >= 0) {
      existingOverlays.push({ cveOverlay, eolOverlay, symOverlay, mCve, mEol, mSym });
    }
  }
  // Zero-copy fast path when no custom repo/enterprise overlay files exist!
  if (existingOverlays.length === 0) return base;

  const mtimeSig = sigParts.join('|');
  const cached = _overlayCatalogCache.get(cacheKey);
  if (cached && cached.mtimeSig === mtimeSig) {
    return cached.data;
  }

  const cveCatalog = { ...base.cveCatalog, cves: { ...base.cveCatalog.cves } };
  const eolLifecycle = { ...base.eolLifecycle, packages: { ...base.eolLifecycle.packages } };
  const vulnerableSymbols = { ...base.vulnerableSymbols, symbols: { ...base.vulnerableSymbols.symbols } };

  for (const { cveOverlay, eolOverlay, symOverlay, mCve, mEol, mSym } of existingOverlays) {
    if (mCve >= 0) {
      const ov = JSON.parse(fs.readFileSync(cveOverlay, 'utf8'));
      Object.assign(cveCatalog.cves, ov.cves || ov);
    }
    if (mEol >= 0) {
      const ov = JSON.parse(fs.readFileSync(eolOverlay, 'utf8'));
      Object.assign(eolLifecycle.packages, ov.packages || ov);
    }
    if (mSym >= 0) {
      const ov = JSON.parse(fs.readFileSync(symOverlay, 'utf8'));
      Object.assign(vulnerableSymbols.symbols, ov.symbols || ov);
    }
  }
  attachLowerEolMap(eolLifecycle);
  const data = { cveCatalog, eolLifecycle, vulnerableSymbols };
  if (_overlayCatalogCache.size > 64) _overlayCatalogCache.clear();
  _overlayCatalogCache.set(cacheKey, { mtimeSig, data });
  return data;
}

export function isConcreteVersion(v) {
  if (v == null || typeof v === 'object') return false;
  const s = String(v).trim();
  if (!s) return false;
  if (/^(?:managed|unknown|unspecified|n\/a|na|none|null|undefined|\*|\$\{.+\}|\[object\s+object\])$/i.test(s)) return false;
  if (/^(?:CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|CWE-\d+|SONATYPE-\d{4}-\d+|https?:\/\/)/i.test(s)) return false;
  if (/^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$/.test(s)) return false;
  return /\d/.test(s);
}

function collectIqRecommendedVersions(iq) {
  const rec = iq?.recommendedVersions;
  if (!rec || typeof rec !== 'object') {
    const fallback = [iq?.suggestedVersionChange, iq?.iqMinFixVersion, iq?.iqMinSameMajorFixVersion]
      .filter((v) => isConcreteVersion(v))
      .map((v) => String(v).trim());
    return Array.from(new Set(fallback));
  }
  return Array.from(
    new Set(
      [
        ...(Array.isArray(rec.allCandidates) ? rec.allCandidates : []),
        iq?.suggestedVersionChange,
        rec.suggestedVersionChange,
        rec.recommendedNonBreaking,
        rec.recommendedNonBreakingWithDependencies,
        rec.nextNonFailing,
        rec.nextNonFailingWithDependencies,
        rec.nextNoViolations,
        rec.nextNoViolationsWithDependencies,
        rec.nextNoSecurityViolations,
        rec.nextNoSecurityViolationsWithDependencies,
        rec.innerSourceLatest,
        rec.innerSourceLatestNonBreaking,
        rec.minSameMajorFixVersion,
        rec.minFixVersion
      ]
        .filter((v) => isConcreteVersion(v))
        .map((v) => String(v).trim())
    )
  );
}
const PRERELEASE_QUALIFIER_RE = /(?:^|[.-])(snapshot|alpha|a|beta|b|m|milestone|rc|cr|pre|preview)\.?(\d*)$/i;
const FINAL_QUALIFIER_RE = /(?:^|[.-])(final|release|ga|sp\d*)$/i;

export function parseVersion(v) {
  const raw = String(v || '0').trim().replace(/^v/i, '').split('+')[0];
  let core = raw;
  let prerelease = null;

  // Handle PEP 440 compact pre-releases (e.g. `2.0rc1`, `3.1.0a2`, `1.4b1`) and SemVer/Maven (`2.0.0-RC1`, `3.2.0.M1`, `1.0.0-SNAPSHOT`)
  const pepMatch = raw.match(/^(\d+(?:\.\d+)*)(a|b|rc|alpha|beta|dev)(\d*)$/i);
  if (pepMatch) {
    core = pepMatch[1];
    prerelease = `${pepMatch[2].toLowerCase()}.${pepMatch[3] || '0'}`;
  } else {
    const dashIdx = raw.indexOf('-');
    if (dashIdx > 0) {
      core = raw.slice(0, dashIdx);
      const tail = raw.slice(dashIdx + 1);
      if (tail && !FINAL_QUALIFIER_RE.test(tail)) {
        prerelease = tail.toLowerCase();
      }
    } else if (PRERELEASE_QUALIFIER_RE.test(raw)) {
      const m = raw.match(/^(.*?)\.(snapshot|alpha|beta|m\d+|milestone\d*|rc\d*|cr\d*|pre\d*|preview\d*)$/i);
      if (m) {
        core = m[1];
        prerelease = m[2].toLowerCase();
      }
    }
  }

  const parts = core
    .split('.')
    .filter((seg) => /^\d+/.test(seg))
    .map((p) => {
      const n = Number.parseInt(p, 10);
      return Number.isNaN(n) ? 0 : n;
    });
  return {
    major: parts[0] ?? 0,
    minor: parts[1] ?? 0,
    patch: parts[2] ?? 0,
    parts,
    prerelease
  };
}

function prereleaseWeight(pre) {
  if (!pre) return [100, 0, ''];
  const s = String(pre).toLowerCase();
  const num = Number.parseInt((s.match(/(\d+)/) || [])[1] || '0', 10);
  if (/snapshot|dev/.test(s)) return [1, num, s];
  if (/^(?:a|alpha)/.test(s)) return [2, num, s];
  if (/^(?:b|beta)/.test(s)) return [3, num, s];
  if (/^(?:m|milestone)/.test(s)) return [4, num, s];
  if (/^(?:rc|cr|pre|preview)/.test(s)) return [5, num, s];
  return [6, num, s];
}

export function compareVersions(a, b) {
  const vaObj = parseVersion(a);
  const vbObj = parseVersion(b);
  const pa = vaObj.parts;
  const pb = vbObj.parts;
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  // SemVer 2.0: any pre-release (`2.0.0-RC1`, `3.2.0.M1`, `2.0rc1`) ranks strictly LOWER than the final release (`2.0.0`)
  if (vaObj.prerelease !== vbObj.prerelease) {
    if (!vaObj.prerelease) return 1;
    if (!vbObj.prerelease) return -1;
    const [wa, na, sa] = prereleaseWeight(vaObj.prerelease);
    const [wb, nb, sb] = prereleaseWeight(vbObj.prerelease);
    if (wa !== wb) return wa < wb ? -1 : 1;
    if (na !== nb) return na < nb ? -1 : 1;
    return sa.localeCompare(sb);
  }
  return 0;
}

const ENDOFLIFE_PRODUCT_MAP = {
  'org.springframework.boot:spring-boot-starter-parent': 'spring-boot',
  'org.springframework.boot:spring-boot-dependencies': 'spring-boot',
  'org.springframework.boot:spring-boot': 'spring-boot',
  'org.springframework:spring-core': 'spring-framework',
  'org.springframework:spring-web': 'spring-framework',
  'org.springframework:spring-webmvc': 'spring-framework',
  'org.apache.tomcat.embed:tomcat-embed-core': 'tomcat',
  'django': 'django',
  'flask': 'flask',
  'rails': 'rails',
  'laravel/framework': 'laravel',
  'symfony/http-kernel': 'symfony',
  'react': 'react',
  'angular': 'angular',
  'vue': 'vue',
  'next': 'nextjs',
  'quarkus': 'quarkus',
  'io.quarkus:quarkus-bom': 'quarkus'
};

/**
 * Optional TTL-disk-cached lookup against `endoflife.date` API (7-day TTL) to dynamically extend
 * `GR-009` EOL horizons beyond the 20-package offline `eol-lifecycle.json` catalog.
 * 100% fault-tolerant offline (returns null when `allowNetwork` is false or network is unreachable).
 */
export async function fetchEolLifecycleAsync(
  packageKey,
  {
    cacheDir = process.env.FOSS_ADVISORY_CACHE_DIR || null,
    allowNetwork = false,
    fetchImpl = globalThis.fetch,
    timeoutMs = 4000,
    ttlMs = 7 * 24 * 60 * 60 * 1000
  } = {}
) {
  const norm = String(packageKey || '').trim().toLowerCase();
  const product = ENDOFLIFE_PRODUCT_MAP[norm] || null;
  if (!product) return null;

  const cached = cacheDir ? readTtlDiskCache(cacheDir, 'endoflife', product, { ttlMs }) : null;
  if (cached?.lines) return cached;
  if (!allowNetwork || typeof fetchImpl !== 'function') return null;

  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetchImpl(`https://endoflife.date/api/${encodeURIComponent(product)}.json`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: ctrl.signal
      });
      if (!resp.ok) return null;
      const cycles = JSON.parse(await resp.text());
      if (!Array.isArray(cycles)) return null;
      const lines = {};
      for (const c of cycles) {
        const cycle = String(c?.cycle || '').trim();
        const eol = typeof c?.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(c.eol) ? c.eol : null;
        if (!cycle || !eol) continue;
        lines[cycle] = { eolDate: eol, status: c.lts ? 'lts' : 'supported', source: 'endoflife.date' };
      }
      const entry = { product, lines, fetchedAt: new Date().toISOString() };
      if (cacheDir) writeTtlDiskCache(cacheDir, 'endoflife', product, entry, { ttlMs });
      return entry;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

export function lookupEolInfo(packageKey, version, eolCatalog) {
  const catalog = eolCatalog || loadCatalogData().eolLifecycle;
  const pkgs = catalog?.packages || {};
  const pkgEntry =
    pkgs[packageKey] ||
    (catalog?._lowerMap instanceof Map
      ? catalog._lowerMap.get(String(packageKey || '').toLowerCase()) || null
      : Object.entries(pkgs).find(([k]) => k.toLowerCase() === String(packageKey || '').toLowerCase())?.[1] || null);
  if (!pkgEntry?.lines) return null;
  const parsed = parseVersion(version);
  const majorMinor = `${parsed.major}.${parsed.minor}`;
  const majorOnly = `${parsed.major}`;
  return pkgEntry.lines[majorMinor] || pkgEntry.lines[majorOnly] || null;
}

export function evaluateEolHorizon(packageKey, version, { referenceDate, minEolMonths = 3, eolCatalog } = {}) {
  const info = lookupEolInfo(packageKey, version, eolCatalog);
  if (!info?.eolDate) {
    return { known: false, safe: true, eolDate: null, remainingDays: null };
  }
  const ref =
    referenceDate instanceof Date
      ? referenceDate
      : referenceDate
        ? new Date(String(referenceDate).includes('T') ? String(referenceDate) : `${referenceDate}T00:00:00Z`)
        : new Date();
  const eol = new Date(`${info.eolDate}T00:00:00Z`);
  const remainingDays = Math.floor((eol.getTime() - ref.getTime()) / (1000 * 60 * 60 * 24));
  const minDays = minEolMonths * 30;
  return {
    known: true,
    safe: remainingDays >= minDays,
    eolDate: info.eolDate,
    status: info.status,
    remainingDays
  };
}

/**
 * SemVer-aware & EOL-safe target version selector:
 * 1. Filters all candidate fixedVersions against >= minEolMonths remaining OSS support.
 * 2. Always tries the latest safe version within the SAME major line first (minor/patch).
 * 3. Only escalates to a higher MAJOR version if no safe same-major fix exists.
 * 4. Returns upgradeKind: 'NONE' when no EOL-safe fix exists (routes to Track E).
 */
export function selectTargetVersion({
  packageKey,
  installedVersion,
  fixedVersions = [],
  referenceDate,
  minEolMonths = 3,
  eolCatalog
}) {
  const installed = parseVersion(installedVersion);
  const sorted = [...fixedVersions].filter(Boolean).sort(compareVersions);
  const safeCandidates = [];
  const rejectedImminentEol = [];

  for (const ver of sorted) {
    if (compareVersions(ver, installedVersion) <= 0) continue;
    const eolCheck = evaluateEolHorizon(packageKey, ver, { referenceDate, minEolMonths, eolCatalog });
    if (!eolCheck.safe) {
      rejectedImminentEol.push({
        version: ver,
        eolDate: eolCheck.eolDate,
        remainingDays: eolCheck.remainingDays,
        reason: `Remaining OSS support (${eolCheck.remainingDays}d) is below minimum policy (${minEolMonths * 30}d)`
      });
    } else {
      safeCandidates.push({ version: ver, eolDate: eolCheck.eolDate, remainingDays: eolCheck.remainingDays });
    }
  }

  const sameMajor = safeCandidates.filter((c) => parseVersion(c.version).major === installed.major);
  if (sameMajor.length > 0) {
    const chosen = sameMajor[sameMajor.length - 1];
    return {
      selectedVersion: chosen.version,
      upgradeKind: 'SAME_MAJOR',
      selectedEolDate: chosen.eolDate,
      rejectedImminentEol
    };
  }

  const higherMajor = safeCandidates.filter((c) => parseVersion(c.version).major > installed.major);
  if (higherMajor.length > 0) {
    // Pick the lowest safe major line, latest minor within that major line (minimal jump)
    const minNextMajor = parseVersion(higherMajor[0].version).major;
    const sameNextMajor = higherMajor.filter((c) => parseVersion(c.version).major === minNextMajor);
    const chosen = sameNextMajor[sameNextMajor.length - 1];
    return {
      selectedVersion: chosen.version,
      upgradeKind: 'MAJOR',
      selectedEolDate: chosen.eolDate,
      rejectedImminentEol
    };
  }

  return {
    selectedVersion: null,
    upgradeKind: 'NONE',
    selectedEolDate: null,
    rejectedImminentEol
  };
}

export function classifyTrack(
  finding,
  reachability,
  { referenceDate, minEolMonths = 3, eolCatalog, preferMinorOverVex = false } = {}
) {
  const pkgRefs = reachability?.packageReferenceCount ?? 0;
  const transitiveDeps = reachability?.transitiveDependents ?? 0;
  const deadAllowed = reachability?.deadRemovalEligible !== false;
  const vexAllowed = reachability?.vexEligible !== false;

  // Track B: Dead dependency (0 references across repo, 0 transitive dependents, and fail-closed dead-removal gate passed)
  if (reachability?.status === 'UNREACHABLE' && pkgRefs === 0 && transitiveDeps === 0 && deadAllowed) {
    return {
      track: TRACKS.DEAD_DEPENDENCY_REMOVAL,
      tier: 1,
      targetVersion: null,
      rejectedImminentEol: [],
      reason: 'Zero source/config references and zero transitive dependents — eligible for safe removal after baseline lock.'
    };
  }

  // Pre-evaluate EOL-safe target version so preferMinorOverVex can safely prefer Track C minor bump over OpenVEX
  const sel = selectTargetVersion({
    packageKey: finding.packageKey,
    installedVersion: finding.installedVersion || '0.0.0',
    fixedVersions: finding.fixedVersions || [],
    referenceDate,
    minEolMonths,
    eolCatalog
  });

  // Track A: Installed/used package, but specific vulnerable symbol is provably unreachable -> OpenVEX
  // Fail-closed: blocked if vexEligible === false (KEV/deserialization without runtime proof, dynamic/config risk)
  // OR if preferMinorOverVex is set and a safe non-breaking Track C minor upgrade exists without runtime 0-load proof.
  if (reachability?.status === 'UNREACHABLE' && pkgRefs > 0 && vexAllowed) {
    const saferMinorPreferred =
      preferMinorOverVex &&
      sel.upgradeKind === 'SAME_MAJOR' &&
      Boolean(sel.selectedVersion) &&
      !reachability?.runtimeVerifiedZeroLoads;
    if (!saferMinorPreferred) {
      return {
        track: TRACKS.OPENVEX_NOT_AFFECTED,
        tier: 0,
        targetVersion: null,
        rejectedImminentEol: [],
        reason:
          reachability?.proofSummary ||
          'Library is used, but vulnerable symbol has 0 reachable call sites and no reflection sink — emit OpenVEX not_affected.'
      };
    }
  }

  // Reachable, Potentially Reachable, or fail-closed from OpenVEX: apply SemVer minor-first + >= 3-month EOL filter

  if (sel.upgradeKind === 'SAME_MAJOR' && sel.selectedVersion) {
    return {
      track: TRACKS.MINOR_OR_PATCH_UPGRADE,
      tier: 2,
      targetVersion: sel.selectedVersion,
      selectedEolDate: sel.selectedEolDate,
      rejectedImminentEol: sel.rejectedImminentEol,
      reason: `Same-major non-breaking minor/patch fix available (${finding.installedVersion} -> ${sel.selectedVersion}) with >= ${minEolMonths}m remaining EOL.`
    };
  }

  if (sel.upgradeKind === 'MAJOR' && sel.selectedVersion) {
    return {
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      tier: 3,
      targetVersion: sel.selectedVersion,
      selectedEolDate: sel.selectedEolDate,
      rejectedImminentEol: sel.rejectedImminentEol,
      reason: `Fix requires major version upgrade (${finding.installedVersion} -> ${sel.selectedVersion}); mandatory coverage/impact deep-dive and supplemented tests required.`
    };
  }

  return {
    track: TRACKS.NO_FIX_REMEDIATION_PLAN,
    tier: 4,
    targetVersion: null,
    selectedEolDate: null,
    rejectedImminentEol: sel.rejectedImminentEol,
    reason:
      sel.rejectedImminentEol.length > 0
        ? `No fixed version satisfies >= ${minEolMonths}m remaining EOL horizon; architect remediation plan required.`
        : 'No upstream fix exists even on the latest published version (EOL/unpatched); deep remediation plan proposal required.'
  };
}

export function computePriorityScore({ kev = false, epss = 0, cvss = 0 }) {
  const kevBoost = kev ? 40 : 0;
  const epssScore = Math.round((Number(epss) || 0) * 35);
  const cvssScore = Math.round(((Number(cvss) || 0) / 10) * 25);
  return Math.min(100, kevBoost + epssScore + cvssScore);
}

function matchInventoryComponent(packageKey, purlPrefix, repoInventory) {
  if (!repoInventory?.components?.length) return null;
  for (const c of repoInventory.components) {
    const key = c.group ? `${c.group}:${c.name}` : c.name;
    if (packageKey && key.toLowerCase() === packageKey.toLowerCase()) return c;
    if (purlPrefix && c.purl && c.purl.startsWith(purlPrefix)) return c;
  }
  return null;
}

/**
 * Fault-tolerant normalizer across CSV rows, CycloneDX 1.4–1.6, OSV, Trivy, SARIF,
 * and drifted camelCase/snake_case/envelope-wrapped SCA JSON into canonical EnrichedFindings.
 */
export function normalizeScaInput(rawInput, { format = 'auto', repoInventory = null, overlayDir = null } = {}) {
  const { cveCatalog, vulnerableSymbols } = loadCatalogData(overlayDir);
  let items = [];

  // Safely unwrap single-key API envelopes (`{ data: ... }`, `{ report: ... }`, `{ payload: ... }`)
  let src = rawInput;
  if (src && typeof src === 'object' && !Array.isArray(src)) {
    for (const envKey of ['data', 'payload', 'report', 'result']) {
      if (
        src[envKey] &&
        typeof src[envKey] === 'object' &&
        !src.vulnerabilities &&
        !src.Results &&
        !src.results &&
        !src.vulns &&
        !src.runs &&
        !src.findings
      ) {
        src = src[envKey];
        break;
      }
    }
  }

  const normalizeRowAliases = (row) => {
    if (!row || typeof row !== 'object') return null;
    const cveId = row.cveId || row.cve_id || row.cve || row.vulnerabilityId || row.vulnerability_id || row.id || null;
    if (!cveId) return null;
    const pkgKey =
      row.packageKey ||
      row.package_key ||
      row.packageName ||
      row.package_name ||
      row.component ||
      row.package?.name ||
      row.affects?.[0]?.ref ||
      null;
    const instVer =
      row.installedVersion ||
      row.installed_version ||
      row.currentVersion ||
      row.current_version ||
      row.package?.version ||
      row.version ||
      null;
    const rawFixes = [];
    for (const candidate of [
      row.fixedVersions,
      row.fixed_versions,
      row.fixedVersion,
      row.fixed_version,
      row.suggestedVersionChange,
      row.suggested_version_change,
      row.iqSuggestedVersionChange,
      row.recommendedVersion,
      row.recommended_version
    ]) {
      if (Array.isArray(candidate)) {
        for (const el of candidate) {
          const val = typeof el === 'object' ? el?.version || el?.identifier : el;
          if (isConcreteVersion(val)) rawFixes.push(String(val).trim());
        }
      } else if (typeof candidate === 'string') {
        for (const part of candidate.split(/[;|,]\s*/)) {
          if (isConcreteVersion(part)) rawFixes.push(part.trim());
        }
      } else if (candidate && typeof candidate === 'object') {
        const val = candidate.version || candidate.identifier || candidate.data?.componentIdentifier?.coordinates?.version;
        if (isConcreteVersion(val)) rawFixes.push(String(val).trim());
      }
    }
    return {
      ...row,
      cveId,
      packageKey: pkgKey,
      installedVersion: instVer,
      fixedVersions: Array.from(new Set(rawFixes)),
      cvss: row.cvss ?? row.cvss_score ?? row.cvssScore ?? row.ratings?.[0]?.score ?? null,
      severity: row.severity || row.risk_level || row.ratings?.[0]?.severity || null,
      kev: Boolean(row.kev ?? row.cisa_kev ?? false),
      epss: row.epss ?? row.epss_score ?? null
    };
  };

  if (format === 'csv' || Array.isArray(src)) {
    items = (Array.isArray(src) ? src : []).map(normalizeRowAliases).filter(Boolean);
  } else if (src?.vulnerabilities && Array.isArray(src.vulnerabilities)) {
    // CycloneDX 1.4–1.6 or custom sca-report.json
    const compByRef = new Map();
    for (const c of Array.isArray(src.components) ? src.components : []) {
      if (!c || typeof c !== 'object') continue;
      const key = c.group ? `${c.group}:${c.name}` : c.name || null;
      if (c['bom-ref']) compByRef.set(c['bom-ref'], { packageKey: key, version: c.version || null });
    }
    for (const v of src.vulnerabilities) {
      if (!v || typeof v !== 'object') continue;
      const aff0 = Array.isArray(v.affects) ? v.affects[0] : null;
      const compMeta = aff0?.ref ? compByRef.get(aff0.ref) : null;
      const cdxFixed = (aff0?.versions || [])
        .filter((x) => x && x.status === 'unaffected' && isConcreteVersion(x.version))
        .map((x) => String(x.version).trim());
      const norm = normalizeRowAliases({
        ...v,
        cveId: v.id || v.cveId || v.cve_id,
        packageKey: v.packageKey || v.package_key || compMeta?.packageKey || aff0?.ref || null,
        installedVersion: v.installedVersion || v.installed_version || compMeta?.version || null,
        fixedVersions: Array.from(new Set([...(Array.isArray(v.fixedVersions) ? v.fixedVersions : v.fixedVersion ? [v.fixedVersion] : []), ...cdxFixed]))
      });
      if (norm) items.push(norm);
    }
  } else if (src?.Results && Array.isArray(src.Results)) {
    // Trivy JSON
    for (const r of src.Results) {
      for (const v of r?.Vulnerabilities || []) {
        if (!v || typeof v !== 'object') continue;
        items.push({
          cveId: v.VulnerabilityID,
          packageKey: v.PkgName,
          installedVersion: v.InstalledVersion,
          fixedVersions: v.FixedVersion ? String(v.FixedVersion).split(',').map((s) => s.trim()).filter(isConcreteVersion) : [],
          severity: v.Severity,
          cvss: v.CVSS?.nvd?.V3Score ?? v.CVSS?.ghsa?.V3Score ?? null
        });
      }
    }
  } else if (src?.results && Array.isArray(src.results)) {
    // Google OSV-Scanner JSON output
    for (const r of src.results) {
      for (const pkgEntry of r?.packages || []) {
        const pkgName = pkgEntry?.package?.name || null;
        const installedVersion = pkgEntry?.package?.version || null;
        for (const v of pkgEntry?.vulnerabilities || []) {
          if (!v || typeof v !== 'object') continue;
          const cveAlias = (v.aliases || []).find((a) => /^CVE-\d{4}-\d+/i.test(a));
          const osvFixed = [];
          for (const aff of v.affected || []) {
            for (const rng of aff?.ranges || []) {
              for (const ev of rng?.events || []) {
                if (isConcreteVersion(ev?.fixed)) osvFixed.push(String(ev.fixed).trim());
              }
            }
          }
          items.push({
            cveId: cveAlias || v.id,
            packageKey: pkgName,
            installedVersion,
            fixedVersions: Array.from(new Set(osvFixed))
          });
        }
      }
    }
  } else if (src?.vulns && Array.isArray(src.vulns)) {
    // Raw OSV API response
    for (const v of src.vulns) {
      if (!v || typeof v !== 'object') continue;
      const cveAlias = (v.aliases || []).find((a) => /^CVE-\d{4}-\d+/i.test(a));
      items.push({ cveId: cveAlias || v.id });
    }
  } else if (src?.runs && Array.isArray(src.runs)) {
    // SARIF
    for (const run of src.runs) {
      for (const res of run?.results || []) {
        const match = String(res?.ruleId || res?.message?.text || '').match(/CVE-\d{4}-\d+/i);
        if (match) {
          items.push({ cveId: match[0].toUpperCase(), notes: res?.message?.text || '' });
        }
      }
    }
  } else if (Array.isArray(src?.findings)) {
    items = src.findings.map(normalizeRowAliases).filter(Boolean);
  }

  const enriched = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    try {
      const cveId = String(item.cveId || '').trim().toUpperCase();
      if (!cveId) continue;
      const cat = cveCatalog.cves?.[cveId] || {};
      const sym = vulnerableSymbols.symbols?.[cveId] || {};
      const iq = item.iqDetail || null;
      const packageKey = item.packageKey || iq?.packageKey || cat.packageKey || null;
      const inv = matchInventoryComponent(packageKey, cat.purlPrefix, repoInventory);

      const baseFixed =
        item.fixedVersions?.length > 0
          ? item.fixedVersions
          : item.fixedVersion
            ? String(item.fixedVersion)
                .split(/[;|,]/)
                .map((s) => s.trim())
                .filter(Boolean)
            : cat.fixedVersions || [];
      const fixedVersions = Array.from(
        new Set([...baseFixed, ...collectIqRecommendedVersions(iq)].filter((v) => isConcreteVersion(v)))
      );

      const cvss = item.cvss ?? iq?.cvss ?? cat.cvss ?? 0;
      const kev = item.kev ?? cat.kev ?? false;
      const epss = item.epss ?? cat.epss ?? 0;

      // Never allow placeholder 'managed'/'unknown' to mask a concrete version (would make parseVersion().major === 0
      // and misclassify every same-major minor fix as a Track D / Tier 2 MAJOR jump!).
      const resolvedInstalledVersion =
        [item.installedVersion, iq?.installedVersion, inv?.version].find((v) => isConcreteVersion(v)) ||
        item.installedVersion ||
        iq?.installedVersion ||
        inv?.version ||
        null;

      enriched.push({
        cveId,
        title: cat.title || item.title || cveId,
        ecosystem: cat.ecosystem || null,
        packageKey,
        purl:
          inv?.purl ||
          iq?.purl ||
          (cat.purlPrefix && isConcreteVersion(resolvedInstalledVersion)
            ? `${cat.purlPrefix}@${resolvedInstalledVersion}`
            : cat.purlPrefix || null),
        installedVersion: resolvedInstalledVersion,
        fixedVersions,
        latestOverallVersion: cat.latestOverallVersion || null,
        eol: cat.eol ?? false,
        severity: String(item.severity || iq?.severity || cat.severity || 'UNKNOWN').toUpperCase(),
        cvss,
        kev,
        epss,
        priorityScore: computePriorityScore({ kev, epss, cvss }),
        breakingChanges: cat.breakingChanges || [],
        recommendedAlternatives: cat.recommendedAlternatives || [],
        remediationNotes: cat.remediationNotes || '',
        importPrefixes: sym.importPrefixes || [],
        vulnerableSymbols: item.vulnerableSymbols || sym.vulnerableSymbols || [],
        reflectionSinks: sym.reflectionSinks || [],
        repoUrl: item.repoUrl || null,
        sonatypeIqReport: item.sonatypeIqReport || iq?.reportUrl || null,
        iqDetail: iq
      });
    } catch {
      // Fault-tolerant isolation: skip single malformed item without aborting valid findings
    }
  }

  return enriched.sort((a, b) => b.priorityScore - a.priorityScore);
}
