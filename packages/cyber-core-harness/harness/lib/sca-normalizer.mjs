import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { TRACKS } from './state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '../data');

let _baseCatalogsCache = null;
function getBaseCatalogs() {
  if (!_baseCatalogsCache) {
    _baseCatalogsCache = {
      cveCatalog: JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'cve-catalog.json'), 'utf8')),
      eolLifecycle: JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'eol-lifecycle.json'), 'utf8')),
      vulnerableSymbols: JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'vulnerable-symbols.json'), 'utf8'))
    };
  }
  return _baseCatalogsCache;
}

export function loadCatalogData(overlayDir = null) {
  const base = getBaseCatalogs();
  const dirs = [process.env.FOSS_CATALOG_DIR, overlayDir].filter(Boolean);
  const existingOverlays = [];
  for (const d of dirs) {
    const cveOverlay = path.join(d, 'cve-catalog.json');
    const eolOverlay = path.join(d, 'eol-lifecycle.json');
    const symOverlay = path.join(d, 'vulnerable-symbols.json');
    if (fs.existsSync(cveOverlay) || fs.existsSync(eolOverlay) || fs.existsSync(symOverlay)) {
      existingOverlays.push({ cveOverlay, eolOverlay, symOverlay });
    }
  }
  // Zero-copy fast path when no custom repo/enterprise overlay files exist!
  if (existingOverlays.length === 0) return base;

  const cveCatalog = { ...base.cveCatalog, cves: { ...base.cveCatalog.cves } };
  const eolLifecycle = { ...base.eolLifecycle, packages: { ...base.eolLifecycle.packages } };
  const vulnerableSymbols = { ...base.vulnerableSymbols, symbols: { ...base.vulnerableSymbols.symbols } };

  for (const { cveOverlay, eolOverlay, symOverlay } of existingOverlays) {
    if (fs.existsSync(cveOverlay)) {
      const ov = JSON.parse(fs.readFileSync(cveOverlay, 'utf8'));
      Object.assign(cveCatalog.cves, ov.cves || ov);
    }
    if (fs.existsSync(eolOverlay)) {
      const ov = JSON.parse(fs.readFileSync(eolOverlay, 'utf8'));
      Object.assign(eolLifecycle.packages, ov.packages || ov);
    }
    if (fs.existsSync(symOverlay)) {
      const ov = JSON.parse(fs.readFileSync(symOverlay, 'utf8'));
      Object.assign(vulnerableSymbols.symbols, ov.symbols || ov);
    }
  }
  return { cveCatalog, eolLifecycle, vulnerableSymbols };
}

export function parseVersion(v) {
  const clean = String(v || '0').trim().replace(/^v/i, '').split(/[-+]/)[0];
  const parts = clean.split('.').map((p) => {
    const n = Number.parseInt(p, 10);
    return Number.isNaN(n) ? 0 : n;
  });
  return {
    major: parts[0] ?? 0,
    minor: parts[1] ?? 0,
    patch: parts[2] ?? 0,
    parts
  };
}

export function compareVersions(a, b) {
  const pa = parseVersion(a).parts;
  const pb = parseVersion(b).parts;
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

export function lookupEolInfo(packageKey, version, eolCatalog) {
  const catalog = eolCatalog || loadCatalogData().eolLifecycle;
  const pkgs = catalog?.packages || {};
  const pkgEntry =
    pkgs[packageKey] ||
    Object.entries(pkgs).find(([k]) => k.toLowerCase() === String(packageKey || '').toLowerCase())?.[1] ||
    null;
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
 * Normalizes CSV rows, CycloneDX, OSV, Trivy, SARIF, or custom JSON into canonical EnrichedFindings.
 */
export function normalizeScaInput(rawInput, { format = 'auto', repoInventory = null, overlayDir = null } = {}) {
  const { cveCatalog, vulnerableSymbols } = loadCatalogData(overlayDir);
  let items = [];

  if (format === 'csv' || (Array.isArray(rawInput) && rawInput[0]?.cveId)) {
    items = rawInput;
  } else if (rawInput?.vulnerabilities && Array.isArray(rawInput.vulnerabilities)) {
    // CycloneDX or custom sca-report.json
    items = rawInput.vulnerabilities.map((v) => ({
      cveId: v.id || v.cveId,
      packageKey: v.packageKey || v.affects?.[0]?.ref || null,
      installedVersion: v.installedVersion || null,
      fixedVersions: v.fixedVersions || (v.fixedVersion ? [v.fixedVersion] : []),
      cvss: v.cvss ?? v.ratings?.[0]?.score ?? null,
      severity: v.severity || v.ratings?.[0]?.severity || null,
      kev: v.kev ?? false,
      epss: v.epss ?? null
    }));
  } else if (rawInput?.Results && Array.isArray(rawInput.Results)) {
    // Trivy JSON
    for (const r of rawInput.Results) {
      for (const v of r.Vulnerabilities || []) {
        items.push({
          cveId: v.VulnerabilityID,
          packageKey: v.PkgName,
          installedVersion: v.InstalledVersion,
          fixedVersions: v.FixedVersion ? v.FixedVersion.split(',').map((s) => s.trim()) : [],
          severity: v.Severity,
          cvss: v.CVSS?.nvd?.V3Score ?? null
        });
      }
    }
  } else if (rawInput?.results && Array.isArray(rawInput.results)) {
    // Google OSV-Scanner JSON output
    for (const r of rawInput.results) {
      for (const pkgEntry of r.packages || []) {
        const pkgName = pkgEntry.package?.name || null;
        const installedVersion = pkgEntry.package?.version || null;
        for (const v of pkgEntry.vulnerabilities || []) {
          const cveAlias = (v.aliases || []).find((a) => /^CVE-\d{4}-\d+/i.test(a));
          const osvFixed = [];
          for (const aff of v.affected || []) {
            for (const rng of aff.ranges || []) {
              for (const ev of rng.events || []) {
                if (ev.fixed) osvFixed.push(ev.fixed);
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
  } else if (rawInput?.vulns && Array.isArray(rawInput.vulns)) {
    // Raw OSV API response
    for (const v of rawInput.vulns) {
      const cveAlias = (v.aliases || []).find((a) => /^CVE-\d{4}-\d+/i.test(a));
      items.push({ cveId: cveAlias || v.id });
    }
  } else if (rawInput?.runs && Array.isArray(rawInput.runs)) {
    // SARIF
    for (const run of rawInput.runs) {
      for (const res of run.results || []) {
        const match = String(res.ruleId || '').match(/CVE-\d{4}-\d+/i);
        if (match) {
          items.push({ cveId: match[0].toUpperCase(), notes: res.message?.text || '' });
        }
      }
    }
  }

  const enriched = items.map((item) => {
    const cveId = String(item.cveId || '').toUpperCase();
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
              .split(/[;|]/)
              .map((s) => s.trim())
              .filter(Boolean)
          : cat.fixedVersions || [];
    const fixedVersions = Array.from(
      new Set([...baseFixed, ...(iq?.recommendedVersions?.allCandidates || [])].filter(Boolean))
    );

    const cvss = item.cvss ?? iq?.cvss ?? cat.cvss ?? 0;
    const kev = item.kev ?? cat.kev ?? false;
    const epss = item.epss ?? cat.epss ?? 0;

    return {
      cveId,
      title: cat.title || item.title || cveId,
      ecosystem: cat.ecosystem || null,
      packageKey,
      purl:
        inv?.purl ||
        iq?.purl ||
        (cat.purlPrefix && (item.installedVersion || inv?.version)
          ? `${cat.purlPrefix}@${item.installedVersion || inv?.version}`
          : cat.purlPrefix || null),
      installedVersion: item.installedVersion || iq?.installedVersion || inv?.version || null,
      fixedVersions,
      latestOverallVersion: cat.latestOverallVersion || null,
      eol: cat.eol ?? false,
      severity: (item.severity || iq?.severity || cat.severity || 'UNKNOWN').toUpperCase(),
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
    };
  });

  return enriched.sort((a, b) => b.priorityScore - a.priorityScore);
}
