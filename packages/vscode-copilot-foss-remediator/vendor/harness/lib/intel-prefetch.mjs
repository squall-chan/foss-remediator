import fs from 'node:fs';
import path from 'node:path';
import { lookupReliableCveFix } from './advisory-lookup.mjs';
import { parseCiCsvFile } from './csv-intake.mjs';
import { queryNexusAvailableVersions } from './nexus-registry.mjs';
import { fetchSonatypeIqReport, parseSonatypeIqRef } from './sonatype-iq.mjs';

function safeSlug(val) {
  return String(val || 'item')
    .replace(/^https?:\/\//i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 96);
}

/**
 * Host-to-Sandbox Intel Pre-Fetcher:
 * Run OUTSIDE the agent sandbox (e.g., on developer workstation or CI prep stage with network access
 * to internal Sonatype IQ, internal Nexus, and/or OSV/NVD/CISA KEV) to materialize a portable,
 * read-only offline bundle (`--out-dir`). Inside the restricted sandbox, pass `--intel-dir <dir> --offline`
 * to execute with 100% IQ + Advisory + KEV + Nexus intelligence and ZERO outbound network calls.
 */
export async function prefetchIntelBundle({
  csvPath,
  outDir,
  iqBaseUrl = process.env.SONATYPE_IQ_URL || null,
  nexusUrl = process.env.NEXUS_URL || null,
  allowLiveAdvisory = true,
  iqFetchImpl = undefined,
  advisoryFetchImpl = undefined,
  nexusFetchImpl = undefined,
  env = process.env
}) {
  if (!csvPath) throw new Error('csvPath is required');
  const resolvedCsv = path.resolve(csvPath);
  const resolvedOut = path.resolve(outDir || path.join(path.dirname(resolvedCsv), '.foss-intel'));
  const iqDir = path.join(resolvedOut, 'iq');
  const advDir = path.join(resolvedOut, 'advisories');
  fs.mkdirSync(iqDir, { recursive: true });
  fs.mkdirSync(advDir, { recursive: true });

  const { rows, warnings: csvWarnings } = parseCiCsvFile(resolvedCsv);
  const warnings = [...csvWarnings];

  // 1. Pre-fetch deduplicated Sonatype IQ reports
  const uniqueIqRefs = Array.from(new Set(rows.map((r) => r.sonatypeIqReport).filter(Boolean)));
  const iqMap = {};
  const unreachableOrigins = new Set();
  const iqCache = new Map();
  let iqFetched = 0;

  for (const ref of uniqueIqRefs) {
    const res = await fetchSonatypeIqReport(ref, {
      iqBaseUrl,
      baseDir: path.dirname(resolvedCsv),
      unreachableOrigins,
      cache: iqCache,
      env,
      ...(iqFetchImpl ? { fetchImpl: iqFetchImpl } : {})
    });
    if (res.loaded && res.data) {
      const parsed = parseSonatypeIqRef(ref);
      const fileName = `${parsed?.reportId || safeSlug(ref)}.json`;
      const absFile = path.join(iqDir, fileName);
      fs.writeFileSync(absFile, JSON.stringify(res.data, null, 2) + '\n', 'utf8');
      iqMap[ref] = path.join('iq', fileName).replace(/\\/g, '/');
      iqFetched += 1;
    } else if (res.warning) {
      warnings.push(res.warning);
    }
  }
  fs.writeFileSync(path.join(resolvedOut, 'iq-map.json'), JSON.stringify(iqMap, null, 2) + '\n', 'utf8');

  // 2. Pre-fetch deduplicated CVE advisories (OSV.dev + NVD + CISA KEV + FIRST EPSS)
  const uniqueCves = new Map();
  for (const r of rows) {
    if (!r.cveId) continue;
    const key = String(r.cveId).toUpperCase();
    if (!uniqueCves.has(key)) {
      uniqueCves.set(key, { cveId: key, packageKey: r.packageKey || null });
    }
  }
  const advisoryMap = {};
  const kevCves = [];
  const advCache = new Map();
  let advisoriesFetched = 0;

  for (const { cveId, packageKey } of uniqueCves.values()) {
    const adv = await lookupReliableCveFix(cveId, {
      packageKey,
      allowNetwork: allowLiveAdvisory,
      env,
      cache: advCache,
      ...(advisoryFetchImpl ? { fetchImpl: advisoryFetchImpl } : {})
    });
    const fileName = `${cveId}.json`;
    fs.writeFileSync(path.join(advDir, fileName), JSON.stringify(adv, null, 2) + '\n', 'utf8');
    advisoryMap[cveId] = path.join('advisories', fileName).replace(/\\/g, '/');
    if (adv.kev) kevCves.push(cveId);
    if (adv.fixedVersions?.length > 0 || adv.status === 'EXTERNAL_SOURCE_VERIFIED') advisoriesFetched += 1;
    if (adv.warnings?.length) warnings.push(...adv.warnings);
  }
  fs.writeFileSync(path.join(resolvedOut, 'advisory-map.json'), JSON.stringify(advisoryMap, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(resolvedOut, 'kev.json'), JSON.stringify(Array.from(new Set(kevCves)).sort(), null, 2) + '\n', 'utf8');

  // 3. Pre-fetch internal Nexus available/quarantined versions (when nexusUrl is provided)
  const nexusMap = {};
  let nexusPackagesFetched = 0;
  if (nexusUrl) {
    const uniquePkgs = Array.from(new Set(rows.map((r) => r.packageKey).filter(Boolean)));
    const nexusCache = new Map();
    for (const pkg of uniquePkgs) {
      const ecosystem = pkg.includes(':') ? 'java-maven' : 'node-npm';
      const nRes = await queryNexusAvailableVersions({
        ecosystem,
        packageKey: pkg,
        nexusUrl,
        env,
        cache: nexusCache,
        ...(nexusFetchImpl ? { fetchImpl: nexusFetchImpl } : {})
      });
      if (nRes.queried) {
        nexusMap[pkg] = {
          availableVersions: nRes.availableVersions || [],
          quarantinedVersions: nRes.quarantinedVersions || []
        };
        nexusPackagesFetched += 1;
      } else if (nRes.warnings?.length) {
        warnings.push(...nRes.warnings);
      }
    }
  }
  fs.writeFileSync(path.join(resolvedOut, 'nexus-map.json'), JSON.stringify(nexusMap, null, 2) + '\n', 'utf8');

  const manifest = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    sourceCsv: resolvedCsv,
    intelDir: resolvedOut,
    counts: {
      iqReportsReferenced: uniqueIqRefs.length,
      iqReportsCached: iqFetched,
      cvesCached: uniqueCves.size,
      advisoriesWithFixes: advisoriesFetched,
      kevCount: kevCves.length,
      nexusPackagesCached: nexusPackagesFetched
    },
    sandboxUsage: `cli.mjs portfolio-run --csv <intake.csv> --intel-dir "${resolvedOut}" --offline`,
    warnings
  };
  fs.writeFileSync(path.join(resolvedOut, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  return manifest;
}

/**
 * Loads an offline intel bundle directory (`--intel-dir`, `FOSS_INTEL_DIR`, or `<baseDir>/.foss-intel`)
 * and returns pre-resolved absolute paths for IQ reports, advisories, KEV, and Nexus maps.
 */
export function loadIntelBundle(explicitDir = null, { baseDir = process.cwd(), env = process.env } = {}) {
  const candidates = [
    explicitDir,
    env.FOSS_INTEL_DIR,
    baseDir ? path.join(baseDir, '.foss-intel') : null
  ].filter(Boolean);

  for (const rawDir of candidates) {
    const dir = path.resolve(rawDir);
    if (!fs.existsSync(dir)) continue;

    const readMap = (fileName) => {
      const p = path.join(dir, fileName);
      if (!fs.existsSync(p)) return {};
      try {
        const raw = JSON.parse(fs.readFileSync(p, 'utf8'));
        const resolved = {};
        for (const [k, v] of Object.entries(raw || {})) {
          resolved[k] = typeof v === 'string' ? path.resolve(dir, v) : v;
        }
        return resolved;
      } catch {
        return {};
      }
    };

    const iqReportMap = readMap('iq-map.json');
    const advisoryMap = readMap('advisory-map.json');
    const nexusPath = path.join(dir, 'nexus-map.json');
    let nexusVersionMap = {};
    if (fs.existsSync(nexusPath)) {
      try {
        nexusVersionMap = JSON.parse(fs.readFileSync(nexusPath, 'utf8'));
      } catch {
        nexusVersionMap = {};
      }
    }
    const kevPath = path.join(dir, 'kev.json');
    const iqCacheDir = fs.existsSync(path.join(dir, 'iq')) ? path.join(dir, 'iq') : null;
    const advisoryCacheDir = fs.existsSync(path.join(dir, 'advisories')) ? path.join(dir, 'advisories') : null;

    return {
      loaded: true,
      intelDir: dir,
      iqReportMap,
      advisoryMap,
      nexusVersionMap,
      kevFile: fs.existsSync(kevPath) ? kevPath : null,
      iqCacheDir,
      advisoryCacheDir
    };
  }

  return {
    loaded: false,
    intelDir: null,
    iqReportMap: {},
    advisoryMap: {},
    nexusVersionMap: {},
    kevFile: null,
    iqCacheDir: null,
    advisoryCacheDir: null
  };
}
