#!/usr/bin/env node
/**
 * Lightweight CVE Triage Router (Single-Repo, Bounded-Concurrency, Zero-Dependency)
 *
 * Capabilities:
 *  1. Parses Sonatype IQ JSON, CSV, Trivy JSON, OSV-Scanner JSON, CycloneDX SBOM JSON, and SARIF JSON,
 *     capturing full Sonatype IQ security advisories (source, advisoryUrl, summary, explanation,
 *     recommendation, vulnerableVersionRange, cwe, cvss, cvssVector) and canonical `iqMinFixVersion` /
 *     `iqMinSameMajorFixVersion`.
 *  2. Backfills Maven `installedVersion: managed` from `--scan-json` so same-major minor fixes
 *     reliably route to Tier 1 Quick Wins.
 *  3. Concurrently queries ALL configured & repo-discovered internal Nexus / Artifactory URLs
 *     (`--nexus-urls`, `--nexus-url`, `NEXUS_URLS`, `NEXUS_URL`, `Agent.md`, `pom.xml`, `.npmrc`,
 *     `pip.conf` — excluding public hosts) with single-flight request deduplication.
 *  4. Enforces real `>= 90`-day OSS EOL checks via `endoflife.date` (`GR-009`, 24h local cache,
 *     `--offline` safe) AND 72-hour supply-chain release-age cooldown (auto-bypassed for CISA KEV).
 *  5. INTERNAL-LATEST-VS-ADVISORY-MIN GATE & STRICT RECORD-ONLY EXTERNAL FIX RULE:
 *       - Skips external reliable lookups whenever latest non-quarantined EOL-safe internal versions
 *         already meet the Sonatype IQ advisory minimum requirement (`internalLatestVersion >= iqMinFixVersion`).
 *       - NEVER falsely reports "no-fix internal" when IQ already reported an internal `iqMinFixVersion`
 *         not quarantined and not confirmed absent across all configured internal Nexus servers.
 *       - ONLY when latest internal versions CANNOT meet the advisory minimum requirement AND a confirmed
 *         upstream fix exists, probes that exact version across EVERY internal Nexus server in parallel
 *         (promoting back to internal if found!) and otherwise records `externalFixVersion` + clickable
 *         `externalFixUrl` (`externalFixRecordOnly: true`, `selectedVersion: null`, NEVER applied).
 *
 * Usage:
 *   node lite-triage.mjs --input <sca.csv|iq.json|trivy.json|osv.json|sbom.json|scan.sarif>
 *                        [--repo .] [--ecosystem java-maven] [--scan-json scan.json]
 *                        [--nexus-urls https://nexus1,https://nexus2] [--concurrency 6]
 *                        [--no-cooldown] [--no-eol] [--offline] [--out triage.json]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  checkEolHorizonLite,
  compareVersions,
  createRequestCache,
  isConcreteVersion,
  isSameMajor,
  isWithinReleaseCooldown,
  mapWithConcurrency,
  parseCliArgs
} from './lite-utils.mjs';

const MIN_EOL_DAYS = 90;
const DEFAULT_COOLDOWN_HOURS = 72;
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
      // Strip embedded credentials if any (never keep user:pass in discovered URLs!)
      const cleaned = part
        .trim()
        .replace(/^(https?:\/\/)[^@\s/]+@/i, '$1')
        .replace(/[.,;:/]+$/, '');
      if (cleaned && /^https?:\/\//i.test(cleaned) && !cleaned.includes('${') && !isPublicHost(cleaned)) {
        out.add(cleaned);
      }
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
    // Discover non-secret internal npm / PyPI mirror URLs from .npmrc and pip.conf
    const npmrcPath = path.join(repoDir, '.npmrc');
    if (fs.existsSync(npmrcPath)) {
      for (const line of fs.readFileSync(npmrcPath, 'utf8').split(/\r?\n/)) {
        const m = line.match(/^\s*(?:@[a-z0-9_.-]+:)?registry\s*=\s*(https?:\/\/\S+)/i);
        if (m) add(m[1]);
      }
    }
    for (const pipCfg of ['pip.conf', 'pip.ini']) {
      const pp = path.join(repoDir, pipCfg);
      if (!fs.existsSync(pp)) continue;
      for (const line of fs.readFileSync(pp, 'utf8').split(/\r?\n/)) {
        const m = line.match(/^\s*(?:extra-)?index-url\s*=\s*(https?:\/\/\S+)/i);
        if (m) add(m[1]);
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

function normalizeHeaderLite(h) {
  return String(h || '')
    .replace(/^\uFEFF/, '')
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function detectCsvDelimLite(headerLine) {
  const count = (d) => {
    let n = 0; let inQ = false;
    for (let i = 0; i < headerLine.length; i++) {
      if (headerLine[i] === '"') inQ = !inQ;
      else if (!inQ && headerLine[i] === d) n++;
    }
    return n;
  };
  const c = count(','); const s = count(';'); const t = count('\t');
  if (c > 0 && c >= s && c >= t) return ',';
  if (t > c && t >= s) return '\t';
  if (s > c) return ';';
  return ',';
}

export function parseSimpleCsv(raw) {
  const lines = String(raw || '').replace(/^\uFEFF/, '').split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return [];
  const delim = detectCsvDelimLite(lines[0]);
  const splitRow = (line) => {
    const cells = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQ && line[i + 1] === '"') { cur += '"'; i++; }
        else inQ = !inQ;
      } else if (ch === delim && !inQ) {
        cells.push(cur.trim()); cur = '';
      } else {
        cur += ch;
      }
    }
    cells.push(cur.trim());
    return cells;
  };
  const headers = splitRow(lines[0]).map(normalizeHeaderLite);
  return lines.slice(1).map((line) => {
    const vals = splitRow(line);
    const obj = {};
    headers.forEach((h, idx) => { obj[h] = vals[idx] ?? ''; });
    return {
      cveId: String(obj.cve_id || obj.cve || obj.vulnerability_id || obj.advisory_id || '').toUpperCase(),
      packageKey: obj.package_key || obj.package_name || obj.package || obj.component || obj.artifact || '',
      installedVersion: obj.installed_version || obj.version || obj.current_version || '',
      internalFixedVersions: (
        obj.internal_fixed_versions ||
        obj.fixed_versions ||
        obj.fixed_version ||
        obj.suggested_version_change ||
        obj.suggested_version ||
        obj.recommended_version ||
        obj.iq_suggested_version ||
        obj.iq_recommended_version ||
        obj.next_no_violations ||
        obj.next_non_failing ||
        obj.golden_version ||
        ''
      )
        .split(/[;|,]\s*/).filter(isConcreteVersion),
      severity: String(obj.severity || obj.risk_level || 'HIGH').toUpperCase(),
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

function extractVersionsFromAdvisoryTextLite(text) {
  const out = [];
  const raw = String(text || '');
  if (!raw) return out;
  for (const re of [
    /(?:fixed\s+in|patched\s+in|upgrade\s+to|update\s+to|suggested\s+version(?:\s+change)?|recommended(?:\s+non[- ]?breaking)?\s+version|golden\s+version|minimum\s+(?:fix|safe|fixed|remediation)(?:\s+version)?|remediat(?:e|ed)\s+(?:in|to|by))\s*(?:version\s*)?[v:=]?\s*([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/gi,
    /(?:upgrade|update)\s+from\s+v?[0-9]+\.[0-9A-Za-z._-]+\s+to\s+v?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/gi,
    /\bversions?\s*(?:>=|at\s+least)\s*v?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/gi,
    /\bv?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)\s+(?:or\s+(?:later|higher|newer|greater|above))\b/gi,
    /\bversion\s*<\s*v?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/gi
  ]) {
    for (const m of raw.matchAll(re)) {
      const cleaned = m[1].replace(/[.,;:)]+$/, '').trim();
      if (isConcreteVersion(cleaned)) out.push(cleaned);
    }
  }
  return [...new Set(out)];
}

function versionFromPurlLite(purl) {
  const s = String(purl || '').trim();
  const at = s.lastIndexOf('@');
  if (at < 0) return null;
  const v = decodeURIComponent(s.slice(at + 1).split(/[?#]/)[0] || '').trim();
  return isConcreteVersion(v) ? v : null;
}

function extractVersionFromIqChangeLite(vc) {
  if (!vc) return null;
  if (typeof vc === 'string') return isConcreteVersion(vc) ? vc.trim() : null;
  if (typeof vc !== 'object') return null;
  const candidates = [
    vc.data?.component?.componentIdentifier?.coordinates?.version,
    vc.data?.component?.coordinates?.version,
    vc.data?.componentIdentifier?.coordinates?.version,
    vc.data?.coordinates?.version,
    vc.component?.componentIdentifier?.coordinates?.version,
    vc.component?.coordinates?.version,
    vc.componentIdentifier?.coordinates?.version,
    vc.coordinates?.version,
    versionFromPurlLite(vc.data?.component?.packageUrl),
    versionFromPurlLite(vc.data?.packageUrl),
    versionFromPurlLite(vc.component?.packageUrl),
    versionFromPurlLite(vc.packageUrl),
    vc.version,
    vc.targetVersion,
    vc.suggestedVersion,
    vc.recommendedVersion,
    vc.toVersion,
    vc.newVersion
  ];
  for (const c of candidates) {
    if (isConcreteVersion(c)) return String(c).trim();
  }
  if (vc.suggestedVersionChange && typeof vc.suggestedVersionChange === 'object') {
    return extractVersionFromIqChangeLite(vc.suggestedVersionChange);
  }
  if (vc.versionChange && typeof vc.versionChange === 'object') {
    return extractVersionFromIqChangeLite(vc.versionChange);
  }
  return null;
}

const LITE_POS_REM_RE =
  /(?:suggest|recommend|remediat|fix|patch|safe|target|upgrade|golden|non_?breaking|no_?violation|non_?failing|version_?change)/i;
const LITE_NEG_PATH_RE =
  /(?:^|_)(?:installed|current|vulnerable|affected|introduced|from_?version|old_?version|cvss|cwe|score|severity|schema|api_?version|spec_?version|java_?version|jdk_?version|node_?version|timestamp|created|updated|date|hash|sha|md5)(?:$|_)/i;

function isPlausibleVerLite(v) {
  if (v == null || typeof v === 'object') return false;
  const s = String(v).trim();
  if (!isConcreteVersion(s)) return false;
  if (/^(?:CVE-|GHSA-|CWE-|SONATYPE-|https?:\/\/|pkg:)/i.test(s)) return false;
  if (/^\d{4}[-/]\d{2}[-/]\d{2}/.test(s) || /^[a-f0-9]{16,}$/i.test(s) || /[\s,;()[\]{}<>]/.test(s)) return false;
  return /^v?\d{1,5}(?:\.\d{1,6}){1,5}(?:[._+-][0-9A-Za-z._+-]{1,40})?$/.test(s);
}

function extractAdaptiveRemediationLite(rootObj, installedVersion = null) {
  if (!rootObj || typeof rootObj !== 'object') return [];
  const hasInst = isPlausibleVerLite(installedVersion);
  const found = new Set();
  const seen = new WeakSet();
  const q = [{ node: rootObj, depth: 0, pos: false }];
  let visited = 0;
  while (q.length > 0 && visited < 600) {
    const { node, depth, pos } = q.shift();
    if (!node || typeof node !== 'object' || seen.has(node)) continue;
    seen.add(node);
    visited += 1;
    if (Array.isArray(node)) {
      if (depth < 6) {
        for (const el of node.slice(0, 48)) {
          if (typeof el === 'string' && pos && isPlausibleVerLite(el) && (!hasInst || compareVersions(el, installedVersion) > 0)) {
            found.add(el.trim());
          } else if (el && typeof el === 'object') {
            q.push({ node: el, depth: depth + 1, pos });
          }
        }
      }
      continue;
    }
    for (const [k, v] of Object.entries(node)) {
      if (v == null) continue;
      const nk = normalizeHeaderLite(k);
      if (LITE_NEG_PATH_RE.test(nk)) continue;
      const nextPos = pos || LITE_POS_REM_RE.test(nk);
      if ((typeof v === 'string' || typeof v === 'number') && nextPos) {
        const cand = (nk === 'package_url' || nk === 'purl') ? versionFromPurlLite(String(v)) : String(v).trim();
        if (cand && isPlausibleVerLite(cand) && (!hasInst || compareVersions(cand, installedVersion) > 0)) {
          found.add(cand);
        }
      } else if (typeof v === 'object' && depth < 6) {
        q.push({ node: v, depth: depth + 1, pos: nextPos });
      }
    }
  }
  return [...found].sort(compareVersions);
}

export function extractIqExportRows(json) {
  const rows = [];
  let root = json;
  for (const envKey of ['data', 'payload', 'report', 'reportData', 'evaluation']) {
    if (root && typeof root === 'object' && !Array.isArray(root) && root[envKey] && typeof root[envKey] === 'object' && !root.components && !root.priorities) {
      root = root[envKey];
    }
  }
  const components =
    root?.components ||
    root?.matchSummary?.components ||
    root?.priorities?.results ||
    (Array.isArray(root?.results) && !root.results[0]?.packages ? root.results : null) ||
    root?.items ||
    root?.entries ||
    [];
  for (const comp of components) {
    if (!comp || typeof comp !== 'object') continue;
    const compId = comp.componentIdentifier || comp.component_identifier || comp.component?.componentIdentifier || {};
    const id = compId.coordinates || comp.coordinates || comp.component?.coordinates || {};
    const pkgKey =
      (id.groupId || id.group_id) && (id.artifactId || id.artifact_id)
        ? `${id.groupId || id.group_id}:${id.artifactId || id.artifact_id}`
        : id.packageId || id.package_id || id.name || comp.displayName || '';
    const installed = id.version || versionFromPurlLite(comp.packageUrl || comp.package_url || comp.purl) || comp.version || comp.installedVersion || 'managed';
    const iqFixes = new Set();
    let suggestedVersionChange = null;
    const remSources = [
      comp.remediation?.remediation,
      comp.remediation?.remediationData,
      comp.remediationData,
      comp.remediation_data,
      comp.remediation,
      comp.recommendedVersions,
      comp.recommended_versions,
      comp
    ].filter((s) => s && typeof s === 'object');
    for (const src of remSources) {
      for (const direct of [
        src.suggestedVersionChange,
        src.suggested_version_change,
        src.recommendedVersionChange,
        src.upgradeRecommendation,
        src.suggestedVersion,
        src.suggested_version,
        src.goldenVersion,
        src.golden_version
      ]) {
        const v = extractVersionFromIqChangeLite(direct);
        if (v && isPlausibleVerLite(v)) {
          iqFixes.add(v);
          if (!suggestedVersionChange) suggestedVersionChange = v;
        }
      }
      for (const [rawK, rawV] of Object.entries(src)) {
        const nk = normalizeHeaderLite(rawK);
        if (Array.isArray(rawV) && ['version_changes', 'suggested_version_changes', 'remediation_options', 'version_change_options', 'recommended_version_changes', 'upgrade_options'].includes(nk)) {
          for (const chg of rawV) {
            const v = extractVersionFromIqChangeLite(chg);
            if (!v || !isPlausibleVerLite(v)) continue;
            iqFixes.add(v);
            if (!suggestedVersionChange && (chg?.isGolden || chg?.is_golden || /recommended-non-breaking|next-no-violations/i.test(String(chg?.type || '')))) {
              suggestedVersionChange = v;
            }
          }
        } else if (rawV != null && /recommended_non_breaking|next_no_violations|next_non_failing|next_no_security_violations/.test(nk)) {
          const v = extractVersionFromIqChangeLite(rawV);
          if (v && isPlausibleVerLite(v)) {
            iqFixes.add(v);
            if (!suggestedVersionChange && /recommended|next_no_violations/.test(nk)) suggestedVersionChange = v;
          }
        }
      }
    }
    if (iqFixes.size === 0) {
      for (const av of extractAdaptiveRemediationLite(comp, installed)) {
        iqFixes.add(av);
        if (!suggestedVersionChange) suggestedVersionChange = av;
      }
    }
    const policyNotes = [];
    const allPolViolations = [
      ...(Array.isArray(comp.policyData?.policyViolations) ? comp.policyData.policyViolations : []),
      ...(Array.isArray(comp.policy_data?.policy_violations) ? comp.policy_data.policy_violations : []),
      ...(Array.isArray(comp.policyViolations) ? comp.policyViolations : []),
      ...(Array.isArray(comp.policy_violations) ? comp.policy_violations : []),
      ...(Array.isArray(comp.violations) ? comp.violations : [])
    ];
    for (const pv of allPolViolations) {
      const cvReasons = (pv?.constraintViolations || pv?.constraint_violations || []).flatMap((cv) => (cv?.reasons || []).map((r) => r?.reason)).filter(Boolean);
      const text = [pv?.reason, pv?.explanation, pv?.remediation, pv?.summary, ...cvReasons].filter(Boolean).join(' ');
      if (text) policyNotes.push(text);
      for (const ver of extractVersionsFromAdvisoryTextLite(text)) iqFixes.add(ver);
    }
    let issues =
      comp.securityData?.securityIssues ||
      comp.security_data?.security_issues ||
      comp.securityIssues ||
      comp.security_issues ||
      comp.vulnerabilities ||
      comp.findings ||
      [];
    if ((!Array.isArray(issues) || issues.length === 0) && allPolViolations.length > 0) {
      const derived = [];
      const seenCve = new Set();
      for (const pv of allPolViolations) {
        for (const cv of pv.constraintViolations || []) {
          for (const r of cv.reasons || []) {
            const ids = [r?.reference?.value, ...(String(r?.reason || '').match(/\b(?:CVE-\d{4}-\d{4,}|SONATYPE-\d{4}-\d{3,})\b/gi) || [])]
              .filter(Boolean)
              .map((x) => String(x).trim().toUpperCase());
            for (const idStr of ids) {
              if (!/^(?:CVE-\d{4}-\d+|SONATYPE-\d{4}-\d+)$/.test(idStr) || seenCve.has(idStr)) continue;
              seenCve.add(idStr);
              derived.push({ reference: idStr, cve: idStr.startsWith('CVE-') ? idStr : undefined, summary: r?.reason || pv.policyName });
            }
          }
        }
      }
      issues = derived;
    }
    for (const iss of issues) {
      const cveId = String(iss.cve || iss.cveId || iss.reference || iss.id || '').toUpperCase();
      if (!cveId) continue;
      const issueFixes = new Set(iqFixes);
      for (const fv of [
        ...(Array.isArray(iss.fixedVersions) ? iss.fixedVersions : []),
        iss.minFixVersion,
        iss.minimumFixVersion,
        iss.recommendedVersion,
        iss.remediationVersion,
        iss.suggestedVersionChange,
        ...extractVersionsFromRangeLite(iss.vulnerableVersionRange || iss.versionRange || iss.condition),
        ...extractVersionsFromAdvisoryTextLite(
          [
            iss.recommendation,
            iss.recommendationMarkdown,
            iss.customData?.remediation,
            iss.explanation,
            iss.description,
            iss.summary,
            iss.advisory
          ]
            .filter(Boolean)
            .join(' ')
        )
      ]) {
        const v = extractVersionFromIqChangeLite(fv);
        if (v) issueFixes.add(v);
      }
      const minInfo = computeMinFixVersionsLite([...issueFixes], installed);
      const reportUrl = json.reportHtmlUrl || json.reportUrl || null;
      const cvssScore = iss.cvssScore ?? iss.cvss ?? iss.severityScore ?? null;
      const iqAdvisory = {
        cveId,
        reference: iss.reference || iss.id || cveId,
        source: iss.source || 'sonatype-iq',
        advisoryUrl: iss.url || iss.advisoryUrl || iss.referenceUrl || iss.externalUrl || null,
        summary: (iss.summary || iss.title || iss.description || null) ? String(iss.summary || iss.title || iss.description).replace(/\s+/g, ' ').trim().slice(0, 600) : null,
        explanation: (iss.explanation || iss.explanationMarkdown || iss.advisory || null) ? String(iss.explanation || iss.explanationMarkdown || iss.advisory).replace(/\s+/g, ' ').trim().slice(0, 800) : null,
        recommendation: (iss.recommendation || iss.recommendationMarkdown || iss.customData?.remediation || policyNotes.join('; ') || null)
          ? String(iss.recommendation || iss.recommendationMarkdown || iss.customData?.remediation || policyNotes.join('; ')).replace(/\s+/g, ' ').trim().slice(0, 600)
          : null,
        vulnerableVersionRange: iss.vulnerableVersionRange || iss.versionRange || iss.condition || null,
        cwe: iss.cwe || iss.cweId || null,
        cvss: cvssScore != null && !Number.isNaN(Number(cvssScore)) ? Number(cvssScore) : null,
        cvssVector: iss.cvssVector || iss.vector || null,
        minFixVersion: minInfo.minFixVersion,
        minSameMajorFixVersion: minInfo.minSameMajorFixVersion,
        suggestedVersionChange: suggestedVersionChange || minInfo.minSameMajorFixVersion || minInfo.minFixVersion || null,
        reportUrl
      };
      rows.push({
        cveId,
        packageKey: pkgKey,
        installedVersion: installed,
        internalFixedVersions: minInfo.sortedCandidates,
        iqMinFixVersion: minInfo.minFixVersion,
        iqMinSameMajorFixVersion: minInfo.minSameMajorFixVersion,
        iqSuggestedVersionChange: suggestedVersionChange || minInfo.minSameMajorFixVersion || minInfo.minFixVersion || null,
        iqAdvisory,
        severity: String(iss.severityLabel || iss.severity || 'HIGH').toUpperCase(),
        kev: Boolean(iss.kev),
        iqReportUrl: reportUrl,
        source: 'SONATYPE_IQ_EXPORT'
      });
    }
  }
  return rows;
}

/**
 * Parses standard polyglot SCA JSON exports: Sonatype IQ, Trivy, OSV-Scanner, CycloneDX, and SARIF.
 */
export function extractScaRowsFromJson(parsed) {
  if (!parsed || typeof parsed !== 'object') return [];
  if (Array.isArray(parsed)) return parsed;
  if (parsed.components || parsed.reportData || parsed.priorities?.results || parsed.matchSummary?.components) {
    if (Array.isArray(parsed.vulnerabilities) && parsed.bomFormat === 'CycloneDX') {
      const compByRef = new Map();
      for (const c of parsed.components || []) {
        const key = c.group ? `${c.group}:${c.name}` : c.name;
        if (c['bom-ref']) compByRef.set(c['bom-ref'], { packageKey: key, version: c.version || 'unknown' });
      }
      const out = [];
      for (const v of parsed.vulnerabilities || []) {
        const cveId = String(v.id || '').toUpperCase();
        const sev = String(v.ratings?.[0]?.severity || 'HIGH').toUpperCase();
        for (const aff of v.affects || []) {
          const comp = compByRef.get(aff.ref) || { packageKey: aff.ref || '', version: 'unknown' };
          const fixed = (aff.versions || []).filter((x) => x.status === 'unaffected' && isConcreteVersion(x.version)).map((x) => x.version);
          if (cveId && comp.packageKey) {
            out.push({ cveId, packageKey: comp.packageKey, installedVersion: comp.version, internalFixedVersions: fixed, severity: sev, kev: false, source: 'CYCLONEDX' });
          }
        }
      }
      return out;
    }
    return extractIqExportRows(parsed);
  }
  // Trivy JSON (`Results[].Vulnerabilities[]`)
  if (Array.isArray(parsed.Results)) {
    const out = [];
    for (const r of parsed.Results) {
      for (const v of r.Vulnerabilities || []) {
        const fixed = String(v.FixedVersion || '').split(/,\s*/).filter(isConcreteVersion);
        if (v.VulnerabilityID && v.PkgName) {
          out.push({
            cveId: String(v.VulnerabilityID).toUpperCase(),
            packageKey: v.PkgName,
            installedVersion: v.InstalledVersion || 'unknown',
            internalFixedVersions: fixed,
            severity: String(v.Severity || 'HIGH').toUpperCase(),
            kev: false,
            source: 'TRIVY'
          });
        }
      }
    }
    return out;
  }
  // Sonatype IQ Developer Priorities flat `results[]` vs OSV-Scanner JSON (`results[].packages[]`)
  if (Array.isArray(parsed.results)) {
    const looksLikeIqPriorities = parsed.results.some(
      (r) => r?.componentIdentifier || r?.packageUrl || r?.remediation || r?.suggestedVersionChange || r?.securityData
    );
    if (looksLikeIqPriorities) {
      return extractIqExportRows(parsed);
    }
    const out = [];
    for (const r of parsed.results) {
      for (const p of r.packages || []) {
        const pkgName = p.package?.name || '';
        const ver = p.package?.version || 'unknown';
        for (const v of p.vulnerabilities || []) {
          const cveId = String((v.aliases || []).find((a) => /^CVE-/i.test(a)) || v.id || '').toUpperCase();
          const fixed = [];
          for (const aff of v.affected || []) {
            for (const rg of aff.ranges || []) {
              for (const ev of rg.events || []) {
                if (isConcreteVersion(ev.fixed)) fixed.push(ev.fixed);
              }
            }
          }
          if (cveId && pkgName) {
            out.push({ cveId, packageKey: pkgName, installedVersion: ver, internalFixedVersions: [...new Set(fixed)], severity: 'HIGH', kev: false, source: 'OSV_SCANNER' });
          }
        }
      }
    }
    return out;
  }
  // SARIF 2.1.0 (`runs[].results[]`)
  if (Array.isArray(parsed.runs)) {
    const out = [];
    for (const run of parsed.runs) {
      for (const res of run.results || []) {
        const msgText = String(res.message?.text || '');
        const cveM = String(res.ruleId || msgText).match(/CVE-\d{4}-\d{4,7}/i);
        const msgPkgM = msgText.match(/([a-zA-Z0-9_.:/@-]+)@(\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9_.-]+)?)/);
        const pkg =
          res.properties?.packageKey ||
          res.properties?.package ||
          res.locations?.[0]?.physicalLocation?.artifactLocation?.uri ||
          (msgPkgM ? msgPkgM[1] : '');
        const instVer = res.properties?.installedVersion || (msgPkgM ? msgPkgM[2] : 'unknown');
        if (cveM && pkg) {
          out.push({
            cveId: cveM[0].toUpperCase(),
            packageKey: pkg,
            installedVersion: instVer,
            internalFixedVersions: [],
            severity: String(res.level || 'HIGH').toUpperCase() === 'ERROR' ? 'HIGH' : 'MEDIUM',
            kev: false,
            source: 'SARIF'
          });
        }
      }
    }
    return out;
  }
  return parsed.findings || [];
}

async function fetchJsonSafe(url, { method = 'GET', body = null, timeoutMs = 8000, fetchImpl = globalThis.fetch, requestCache = null } = {}) {
  if (typeof fetchImpl !== 'function') return null;
  const cacheKey = `${method}:${url}:${body ? JSON.stringify(body) : ''}`;
  const runner = async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'foss-remediator/1.0',
          ...(body ? { 'Content-Type': 'application/json' } : {})
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
        signal: ctrl.signal
      });
      if (!res.ok) return null;
      return typeof res.json === 'function' ? await res.json() : JSON.parse(await res.text());
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  };
  return requestCache ? requestCache.getOrFetch(cacheKey, runner) : runner();
}

async function queryOneInternalRegistry(nexusUrl, ecosystem, packageKey, { fetchImpl = globalThis.fetch, timeoutMs = 8000, requestCache = null } = {}) {
  const base = String(nexusUrl || '').replace(/\/+$/, '');
  const eco = String(ecosystem || '').toLowerCase();
  if (!base || !packageKey || typeof fetchImpl !== 'function') {
    return { url: base, reachable: false, versions: [], versionTimestamps: {}, notFound: false, quarantined: false };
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
  if (!targetUrl) return { url: base, reachable: false, versions: [], versionTimestamps: {}, notFound: false, quarantined: false };

  const runner = async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(targetUrl, { signal: ctrl.signal });
      if (res.status === 404) return { url: base, reachable: true, versions: [], versionTimestamps: {}, notFound: true, quarantined: false };
      if (res.status === 403) return { url: base, reachable: true, versions: [], versionTimestamps: {}, notFound: false, quarantined: true };
      if (!res.ok) return { url: base, reachable: false, versions: [], versionTimestamps: {}, notFound: false, quarantined: false };
      const lastModHeader = typeof res.headers?.get === 'function' ? res.headers.get('last-modified') : null;
      if (eco === 'java-maven' || eco === 'java-gradle') {
        const xml = await res.text();
        const versions = [...xml.matchAll(/<version>\s*([^<]+?)\s*<\/version>/gi)].map((m) => m[1].trim()).filter(isConcreteVersion);
        const sorted = [...new Set(versions)].sort(compareVersions);
        const lastUpdated = xml.match(/<lastUpdated>\s*([^<]+?)\s*<\/lastUpdated>/i)?.[1]?.trim() || lastModHeader || null;
        const latestVer = sorted[sorted.length - 1];
        const versionTimestamps = latestVer && lastUpdated ? { [latestVer]: lastUpdated } : {};
        return { url: base, reachable: true, versions: sorted, versionTimestamps, notFound: sorted.length === 0, quarantined: false };
      }
      let rawText = '';
      let json = null;
      if (typeof res.text === 'function') {
        rawText = await res.text();
        try {
          json = JSON.parse(rawText);
        } catch {
          json = null;
        }
      } else if (typeof res.json === 'function') {
        try {
          json = await res.json();
        } catch {
          json = null;
        }
      }
      const versionTimestamps = {};
      let versions = [];
      if (eco === 'node-npm' && json) {
        if (Array.isArray(json.versions)) {
          versions = json.versions.map((v) => (typeof v === 'object' ? v?.version : v)).filter(isPlausibleVerLite);
        } else {
          versions = Object.keys(json?.versions || {}).filter(isPlausibleVerLite);
        }
        for (const [ver, ts] of Object.entries(json?.time || json?.timestamps || {})) {
          if (isPlausibleVerLite(ver) && ts) versionTimestamps[ver] = String(ts);
        }
      } else if (json) {
        versions = Object.keys(json?.releases || {}).filter(isPlausibleVerLite);
        for (const [ver, files] of Object.entries(json?.releases || {})) {
          const ts = Array.isArray(files) && (files[0]?.upload_time_iso_8601 || files[0]?.upload_time) ? (files[0].upload_time_iso_8601 || files[0].upload_time) : null;
          if (isPlausibleVerLite(ver) && ts) versionTimestamps[ver] = String(ts);
        }
        // PEP 691 JSON Simple API (`files[]`)
        for (const f of Array.isArray(json?.files) ? json.files : []) {
          const m = String(f?.filename || f?.name || '').match(/-([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-z0-9._-]*)?)\.(?:whl|tar\.gz|zip|tgz)/i);
          if (m) {
            const cleaned = m[1].replace(/-(?:py[23]|none|any|cp\d+).*$/i, '').trim();
            if (isPlausibleVerLite(cleaned)) {
              versions.push(cleaned);
              const ts = f['upload-time'] || f.upload_time_iso_8601 || f.upload_time || null;
              if (ts && !versionTimestamps[cleaned]) versionTimestamps[cleaned] = String(ts);
            }
          }
        }
      } else {
        // PEP 503 HTML fallback
        for (const m of rawText.matchAll(/-([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-z0-9._-]*)?)\.(?:whl|tar\.gz|zip|tgz)/gi)) {
          const cleaned = m[1].replace(/-(?:py[23]|none|any|cp\d+).*$/i, '').trim();
          if (isPlausibleVerLite(cleaned)) versions.push(cleaned);
        }
      }
      return { url: base, reachable: true, versions: [...new Set(versions)].sort(compareVersions), versionTimestamps, notFound: versions.length === 0, quarantined: false };
    } catch {
      return { url: base, reachable: false, versions: [], versionTimestamps: {}, notFound: false, quarantined: false };
    } finally {
      clearTimeout(timer);
    }
  };
  return requestCache ? requestCache.getOrFetch(`reg:${targetUrl}`, runner) : runner();
}

async function probeExactVersionInAllInternalRegistries(
  nexusUrls,
  ecosystem,
  packageKey,
  version,
  { fetchImpl = globalThis.fetch, timeoutMs = 6000, requestCache = null } = {}
) {
  const eco = String(ecosystem || '').toLowerCase();
  const perServer = await Promise.all(
    nexusUrls.map(async (regUrl) => {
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
        return { base, state: 'UNREACHABLE' };
      }
      const runner = async () => {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs);
        try {
          const res = await fetchImpl(exactUrl, { signal: ctrl.signal });
          if (res.status === 404) return { base, state: 'NOT_FOUND' };
          if (res.status === 403) return { base, state: 'QUARANTINED' };
          if (res.ok) return { base, state: 'FOUND' };
          return { base, state: 'UNREACHABLE' };
        } catch {
          return { base, state: 'UNREACHABLE' };
        } finally {
          clearTimeout(timer);
        }
      };
      return requestCache ? requestCache.getOrFetch(`probe:${exactUrl}`, runner) : runner();
    })
  );

  const checkedRegistries = perServer.filter((s) => s.state !== 'UNREACHABLE').map((s) => s.base);
  const unreachableRegistries = perServer.filter((s) => s.state === 'UNREACHABLE').map((s) => s.base);
  const quarantinedInInternal = perServer.some((s) => s.state === 'QUARANTINED');
  const firstFound = perServer.find((s) => s.state === 'FOUND');
  const foundInInternal = Boolean(firstFound && !quarantinedInInternal);
  const allInternalRegistriesVerified = nexusUrls.length > 0 && unreachableRegistries.length === 0;

  return {
    totalConfiguredRegistries: nexusUrls.length,
    configuredRegistries: nexusUrls,
    checkedRegistries,
    unreachableRegistries,
    foundInInternal,
    quarantinedInInternal,
    foundRegistryUrl: foundInInternal ? firstFound.base : null,
    allInternalRegistriesVerified,
    confirmedAbsentInAllInternal: !foundInInternal && allInternalRegistriesVerified
  };
}

function extractOsvFixesFromVulnLite(vuln, eco, pkgLower) {
  const fixed = new Set();
  const collect = (aff) => {
    for (const r of aff?.ranges || []) {
      for (const ev of r?.events || []) {
        if (isPlausibleVerLite(ev?.fixed)) fixed.add(String(ev.fixed).trim());
      }
    }
    const dbFixes = aff?.database_specific?.fixed_versions || aff?.databaseSpecific?.fixedVersions || [];
    for (const fv of Array.isArray(dbFixes) ? dbFixes : []) {
      if (isPlausibleVerLite(fv)) fixed.add(String(fv).trim());
    }
  };
  for (const aff of vuln?.affected || []) {
    const affEco = aff?.package?.ecosystem || '';
    const affName = String(aff?.package?.name || '').toLowerCase();
    if (eco && affEco && affEco.toLowerCase() !== eco.toLowerCase()) continue;
    if (pkgLower && affName && affName !== pkgLower && (!pkgLower.includes(':') || affName !== pkgLower.split(':')[1])) continue;
    collect(aff);
  }
  if (fixed.size === 0) {
    for (const aff of vuln?.affected || []) collect(aff);
  }
  return [...fixed];
}

async function queryOsvFixedVersions(cveId, ecosystem, packageKey, { installedVersion = null, fetchImpl = globalThis.fetch, requestCache = null } = {}) {
  const upper = String(cveId || '').trim().toUpperCase();
  const eco = mapOsvEco(ecosystem);
  const pkgLower = String(packageKey || '').toLowerCase();
  const fixed = new Set();
  let advisoryUrl = `https://osv.dev/vulnerability/${encodeURIComponent(upper)}`;
  const hasUpgrade = () => {
    if (fixed.size === 0) return false;
    if (!isPlausibleVerLite(installedVersion)) return true;
    return [...fixed].some((v) => compareVersions(v, installedVersion) > 0);
  };

  // 1a. OSV.dev direct `/v1/vulns/{id}`
  const json = await fetchJsonSafe(`https://api.osv.dev/v1/vulns/${encodeURIComponent(upper)}`, { fetchImpl, requestCache });
  if (json) {
    for (const v of extractOsvFixesFromVulnLite(json, eco, pkgLower)) fixed.add(v);
  }

  // 1b. OSV.dev `POST /v1/query` fallback (catches GHSA-*/PYSEC-*/GO-* primary IDs aliased to CVE-*)
  if (!hasUpgrade() && packageKey && eco) {
    const qJson = await fetchJsonSafe('https://api.osv.dev/v1/query', {
      method: 'POST',
      body: {
        package: { name: packageKey, ecosystem: eco },
        ...(isPlausibleVerLite(installedVersion) ? { version: String(installedVersion).trim() } : {})
      },
      fetchImpl,
      requestCache
    });
    const vulns = Array.isArray(qJson?.vulns) ? qJson.vulns : [];
    const matched = vulns.filter((v) =>
      [v?.id, ...(Array.isArray(v?.aliases) ? v.aliases : [])]
        .filter(Boolean)
        .some((id) => String(id).toUpperCase() === upper)
    );
    const targets = matched.length > 0 ? matched : upper.startsWith('SONATYPE-') && isPlausibleVerLite(installedVersion) ? vulns : [];
    for (const mv of targets) {
      for (const v of extractOsvFixesFromVulnLite(mv, eco, pkgLower)) fixed.add(v);
    }
  }

  // 2. NVD CVE API v2 fallback when OSV has 0 qualifying fixes
  if (!hasUpgrade() && /^CVE-\d{4}-\d+$/.test(upper)) {
    const nvdJson = await fetchJsonSafe(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(upper)}`, {
      fetchImpl,
      requestCache
    });
    const nvdVuln =
      (nvdJson?.vulnerabilities || []).find((v) => String(v?.cve?.id || '').toUpperCase() === upper)?.cve ||
      nvdJson?.vulnerabilities?.[0]?.cve ||
      null;
    if (nvdVuln) {
      advisoryUrl = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(upper)}`;
      for (const cfg of nvdVuln.configurations || []) {
        for (const node of cfg?.nodes || []) {
          for (const m of node?.cpeMatch || node?.cpe_match || []) {
            const endEx = m?.versionEndExcluding || m?.version_end_excluding;
            if (m?.vulnerable !== false && isPlausibleVerLite(endEx)) fixed.add(String(endEx).trim());
          }
        }
      }
    }
  }

  // 3. GitHub Security Advisories (GHSA) fallback when OSV + NVD have 0 qualifying fixes
  if (!hasUpgrade() && (/^CVE-\d{4}-\d+$/.test(upper) || /^GHSA-[A-Z0-9-]+$/.test(upper))) {
    const ghUrl = upper.startsWith('GHSA-')
      ? `https://api.github.com/advisories/${encodeURIComponent(upper)}`
      : `https://api.github.com/advisories?cve_id=${encodeURIComponent(upper)}`;
    const ghJson = await fetchJsonSafe(ghUrl, { fetchImpl, requestCache });
    const list = Array.isArray(ghJson) ? ghJson : ghJson?.advisories || (ghJson && typeof ghJson === 'object' ? [ghJson] : []);
    for (const adv of list) {
      if (adv?.html_url) advisoryUrl = adv.html_url;
      const vulns = Array.isArray(adv?.vulnerabilities) ? adv.vulnerabilities : adv?.vulnerabilities?.nodes || [];
      for (const v of vulns) {
        const fpv = v?.first_patched_version ?? v?.firstPatchedVersion;
        const fpvStr = typeof fpv === 'object' ? fpv?.identifier || fpv?.version : fpv;
        if (isPlausibleVerLite(fpvStr)) fixed.add(String(fpvStr).trim());
        for (const m of String(v?.patched_versions || v?.patchedVersions || '').matchAll(/(?:>=?|==)\s*v?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/g)) {
          if (isPlausibleVerLite(m[1])) fixed.add(m[1].trim());
        }
      }
    }
  }

  return {
    fixedVersions: [...fixed].sort(compareVersions),
    advisoryUrl
  };
}

async function queryPublicRegistryVersionsLite(ecosystem, packageKey, { fetchImpl = globalThis.fetch, requestCache = null } = {}) {
  const eco = String(ecosystem || '').toLowerCase();
  let publicBase = null;
  if (eco === 'java-maven' || eco === 'java-gradle') publicBase = 'https://repo1.maven.org/maven2';
  else if (eco === 'node-npm') publicBase = 'https://registry.npmjs.org';
  else if (eco === 'python-pip') publicBase = 'https://pypi.org';
  if (!publicBase || !packageKey || typeof fetchImpl !== 'function') return [];
  const res = await queryOneInternalRegistry(publicBase, eco, packageKey, { fetchImpl, timeoutMs: 6000, requestCache });
  if (res.versions?.length > 0) return res.versions;
  // Maven Central Solr Search API fallback when maven-metadata.xml is unavailable
  if ((eco === 'java-maven' || eco === 'java-gradle') && packageKey.includes(':')) {
    const [g, a] = packageKey.split(':');
    const solr = await fetchJsonSafe(
      `https://search.maven.org/solrsearch/select?q=${encodeURIComponent(`g:"${g}" AND a:"${a}"`)}&core=gav&rows=100&wt=json`,
      { fetchImpl, timeoutMs: 6000, requestCache }
    );
    const docs = Array.isArray(solr?.response?.docs) ? solr.response.docs : [];
    return [...new Set(docs.map((d) => d?.v || d?.latestVersion).filter(isPlausibleVerLite))].sort(compareVersions);
  }
  return [];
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
  concurrency = 6,
  enforceCooldown = true,
  cooldownHours = DEFAULT_COOLDOWN_HOURS,
  enforceEol = true,
  referenceDate = null,
  fetchImpl = globalThis.fetch
} = {}) {
  const allInternalNexusUrls = collectInternalNexusUrls({ repoDir, nexusUrl, nexusUrls });
  const managedLower = new Map(
    Object.entries(managedVersionMap || {}).map(([k, v]) => [String(k).toLowerCase(), String(v)])
  );
  const requestCache = createRequestCache();
  const cacheDir = repoDir ? path.join(path.resolve(repoDir), '.foss-remediator') : null;
  const nowMs = referenceDate ? Date.parse(String(referenceDate)) || Date.now() : Date.now();

  const dedup = new Map();
  for (const r of rows) {
    const key = `${String(r.cveId).toUpperCase()}::${String(r.packageKey).toLowerCase()}`;
    if (!dedup.has(key)) dedup.set(key, { ...r });
    else {
      const prev = dedup.get(key);
      prev.internalFixedVersions = [...new Set([...(prev.internalFixedVersions || []), ...(r.internalFixedVersions || [])])];
    }
  }

  const triageSingleItem = async (item) => {
    let installed = item.installedVersion;
    if (!isConcreteVersion(installed)) {
      const backfilled = managedLower.get(String(item.packageKey).toLowerCase());
      if (isConcreteVersion(backfilled)) installed = backfilled;
    }

    const internalCandidates = [...(item.internalFixedVersions || [])].filter(isConcreteVersion).sort(compareVersions);
    const iqMinInfo = computeMinFixVersionsLite(internalCandidates, installed);
    const iqMinFixVersion = item.iqMinFixVersion || iqMinInfo.minFixVersion || null;
    const iqMinSameMajorFixVersion = item.iqMinSameMajorFixVersion || iqMinInfo.minSameMajorFixVersion || null;
    const perReg =
      !offline && allInternalNexusUrls.length > 0
        ? await Promise.all(
            allInternalNexusUrls.map((u) => queryOneInternalRegistry(u, ecosystem, item.packageKey, { fetchImpl, requestCache }))
          )
        : [];

    const reachableRegs = perReg.filter((r) => r.reachable);
    const unreachableRegs = perReg.filter((r) => !r.reachable);
    const anyPackageQuarantined = reachableRegs.some((r) => r.quarantined);
    const versionTimestamps = {};
    for (const r of reachableRegs) Object.assign(versionTimestamps, r.versionTimestamps || {});
    const rawNexusVersions = anyPackageQuarantined
      ? []
      : [...new Set(reachableRegs.flatMap((r) => r.versions))].sort(compareVersions);

    // Filter out versions violating 72h supply-chain cooldown (auto-bypassed for CISA KEV) or < 90d OSS EOL!
    const cooldownBlocked = [];
    const rejectedImminentEol = [];
    const mergedNexusVersions = [];
    for (const ver of rawNexusVersions) {
      if (enforceCooldown && !item.kev && versionTimestamps[ver]) {
        const cd = isWithinReleaseCooldown(versionTimestamps[ver], cooldownHours, nowMs);
        if (cd.withinCooldown) {
          cooldownBlocked.push({ version: ver, ageHours: cd.ageHours, minHours: cooldownHours });
          continue;
        }
      }
      if (enforceEol && compareVersions(ver, installed) > 0) {
        const eol = await checkEolHorizonLite(item.packageKey, ver, {
          minEolDays: MIN_EOL_DAYS,
          offline,
          cacheDir,
          fetchImpl,
          nowMs,
          requestCache
        });
        if (eol.checked && !eol.safe) {
          rejectedImminentEol.push({ version: ver, product: eol.product, eolDate: eol.eolDate, remainingDays: eol.remainingDays });
          continue;
        }
      }
      mergedNexusVersions.push(ver);
    }

    const allConfirmedNotFound =
      allInternalNexusUrls.length > 0 &&
      unreachableRegs.length === 0 &&
      perReg.every((r) => r.notFound);

    const internalLatestVersion = mergedNexusVersions.length > 0 ? mergedNexusVersions[mergedNexusVersions.length - 1] : null;
    const internalSameMajorPool = mergedNexusVersions.filter((v) => isSameMajor(installed, v));
    const internalHigherMajorPool = mergedNexusVersions.filter((v) => isConcreteVersion(v) && compareVersions(v, installed) > 0 && !isSameMajor(installed, v));
    const internalLatestMinorVersion = internalSameMajorPool.length > 0 ? internalSameMajorPool[internalSameMajorPool.length - 1] : null;
    const internalLatestMajorVersion = internalHigherMajorPool.length > 0 ? internalHigherMajorPool[internalHigherMajorPool.length - 1] : null;
    const internalLatestMeetsAdvisoryMin = Boolean(
      iqMinFixVersion && internalLatestVersion && compareVersions(internalLatestVersion, iqMinFixVersion) >= 0
    );

    // Principle #2 Strict Internal-First Gate:
    // ONLY query external reliable sources (OSV.dev) when latest internal versions CANNOT meet
    // the minimum requirement from the Sonatype IQ advisory report (or no IQ min fix was provided)!
    let osvInfo = { fixedVersions: [], advisoryUrl: null };
    let externalLookupTriggered = false;
    const canSatisfyInternallyWithoutExternal =
      internalLatestMeetsAdvisoryMin ||
      (Boolean(iqMinFixVersion) && (allInternalNexusUrls.length === 0 || (mergedNexusVersions.length === 0 && !allConfirmedNotFound && cooldownBlocked.length === 0 && rejectedImminentEol.length === 0)));
    if (!offline && !canSatisfyInternallyWithoutExternal) {
      let directHit = null;
      if (iqMinFixVersion && allInternalNexusUrls.length > 0) {
        directHit = await probeExactVersionInAllInternalRegistries(
          allInternalNexusUrls,
          ecosystem,
          item.packageKey,
          iqMinFixVersion,
          { fetchImpl, requestCache }
        );
      }
      if (!directHit?.foundInInternal && (!iqMinFixVersion || directHit?.confirmedAbsentInAllInternal || directHit?.quarantinedInInternal)) {
        externalLookupTriggered = true;
        osvInfo = await queryOsvFixedVersions(item.cveId, ecosystem, item.packageKey, {
          installedVersion: installed,
          fetchImpl,
          requestCache
        });
      }
    }

    let eligibleInternal = [];
    if (reachableRegs.length > 0 && mergedNexusVersions.length > 0) {
      const advFloor = computeMinFixVersionsLite([...internalCandidates, ...osvInfo.fixedVersions], installed).minFixVersion;
      const floor = iqMinFixVersion || advFloor || null;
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
    let externalLatestMinorVersion = null;
    let externalLatestMajorVersion = null;
    let externalMinorPackageUrl = null;
    let externalMajorPackageUrl = null;
    let externalTierCategory = 'NONE';
    let externalFixRecordOnly = false;
    let internalNexusExhaustion = null;
    let rationale = '';
    const triageReasoning = [];

    if (internalMinor.length > 0) {
      selectedVersion = internalMinor[internalMinor.length - 1];
      track = 'MINOR_OR_PATCH_UPGRADE';
      tier = 'TIER_1';
      rationale = `Same-major internal minor/patch fix available (${installed} -> ${selectedVersion}; IQ min fix: ${iqMinFixVersion || selectedVersion}; EOL >= ${MIN_EOL_DAYS}d & cooldown verified).`;
    } else if (internalMajor.length > 0) {
      selectedVersion = internalMajor[0];
      track = 'MAJOR_UPGRADE_DEEP_DIVE';
      tier = 'TIER_2';
      rationale = `Only major-version internal fix available (${installed} -> ${selectedVersion}; IQ min fix: ${iqMinFixVersion || selectedVersion}); requires Track D impact analysis (GR-007) + P1-P12 LLM tests.`;
    } else {
      if (iqMinFixVersion) {
        const iqMinEolOk =
          !enforceEol ||
          (
            await checkEolHorizonLite(item.packageKey, iqMinFixVersion, {
              minEolDays: MIN_EOL_DAYS,
              offline,
              cacheDir,
              fetchImpl,
              nowMs,
              requestCache
            })
          ).safe;
        if (iqMinEolOk) {
          if (!offline && allInternalNexusUrls.length > 0) {
            internalNexusExhaustion = await probeExactVersionInAllInternalRegistries(
              allInternalNexusUrls,
              ecosystem,
              item.packageKey,
              iqMinFixVersion,
              { fetchImpl, requestCache }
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
              rationale = `Preserved internal Sonatype IQ minimum fix ${item.packageKey}@${selectedVersion} (not quarantined and not confirmed absent across all internal Nexus servers).`;
            }
          } else {
            selectedVersion = iqMinFixVersion;
            const sameMaj = isSameMajor(installed, selectedVersion);
            track = sameMaj ? 'MINOR_OR_PATCH_UPGRADE' : 'MAJOR_UPGRADE_DEEP_DIVE';
            tier = sameMaj ? 'TIER_1' : 'TIER_2';
            rationale = `Preserved internal Sonatype IQ minimum fix ${item.packageKey}@${selectedVersion} (offline/no internal Nexus configured).`;
          }
        }
      }

      if (!selectedVersion) {
        const osvUpgrades = computeMinFixVersionsLite(osvInfo.fixedVersions || [], installed).sortedCandidates.filter(
          (v) => !isPlausibleVerLite(installed) || compareVersions(v, installed) > 0
        );
        const osvFloor = osvUpgrades[0] || null;
        // Never allow an older OSV floor to downgrade a stricter Sonatype IQ advisory minimum requirement!
        const confirmedUpstreamFloor =
          iqMinFixVersion && osvFloor
            ? compareVersions(iqMinFixVersion, osvFloor) >= 0
              ? iqMinFixVersion
              : osvFloor
            : iqMinFixVersion || osvFloor || null;
        if (confirmedUpstreamFloor) {
          if (!offline && allInternalNexusUrls.length > 0 && (!internalNexusExhaustion || confirmedUpstreamFloor !== iqMinFixVersion)) {
            internalNexusExhaustion = await probeExactVersionInAllInternalRegistries(
              allInternalNexusUrls,
              ecosystem,
              item.packageKey,
              confirmedUpstreamFloor,
              { fetchImpl, requestCache }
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
            const pubVersions = !offline
              ? await queryPublicRegistryVersionsLite(ecosystem, item.packageKey, { fetchImpl, requestCache })
              : [];
            const extAll = [...new Set([...osvUpgrades, ...pubVersions, confirmedUpstreamFloor].filter(isPlausibleVerLite))]
              .filter((v) => compareVersions(v, confirmedUpstreamFloor) >= 0 && (!isPlausibleVerLite(installed) || compareVersions(v, installed) > 0))
              .sort(compareVersions);
            const extSameMaj = extAll.filter((v) => isSameMajor(installed, v));
            const extHighMaj = extAll.filter((v) => !isSameMajor(installed, v));
            externalLatestMinorVersion = extSameMaj.length > 0 ? extSameMaj[extSameMaj.length - 1] : null;
            externalLatestMajorVersion = extHighMaj.length > 0 ? extHighMaj[extHighMaj.length - 1] : null;
            externalMinorPackageUrl = externalLatestMinorVersion ? buildExternalPackageUrl(ecosystem, item.packageKey, externalLatestMinorVersion) : null;
            externalMajorPackageUrl = externalLatestMajorVersion ? buildExternalPackageUrl(ecosystem, item.packageKey, externalLatestMajorVersion) : null;
            externalFixVersion = externalLatestMinorVersion || externalLatestMajorVersion || confirmedUpstreamFloor;
            externalFixUrl = externalMinorPackageUrl || externalMajorPackageUrl || buildExternalPackageUrl(ecosystem, item.packageKey, externalFixVersion) || osvInfo.advisoryUrl;
            externalTierCategory = externalLatestMinorVersion
              ? 'EXTERNAL_QUICK_WIN'
              : externalLatestMajorVersion
                ? 'EXTERNAL_TRACK_D_MAJOR'
                : 'EXTERNAL_TRACK_E_NOFIX_EOL';
            externalFixRecordOnly = true;
            const exhaustNote =
              internalNexusExhaustion?.unreachableRegistries?.length > 0
                ? ` WARNING: ${internalNexusExhaustion.unreachableRegistries.length}/${internalNexusExhaustion.totalConfiguredRegistries} internal Nexus server(s) unreachable — cannot confirm absence across all internal registries.`
                : internalNexusExhaustion?.confirmedAbsentInAllInternal
                  ? ` Confirmed absent across all ${internalNexusExhaustion.totalConfiguredRegistries} configured internal Nexus server(s).`
                  : '';
            rationale = `No internal EOL-safe minimum fix version available. Recorded external upstream fix minor=${externalLatestMinorVersion || 'none'}, major=${externalLatestMajorVersion || 'none'} (RECORD-ONLY — DO NOT APPLY to manifests/code; request internal Nexus mirror/unblock).${exhaustNote}`;
          }
        } else {
          externalTierCategory = 'EXTERNAL_TRACK_E_NOFIX_EOL';
          rationale = 'No internal or confirmed upstream fix version available (unpatched/EOL). Route to Track E Remove/Replace proposal (GR-008).';
        }
      }
    }

    triageReasoning.push(
      {
        stage: 'INTERNAL_NEXUS_EVAL',
        decision: selectedVersion ? `INTERNAL_${tier}` : 'INTERNAL_BELOW_ADVISORY_MIN',
        detail: `installed=${installed || 'unknown'}, iqMinFix=${iqMinFixVersion || 'none'}, internalLatestMinor=${internalLatestMinorVersion || 'none'}, internalLatestMajor=${internalLatestMajorVersion || 'none'}.`
      },
      {
        stage: 'EXTERNAL_GATE',
        decision: externalFixRecordOnly ? externalTierCategory : 'SKIPPED_INTERNAL_SUFFICIENT',
        detail: rationale
      }
    );

    return {
      cveId: item.cveId,
      packageKey: item.packageKey,
      ecosystem,
      installedVersion: installed || 'unknown',
      iqMinFixVersion,
      iqMinSameMajorFixVersion,
      iqAdvisory: item.iqAdvisory || null,
      internalLatestVersion,
      internalLatestMinorVersion: internalLatestMinorVersion || (selectedVersion && isSameMajor(installed, selectedVersion) ? selectedVersion : null),
      internalLatestMajorVersion: internalLatestMajorVersion || (selectedVersion && !isSameMajor(installed, selectedVersion) ? selectedVersion : null),
      internalMeetsAdvisoryMin: Boolean(selectedVersion || internalLatestMeetsAdvisoryMin),
      externalLookupTriggered,
      severity: item.severity || 'HIGH',
      kev: Boolean(item.kev),
      ssvc: classifySsvcLite({ kev: item.kev, severity: item.severity, reachable: true }),
      track,
      tier,
      selectedVersion,
      externalFixVersion,
      externalFixUrl,
      externalLatestMinorVersion,
      externalLatestMajorVersion,
      externalMinorPackageUrl,
      externalMajorPackageUrl,
      externalTierCategory,
      externalFixRecordOnly,
      triageReasoning,
      internalNexusExhaustion,
      rejectedImminentEol,
      cooldownBlocked,
      iqReportUrl: item.iqReportUrl || null,
      eolRuleDays: MIN_EOL_DAYS,
      rationale
    };
  };

  const results = await mapWithConcurrency([...dedup.values()], concurrency, triageSingleItem);

  return {
    mode: 'LITE_TRIAGE',
    ecosystem,
    offline: Boolean(offline),
    concurrency: Math.max(1, Number(concurrency) || 6),
    configuredInternalNexusUrls: allInternalNexusUrls,
    totalFindings: results.length,
    summary: {
      tier1QuickWins: results.filter((r) => r.tier === 'TIER_1').length,
      tier2Major: results.filter((r) => r.tier === 'TIER_2').length,
      tier3NoFixOrExternalRecordOnly: results.filter((r) => r.tier === 'TIER_3').length,
      externalRecordOnlyCount: results.filter((r) => r.externalFixRecordOnly).length,
      rejectedImminentEolCount: results.reduce((s, r) => s + (r.rejectedImminentEol?.length || 0), 0),
      cooldownBlockedCount: results.reduce((s, r) => s + (r.cooldownBlocked?.length || 0), 0)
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
    if (absIn.endsWith('.json') || absIn.endsWith('.sarif')) {
      rows = extractScaRowsFromJson(JSON.parse(raw));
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
    offline: Boolean(flags.offline),
    concurrency: flags.concurrency ? Number(flags.concurrency) : 6,
    enforceCooldown: !flags['no-cooldown'],
    enforceEol: !flags['no-eol']
  });
  const json = JSON.stringify(out, null, 2);
  if (flags.out) {
    fs.mkdirSync(path.dirname(path.resolve(flags.out)), { recursive: true });
    fs.writeFileSync(path.resolve(flags.out), json + '\n', 'utf8');
  }
  process.stdout.write(json + '\n');
}
