import { TRACKS } from './state-machine.mjs';

const QUARANTINE_PATTERNS = [
  { id: 'sonatype-quarantine', vendor: 'sonatype-nexus-firewall', re: /quarantin(?:e|ed)\b/i },
  { id: 'nexus-firewall', vendor: 'sonatype-nexus-firewall', re: /(?:sonatype|nexus)\s+(?:repository\s+)?firewall/i },
  { id: 'iq-policy-block', vendor: 'sonatype-nexus-firewall', re: /blocked\s+by\s+(?:sonatype|nexus|iq|repository)\s+policy/i },
  { id: 'jfrog-xray', vendor: 'jfrog-xray', re: /(?:blocked|forbidden)\s+by\s+(?:jfrog\s+)?xray/i },
  {
    id: 'repo-403-artifact',
    vendor: 'corporate-repo-403',
    re: /(?:403\s+forbidden|return\s+code\s+is:\s*403|E403|HTTP\s+error\s+403|NU1301[\s\S]{0,120}403)[\s\S]{0,200}(?:artifact|dependency|collect\s+dependencies|package|registry|nexus|artifactory|tarball|wheel|\.jar|\.tgz|\.whl)/i
  }
];

const QUARANTINE_CONTEXT_LINE_RE =
  /(?:403\b|E403\b|forbidden|quarantin(?:e|ed)|(?:sonatype|nexus)\s+(?:repository\s+)?firewall|blocked\s+by\s+(?:sonatype|nexus|iq|jfrog|repository)|NU1301|Could\s+not\s+transfer\s+artifact|Failed\s+to\s+collect\s+dependencies|npm\s+ERR!\s+403)/i;

function extractQuarantinedArtifacts(text) {
  const artifacts = new Set();
  const lines = String(text || '').split(/\r?\n/);

  // Scope coordinate scraping strictly to +/-3 lines around 403/quarantine lines so healthy
  // artifacts mentioned elsewhere in a 32KB build log NEVER poison SharedQuarantineRegistry!
  const activeIndexes = new Set();
  for (let i = 0; i < lines.length; i++) {
    if (QUARANTINE_CONTEXT_LINE_RE.test(lines[i])) {
      for (let j = Math.max(0, i - 3); j <= Math.min(lines.length - 1, i + 3); j++) {
        activeIndexes.add(j);
      }
    }
  }
  const scopedText =
    activeIndexes.size > 0
      ? Array.from(activeIndexes)
          .sort((a, b) => a - b)
          .map((idx) => lines[idx])
          .join('\n')
      : String(text || '');

  // Maven coordinates: group:artifact:jar:version or group:artifact:version
  for (const m of scopedText.matchAll(/\b([a-z0-9_.-]+:[a-z0-9_.-]+)(?::(?:jar|pom|war))?:([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9.]+)?)\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  // npm scoped/unscoped pkg@ver or /-/pkg-1.2.3.tgz
  for (const m of scopedText.matchAll(/\b((?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+)@([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?)\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  for (const m of scopedText.matchAll(/\/-\/([a-z0-9_.-]+)-([0-9]+\.[0-9]+\.[0-9]+)\.tgz\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  // Python wheel / pip requirement pkg==ver or pkg-ver.whl
  for (const m of scopedText.matchAll(/\b([a-zA-Z0-9_.-]+)==([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b/g)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  for (const m of scopedText.matchAll(/\/([a-zA-Z0-9_.-]+)-([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:-[a-z0-9_.-]+)?\.(?:whl|tar\.gz|jar)\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }

  return Array.from(artifacts).slice(0, 15);
}

/**
 * Deterministically inspects build/install logs or error messages for internal Nexus Firewall /
 * Artifactory Xray / corporate repository quarantine blocks (HTTP 403 / Policy Quarantine).
 */
export function detectNexusQuarantine({ output = '', errorMessage = '', ecosystem = null } = {}) {
  const tailOut = String(output || '').slice(-32768);
  const tailErr = String(errorMessage || '').slice(-8192);
  const combined = [tailErr, tailOut].filter(Boolean).join('\n');
  const matchedSignatures = [];
  let vendor = null;

  for (const rule of QUARANTINE_PATTERNS) {
    if (rule.re.test(combined)) {
      matchedSignatures.push(rule.id);
      if (!vendor) vendor = rule.vendor;
    }
  }

  const quarantined = matchedSignatures.length > 0;
  const quarantinedArtifacts = quarantined ? extractQuarantinedArtifacts(combined) : [];
  const excerptLines = combined
    .split(/\r?\n/)
    .filter((l) => /403|quarantin|firewall|xray|policy|forbidden|could not/i.test(l))
    .slice(0, 6);

  return {
    quarantined,
    vendor,
    ecosystem,
    matchedSignatures,
    quarantinedArtifacts,
    rawExcerpt: excerptLines.join('\n') || combined.slice(0, 400)
  };
}

/**
 * Real-time early-abort output matcher for Maven/Gradle/npm/pip subprocesses:
 * triggers immediate `<2s` subprocess termination when Nexus Firewall 403 quarantine,
 * 401 auth failure, or non-resolvable parent POM hits stdout/stderr, preventing 10–30m hangs.
 */
export const FAST_FAIL_BUILD_ABORT_RE =
  /(?:(?:Could\s+not\s+transfer\s+artifact|Failed\s+to\s+collect\s+dependencies|Failed\s+to\s+read\s+artifact\s+descriptor|Could\s+not\s+resolve\s+dependencies|status\s+code:\s*403[^\n]*(?:Forbidden|quarantin|nexus|repository|artifact|transfer)|return\s+code\s+is:\s*403|npm\s+ERR!\s+(?:code\s+)?E?403\b|ERROR:\s+HTTP\s+error\s+403\s+while\s+getting|NU1301[^\n]*403|E403\b)|quarantin(?:e|ed)\s+by\s+(?:sonatype|nexus|firewall|iq|xray)|blocked\s+by\s+(?:sonatype|nexus|iq|jfrog|repository)\s+(?:firewall|policy|xray)|return\s+code\s+is:\s*401|Non-resolvable\s+parent\s+POM)/i;

/**
 * Portfolio-Wide Shared Quarantine & Negative Artifact Registry:
 * - Pre-populated at `t = 0` via 1 single REST call (`GET /api/v2/reports/components/quarantined`)
 * - Updated live the millisecond ANY worker sees a Nexus `403` quarantine during build/resolve
 * - Consulted before manifest edits & Stage 0B/0C recovery so sibling apps skip quarantined GAVs in 0ms!
 */
export class SharedQuarantineRegistry {
  constructor({ ttlMs = 6 * 60 * 60 * 1000, nowFn = () => Date.now() } = {}) {
    this.ttlMs = Math.max(60_000, Number(ttlMs) || 6 * 60 * 60 * 1000);
    this.nowFn = nowFn;
    this.entries = new Map(); // `${pkgLower}@${ver}` -> { packageKey, version, ecosystem, source, reason, recordedAt }
    this.versionsByPkg = new Map(); // pkgLower -> Set<version>
    this.verdictsByKey = new Map(); // `${eco}::${pkgLower}@${ver}` -> { status: 'WORKS'|'QUARANTINED_403'|'BUILD_FAILED', detail, at }
  }

  recordQuarantined(packageKey, version, { ecosystem = null, source = 'build-403', reason = 'Nexus 403 Quarantine' } = {}) {
    const pkg = String(packageKey || '').trim();
    const ver = String(version || '').trim();
    if (!pkg || !ver) return false;
    const pkgLower = pkg.toLowerCase();
    const key = `${pkgLower}@${ver}`;
    const isNew = !this.entries.has(key);
    this.entries.set(key, {
      packageKey: pkg,
      version: ver,
      ecosystem: ecosystem || null,
      source,
      reason: String(reason || '').slice(0, 220),
      recordedAt: this.nowFn()
    });
    if (!this.versionsByPkg.has(pkgLower)) this.versionsByPkg.set(pkgLower, new Set());
    this.versionsByPkg.get(pkgLower).add(ver);
    this.recordVerdict(pkg, ver, { ecosystem, status: 'QUARANTINED_403', detail: reason });
    return isNew;
  }

  recordFromBuildLog({ output = '', errorMessage = '', ecosystem = null, patchedPackages = [] } = {}) {
    const q = detectNexusQuarantine({ output, errorMessage, ecosystem });
    if (!q.quarantined) return { recorded: 0, artifacts: [] };
    const recordedList = [];
    for (const art of q.quarantinedArtifacts || []) {
      const atIdx = art.lastIndexOf('@');
      if (atIdx > 0) {
        const pkg = art.slice(0, atIdx);
        const ver = art.slice(atIdx + 1);
        if (this.recordQuarantined(pkg, ver, { ecosystem, source: q.vendor || 'build-403', reason: q.rawExcerpt })) {
          recordedList.push(art);
        }
      }
    }
    // If 403 log didn't echo full GAV coordinates but only 1 package was patched in this attempt, record it conservatively
    if (q.quarantinedArtifacts.length === 0 && patchedPackages.length === 1 && patchedPackages[0]?.packageKey && patchedPackages[0]?.targetVersion) {
      const p = patchedPackages[0];
      if (this.recordQuarantined(p.packageKey, p.targetVersion, { ecosystem, source: q.vendor || 'build-403', reason: q.rawExcerpt })) {
        recordedList.push(`${p.packageKey}@${p.targetVersion}`);
      }
    }
    return { recorded: recordedList.length, artifacts: recordedList, quarantine: q };
  }

  /**
   * Hydrates registry in 0ms from Sonatype IQ Server `GET /api/v2/reports/components/quarantined` JSON payload.
   */
  hydrateFromIqQuarantineReport(reportJson) {
    let added = 0;
    const addEntry = (item, fallbackFormat = '') => {
      const comp = item?.component || item || {};
      const format = String(comp?.componentIdentifier?.format || fallbackFormat || '').toLowerCase();
      const eco = format.includes('maven') ? 'java-maven' : format.includes('npm') ? 'node-npm' : format.includes('pypi') ? 'python-pip' : null;
      const coords = comp?.componentIdentifier?.coordinates || {};
      const pkgKey =
        coords.groupId && coords.artifactId
          ? `${coords.groupId}:${coords.artifactId}`
          : coords.packageId || coords.name || null;
      const ver = coords.version || null;
      if (!pkgKey || !ver) return;
      const reason =
        item?.reason ||
        item?.policyViolations?.[0]?.policyName ||
        item?.policyViolations?.[0]?.constraintViolations?.[0]?.reasons?.[0]?.reason ||
        'Quarantined in Sonatype Nexus Firewall';
      if (this.recordQuarantined(pkgKey, ver, { ecosystem: eco, source: 'iq-quarantine-api', reason })) {
        added += 1;
      }
    };

    const repos = Array.isArray(reportJson?.componentsInQuarantine) ? reportJson.componentsInQuarantine : [];
    for (const repoBlock of repos) {
      const format = String(repoBlock?.repository?.format || '').toLowerCase();
      for (const item of repoBlock?.components || []) {
        addEntry(item, format);
      }
    }
    const flatResults = Array.isArray(reportJson?.results) ? reportJson.results : [];
    for (const item of flatResults) {
      addEntry(item);
    }
    return { added, totalQuarantined: this.entries.size };
  }

  isQuarantined(packageKey, version) {
    if (!packageKey || !version) return false;
    const key = `${String(packageKey).trim().toLowerCase()}@${String(version).trim()}`;
    const rec = this.entries.get(key);
    if (!rec) return false;
    if (this.nowFn() - rec.recordedAt > this.ttlMs) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  getQuarantinedVersions(packageKey) {
    if (!packageKey) return [];
    const set = this.versionsByPkg.get(String(packageKey).trim().toLowerCase());
    if (!set) return [];
    return Array.from(set).filter((v) => this.isQuarantined(packageKey, v));
  }

  recordVerdict(packageKey, version, { ecosystem = null, status = 'WORKS', detail = null } = {}) {
    if (!packageKey || !version) return;
    const key = `${String(ecosystem || '').toLowerCase()}::${String(packageKey).trim().toLowerCase()}@${String(version).trim()}`;
    this.verdictsByKey.set(key, { status, detail: detail ? String(detail).slice(0, 180) : null, at: this.nowFn() });
  }

  getVerdict(packageKey, version, { ecosystem = null } = {}) {
    if (!packageKey || !version) return null;
    const pkgLower = String(packageKey).trim().toLowerCase();
    const ver = String(version).trim();
    return (
      this.verdictsByKey.get(`${String(ecosystem || '').toLowerCase()}::${pkgLower}@${ver}`) ||
      this.verdictsByKey.get(`::${pkgLower}@${ver}`) ||
      null
    );
  }

  getSummary() {
    return {
      totalQuarantinedArtifacts: this.entries.size,
      totalCandidateVerdicts: this.verdictsByKey.size,
      quarantinedPackages: this.versionsByPkg.size
    };
  }
}

/**
 * Determines the safe, banking-compliant recovery protocol when an unmodified baseline build
 * fails because internal Nexus Firewall has already quarantined a vulnerable dependency.
 */
export function buildQuarantineRecoveryPlan({ track, cveId, packageKey, installedVersion, targetVersion, quarantineInfo }) {
  const base = {
    cveId,
    packageKey,
    installedVersion,
    targetVersion: targetVersion || null,
    track,
    vendor: quarantineInfo?.vendor || 'sonatype-nexus-firewall',
    quarantinedArtifacts: quarantineInfo?.quarantinedArtifacts || []
  };

  if (track === TRACKS.DEAD_DEPENDENCY_REMOVAL || track === TRACKS.MINOR_OR_PATCH_UPGRADE) {
    return {
      ...base,
      strategy: 'QUARANTINE_UNBLOCK_QUICK_WIN',
      autoUnblockAllowed: true,
      banner:
        'Baseline build blocked by internal Nexus Firewall quarantine — unblocked via minimal Quick Win while sealing existing tests under GR-002.',
      steps: [
        'Record verified Nexus quarantine evidence in .foss-remediator/state.json and immutable audit-log.jsonl.',
        'Seal existing repository test files before manifest edits (GR-002 still prevents weakening any existing tests).',
        track === TRACKS.DEAD_DEPENDENCY_REMOVAL
          ? `Remove unused quarantined dependency ${packageKey}@${installedVersion} (0 source imports).`
          : `Upgrade quarantined dependency ${packageKey} via non-breaking minor/patch (${installedVersion} -> ${targetVersion}, >= 3m OSS support).`,
        'Execute full post-unblock build, regression test suite, exploit/removal check, and SCA rescan.',
        'Flag in HUMAN_REVIEW_REPORT.md that pre-edit baseline execution was skipped due to Nexus quarantine so reviewers verify post-unblock behavior.'
      ]
    };
  }

  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
    return {
      ...base,
      strategy: 'QUARANTINE_ESCALATE_MAJOR_SCRUTINY',
      autoUnblockAllowed: false,
      banner:
        'Baseline build blocked by Nexus Firewall quarantine on a Major Upgrade (Track D) — static impact analysis & confidence test suite generated; human/team unblock choice required.',
      steps: [
        'Complete static Source Map, COVERAGE_IMPACT_AND_TEST_PROPOSAL.md (GR-007), and 6-dimension confidence test scaffolds (no build required for static analysis).',
        'Unblock Option A (Preferred): Run baseline characterization offline using a warm local cache (mvn -o test / npm test --offline / cached .venv).',
        'Unblock Option B: Request a time-boxed Nexus Firewall staging waiver to execute pre-upgrade baseline characterization before applying the major upgrade.',
        'Unblock Option C: Seal existing tests (GR-002), apply the minimal major upgrade + breaking-API adaptation, verify all confidence tests post-upgrade, and obtain mandatory Senior + QA sign-off noting pre-upgrade baseline quarantine.'
      ]
    };
  }

  if (track === TRACKS.NO_FIX_REMEDIATION_PLAN) {
    return {
      ...base,
      strategy: 'QUARANTINE_ESCALATE_ARCHITECT_DECISION',
      autoUnblockAllowed: false,
      banner:
        'URGENT BUILD BLOCKER: Internal Nexus Firewall quarantined an EOL / No-Fix library (Track E) — paused under GR-008 for expedited Architecture & AppSec approval.',
      steps: [
        'Complete static 5-option REMEDIATION_PLAN_PROPOSAL.md and wire-contract seam test scaffolds.',
        'Escalate as an Urgent Build Blocker in EXECUTIVE_PORTFOLIO_SUMMARY.md and HUMAN_REVIEW_REPORT.md.',
        'Expedite Architecture & AppSec sign-off on Option 1 (Micro-Seam Replacement) — or issue a time-boxed Nexus staging waiver while replacement is executed under GR-008.'
      ]
    };
  }

  return {
    ...base,
    strategy: 'QUARANTINE_OPENVEX_WAIVER',
    autoUnblockAllowed: false,
    banner:
      'Vulnerable symbol is unreachable (Track A OpenVEX), but Nexus Firewall quarantined the artifact — submit OpenVEX v0.2.0 attestation for a Nexus policy waiver or bump to an unquarantined minor version.',
    steps: [
      'Attach generated OpenVEX v0.2.0 not_affected attestation to Nexus IQ / AppSec policy waiver request.',
      'Alternatively, if an unquarantined non-breaking minor version exists, apply Track C bump to restore CI builds immediately.'
    ]
  };
}
