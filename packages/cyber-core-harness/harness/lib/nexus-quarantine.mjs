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

function extractQuarantinedArtifacts(text) {
  const artifacts = new Set();
  const str = String(text || '');

  // Maven coordinates: group:artifact:jar:version or group:artifact:version
  for (const m of str.matchAll(/\b([a-z0-9_.-]+:[a-z0-9_.-]+)(?::(?:jar|pom|war))?:([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9.]+)?)\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  // npm scoped/unscoped pkg@ver or /-/pkg-1.2.3.tgz
  for (const m of str.matchAll(/\b((?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+)@([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?)\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  for (const m of str.matchAll(/\/-\/([a-z0-9_.-]+)-([0-9]+\.[0-9]+\.[0-9]+)\.tgz\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  // Python wheel / pip requirement pkg==ver or pkg-ver.whl
  for (const m of str.matchAll(/\b([a-zA-Z0-9_.-]+)==([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b/g)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }
  for (const m of str.matchAll(/\/([a-zA-Z0-9_.-]+)-([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:-[a-z0-9_.-]+)?\.(?:whl|tar\.gz|jar)\b/gi)) {
    artifacts.add(`${m[1]}@${m[2]}`);
  }

  return Array.from(artifacts).slice(0, 15);
}

/**
 * Deterministically inspects build/install logs or error messages for internal Nexus Firewall /
 * Artifactory Xray / corporate repository quarantine blocks (HTTP 403 / Policy Quarantine).
 */
export function detectNexusQuarantine({ output = '', errorMessage = '', ecosystem = null } = {}) {
  const combined = [errorMessage, output].filter(Boolean).join('\n');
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
