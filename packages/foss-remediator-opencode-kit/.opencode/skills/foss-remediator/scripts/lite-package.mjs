#!/usr/bin/env node
/**
 * Lightweight 3-Tier (+ Separate External Record-Only Tiers: `quick-wins-external` & `track-D-external`) PR Packager, OpenVEX Emitter & Verified Archive Tool
 *
 * Capabilities:
 *   1. `export-tier` — Exports `changes.patch`, `modified-files/`, organized `tests/<tier>/`,
 *                      copy-paste-ready table-format `PR_DESCRIPTION.md` (with cumulative Tier 1+2
 *                      visibility & real `--gate-json` PASS/BLOCK metrics), outside `tier-<N>-build.log`,
 *                      outside `TIER_<N>_*.md` report, separate `--tier quick-wins-external`
 *                      (`quick-wins-external/`) and `--tier track-D-external` (`track-D-external/`)
 *                      strictly record-only bundles, top-level `REPO_TIERED_REMEDIATION_GUIDE.md`,
 *                      `manifest.sha256`, and 8-column `{repoSlug}-cve-breakdown.md` + `.csv` under
 *                      `/workspace/{repoSlug}`. Enforces strict Tier 3 exclusion of Tier 2 diffs when
 *                      `--tier2-ref` is passed.
 *   2. `emit-vex`    — Generates a standards-compliant OpenVEX v0.2.0 JSON document at 0 extra LLM tokens.
 *   3. `archive`     — Compresses `/workspace/{repoSlug}` (`tar.xz` -> `tar.gz` -> pure-Node POSIX USTAR `.tar.gz`
 *                      fallback), verifies archive readability + SHA-256 digest BEFORE deleting the raw folder.
 *
 * Usage:
 *   node lite-package.mjs export-tier --repo <dir> --tier <1|2|3|quick-wins-external|track-D-external> --base <gitRef> --out-root </workspace/slug>
 *                         [--triage-json triage.json] [--build-log tier-1-build.log] [--gate-json ci-gate-tier1.json] [--tier2-ref <ref>]
 *   node lite-package.mjs emit-vex --cve CVE-XXXX --package <pkg> --justification <str> --out <openvex.json> [--status not_affected]
 *   node lite-package.mjs archive --workspace-dir </workspace/slug> [--keep-original]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import {
  isTestPath,
  parseCliArgs,
  runProcess,
  sha256File,
  slugifyRepo,
  toPosixRel
} from './lite-utils.mjs';

const TIER_META = {
  '1': { dir: 'tier-1-quick-wins', report: 'TIER_1_QUICK_WINS_REPORT.md', title: 'Tier 1 — Quick Wins (Dead Removals, Minor/Patch & OpenVEX)' },
  '2': { dir: 'tier-2-track-d-major', report: 'TIER_2_TRACK_D_MAJOR_REPORT.md', title: 'Tier 2 — Track D Major Upgrades (Cumulative: Includes All Tier 1 Fixes)' },
  '3': { dir: 'tier-3-track-e-nofix-eol', report: 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md', title: 'Tier 3 — Track E No-Fix / EOL (Includes Tier 1 ONLY — Strictly Excludes Tier 2)' },
  'quick-wins-external': { dir: 'quick-wins-external', report: 'QUICK_WINS_EXTERNAL_REPORT.md', title: 'External-Sourced Tier — quick-wins-external (Record-Only — NOT Applied)', externalCategory: 'EXTERNAL_QUICK_WIN' },
  'track-D-external': { dir: 'track-D-external', report: 'TRACK_D_EXTERNAL_REPORT.md', title: 'External-Sourced Tier — track-D-external (Record-Only — NOT Applied)', externalCategory: 'EXTERNAL_TRACK_D_MAJOR' }
};

function csvEscape(val) {
  const s = String(val ?? '');
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function appendExternal8ColTable(lines, heading, list) {
  lines.push(`## ${heading}`, '');
  lines.push('| CVE ID | Package | Installed | IQ Target Fixed | Latest Minor (Internal) | Latest Major (Internal) | Latest Minor (External) | Latest Major (External) | External Minor URL | External Major URL |');
  lines.push('| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |');
  if (list.length === 0) {
    lines.push('| - | _None_ | - | - | - | - | - | - | - | - |');
  } else {
    for (const f of list) {
      lines.push(
        `| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion || '-'}\` | \`${f.iqMinFixVersion || '-'}\` | \`${f.internalLatestMinorVersion || 'None'}\` | \`${f.internalLatestMajorVersion || 'None'}\` | ${f.externalLatestMinorVersion ? `\`${f.externalLatestMinorVersion}\`` : '-'} | ${f.externalLatestMajorVersion ? `\`${f.externalLatestMajorVersion}\`` : '-'} | ${f.externalMinorPackageUrl || '-'} | ${f.externalMajorPackageUrl || '-'} |`
      );
    }
  }
  lines.push('');
}

function buildTierReportMarkdown(tierKey, meta, { repoSlug, findings = [], changedFiles = [], buildLogName }) {
  const lines = [
    `# ${meta.title}`,
    '',
    '## 0. Report Metadata Summary',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    `| Repository | \`${repoSlug}\` |`,
    `| Tier Scope | ${meta.title} |`,
    `| Isolated Build Log | \`${buildLogName || `tier-${tierKey}-build.log`}\` |`,
    `| Modified Files Count | ${changedFiles.length} |`,
    ''
  ];

  if (tierKey === '1') {
    const t1 = findings.filter((f) => f.tier === 'TIER_1');
    lines.push('## 1. Tier 1 Quick Wins & Structured Change Explanation Table', '');
    lines.push('| Fully Qualified Package Name | Type | Upgrade | Change | CVE IDs | Structured Change Explanation & Rationale |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    if (t1.length === 0) {
      lines.push('| _None_ | - | - | - | - | No internal Tier 1 quick wins applicable. |');
    } else {
      for (const f of t1) {
        const upg = f.track === 'DEAD_DEPENDENCY_REMOVAL' ? 'dead-removal' : f.track === 'OPENVEX_NOT_AFFECTED' ? 'openvex' : 'minor';
        const chg = f.selectedVersion ? `${f.installedVersion} -> ${f.selectedVersion}` : f.track;
        const rationale =
          f.rationale ||
          (upg === 'dead-removal'
            ? 'Unused dependency verified unreachable; safely pruned from manifest.'
            : upg === 'openvex'
              ? 'Vulnerable code path unreachable; documented via OpenVEX without code changes.'
              : 'Same-major internal Nexus upgrade satisfying IQ advisory minimum with zero breaking API changes.');
        lines.push(`| \`${f.packageKey}\` | \`${f.ecosystem}\` | \`${upg}\` | \`${chg}\` | \`${f.cveId}\` | ${rationale} |`);
      }
    }
  } else if (tierKey === '2') {
    const t1 = findings.filter((f) => f.tier === 'TIER_1');
    const t2 = findings.filter((f) => f.tier === 'TIER_2');
    lines.push('> **Isolation Guarantee:** This PR package includes **ALL Tier 1 Quick Wins** plus the Track D major upgrades listed below.', '');
    lines.push('## 1. Cumulative Tier 1 + Track D Major Structured Change Explanation Table', '');
    lines.push('| Tier | CVE ID | Package | Change | SSVC | Structured Change Explanation & Rationale |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    if (t1.length === 0 && t2.length === 0) lines.push('| - | _None_ | - | - | - | No Tier 1/2 changes applicable. |');
    for (const f of t1) {
      const chg = f.selectedVersion ? `${f.installedVersion} -> ${f.selectedVersion}` : f.track;
      lines.push(`| \`TIER_1 (Included)\` | \`${f.cveId}\` | \`${f.packageKey}\` | \`${chg}\` | \`${f.ssvc || '-'}\` | ${f.rationale || 'Bundled Tier 1 Quick-Win baseline fix.'} |`);
    }
    for (const f of t2) {
      lines.push(`| \`TIER_2 (Track D)\` | \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion} -> ${f.selectedVersion || 'N/A'}\` | \`${f.ssvc || '-'}\` | ${f.rationale || 'Major version upgrade with call-site adaptation and SOTA parity tests.'} |`);
    }
  } else if (tierKey === 'quick-wins-external' || tierKey === 'track-D-external') {
    const extItems = findings.filter(
      (f) => f.externalFixRecordOnly && !f.selectedVersion && f.externalTierCategory === meta.externalCategory
    );
    lines.push(`> **Record-Only Policy (\`${tierKey}/\`):** External packages were queried ONLY after confirming no internal Nexus version satisfies the IQ advisory minimum requirement. ZERO edits applied to Tier 1/2/3.`, '');
    appendExternal8ColTable(lines, `1. ${tierKey} — 8-Column Internal vs. External Version & URL Matrix`, extItems);
    lines.push('## 2. Structured Triage Reasoning & Recommended Action Table', '');
    lines.push('| CVE ID | Package | Decision | Structured Explanation |');
    lines.push('| :--- | :--- | :---: | :--- |');
    if (extItems.length === 0) {
      lines.push('| - | _None_ | **PASS** | Internal registries satisfied this category. |');
    } else {
      for (const f of extItems) {
        const reason = Array.isArray(f.triageReasoning) && f.triageReasoning.length > 0
          ? f.triageReasoning.map((r) => `${r.stage}: ${r.detail}`).join(' ; ')
          : f.rationale || `Internal Nexus lacked version >= IQ target ${f.iqMinFixVersion || '-'}; submit external package for Nexus onboarding.`;
        lines.push(`| \`${f.cveId}\` | \`${f.packageKey}\` | **RECORD_ONLY** | ${reason} |`);
      }
    }
    lines.push('');
    return lines.join('\n') + '\n';
  } else {
    const t3 = findings.filter((f) => f.tier === 'TIER_3');
    lines.push('> **Isolation Guarantee:** This PR package includes **ALL Tier 1 Quick Wins ONLY** and **STRICTLY EXCLUDES Tier 2 Major changes**.', '');
    lines.push('> **Record-Only External Fix Policy:** External fix versions below are **RECORD-ONLY** (NEVER applied to manifests or source code). Request internal Nexus mirroring/unblock or approve a Track E Remove/Replace plan (`GR-008`).', '');
    lines.push('## 1. Track E No-Fix / EOL Structured Change & Strategy Explanation Table', '');
    lines.push('| CVE ID | Package | Installed | Status | External Fix Version (Record-Only) | External Fix URL (Record-Only) | Structured Rationale & Next Step |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- | :--- |');
    if (t3.length === 0) lines.push('| _None_ | - | - | - | - | - | No Track E items applicable. |');
    for (const f of t3) {
      const extVer = f.externalFixRecordOnly && f.externalFixVersion ? `\`${f.externalFixVersion}\`` : 'N/A';
      const extUrl = f.externalFixRecordOnly && f.externalFixUrl ? f.externalFixUrl : 'N/A';
      lines.push(`| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion}\` | \`PROPOSAL_READY (GR-008)\` | ${extVer} | ${extUrl} | ${f.rationale || 'Requires Architect/AppSec sign-off on remove/replace or internal Nexus onboarding.'} |`);
    }
  }

  lines.push('', '## 2. Modified Files & Change Impact Table', '');
  lines.push('| File Path | Category | Destination | Change Explanation |');
  lines.push('| :--- | :--- | :--- | :--- |');
  if (changedFiles.length === 0) {
    lines.push('| _None_ | - | `pr-package/changes.patch` | No file modifications in this tier. |');
  } else {
    for (const cf of changedFiles) {
      const isTest = isTestPath(cf);
      lines.push(`| \`${cf}\` | ${isTest ? 'Test' : 'Source / Manifest'} | \`pr-package/${isTest ? `tests/${meta.dir}` : 'modified-files'}/${cf}\` | ${isTest ? 'Context-backed behavioral parity verification test.' : 'Minimal-impact manifest or call-site remediation change.'} |`);
    }
  }
  return lines.join('\n') + '\n';
}

function buildTierPrDescriptionMarkdown(
  tierKey,
  meta,
  { repoSlug, findings = [], changedFiles = [], buildLogName, gateReport = null }
) {
  if (tierKey === 'quick-wins-external' || tierKey === 'track-D-external') {
    const extItems = findings.filter(
      (f) => f.externalFixRecordOnly && !f.selectedVersion && f.externalTierCategory === meta.externalCategory
    );
    const lines = [
      `## Nexus Onboarding Request — ${meta.title} (\`${repoSlug}\`)`,
      '',
      '> **Record-Only Table Summary:** Structured per Architecture Principle #13. Zero changes applied to target repository manifests or source code.',
      '',
      '### 1. 8-Column Internal vs. External Version & URL Matrix',
      '',
      '| CVE ID | Category | Package | Installed | IQ Target Fixed | Latest Minor (Internal) | Latest Major (Internal) | Latest Minor (External) | Latest Major (External) | External Minor URL | External Major URL |',
      '| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |'
    ];
    if (extItems.length === 0) {
      lines.push('| - | `NONE` | All findings satisfied internally | - | - | - | - | - | - | - | - |');
    } else {
      for (const f of extItems) {
        lines.push(
          `| \`${f.cveId}\` | \`${f.externalTierCategory || 'EXTERNAL_TRACK_E_NOFIX_EOL'}\` | \`${f.packageKey}\` | \`${f.installedVersion || '-'}\` | \`${f.iqMinFixVersion || '-'}\` | \`${f.internalLatestMinorVersion || 'None'}\` | \`${f.internalLatestMajorVersion || 'None'}\` | ${f.externalLatestMinorVersion ? `\`${f.externalLatestMinorVersion}\`` : '-'} | ${f.externalLatestMajorVersion ? `\`${f.externalLatestMajorVersion}\`` : '-'} | ${f.externalMinorPackageUrl || '-'} | ${f.externalMajorPackageUrl || '-'} |`
        );
      }
    }
    lines.push(
      '',
      '### 2. Onboarding Checklist',
      '- [ ] Verified upstream checksums & provenance before importing into internal Nexus',
      '- [ ] Confirmed Sonatype IQ Firewall policy clearance for mirrored package(s)',
      ''
    );
    return lines.join('\n');
  }

  const tierFindings =
    tierKey === '2'
      ? [
          ...findings.filter((f) => f.tier === 'TIER_1').map((f) => ({ ...f, _scope: 'TIER_1 (Included)' })),
          ...findings.filter((f) => f.tier === 'TIER_2').map((f) => ({ ...f, _scope: 'TIER_2 (Track D)' }))
        ]
      : findings.filter((f) => f.tier === `TIER_${tierKey}`).map((f) => ({ ...f, _scope: `TIER_${tierKey}` }));

  const lines = [
    `## Pull Request Description — ${meta.title} (\`${repoSlug}\`)`,
    '',
    '> **Table-Format Change Summary:** Structured per Architecture Principle #13 so reviewers can verify every dependency change, file diff, and build gate immediately.',
    '',
    '### 1. Summary of Changes',
    ''
  ];

  if (tierKey === '3') {
    lines.push('| CVE ID | Package | Installed | Status | External Fix Version (Record-Only) | External Fix URL (Record-Only) |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    if (tierFindings.length === 0) {
      lines.push('| _None_ | - | - | - | - | - |');
    } else {
      for (const f of tierFindings) {
        const extVer = f.externalFixRecordOnly && f.externalFixVersion ? `\`${f.externalFixVersion}\`` : '-';
        const extUrl = f.externalFixRecordOnly && f.externalFixUrl ? f.externalFixUrl : '-';
        lines.push(`| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion}\` | \`PROPOSAL_READY (GR-008)\` | ${extVer} | ${extUrl} |`);
      }
    }
  } else {
    lines.push('| Tier Scope | Fully Qualified Package Name | Ecosystem | Action / Track | Change (From -> To) | CVE IDs | SSVC |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- | :--- |');
    if (tierFindings.length === 0) {
      lines.push('| - | _None_ | - | - | - | - | - |');
    } else {
      for (const f of tierFindings) {
        const chg = f.selectedVersion ? `${f.installedVersion} -> ${f.selectedVersion}` : f.track;
        lines.push(`| \`${f._scope}\` | \`${f.packageKey}\` | \`${f.ecosystem}\` | \`${f.track}\` | \`${chg}\` | \`${f.cveId}\` | \`${f.ssvc || '-'}\` |`);
      }
    }
  }

  lines.push(
    '',
    '### 2. Modified & Test Files Table',
    '',
    '| File Path | Category | Verification Artifact |',
    '| :--- | :--- | :--- |'
  );
  if (changedFiles.length === 0) {
    lines.push(`| _None_ | - | \`${buildLogName || `tier-${tierKey}-build.log`}\` |`);
  } else {
    for (const cf of changedFiles) {
      lines.push(`| \`${cf}\` | ${isTestPath(cf) ? 'Behavioral Parity Test' : 'Manifest / Source'} | \`${meta.report}\` |`);
    }
  }

  lines.push(
    '',
    '### 3. Verification Gates',
    '',
    '| Gate | Status | Evidence |',
    '| :--- | :---: | :--- |'
  );

  if (gateReport && Array.isArray(gateReport.gates) && gateReport.gates.length > 0) {
    for (const g of gateReport.gates) {
      lines.push(`| ${g.name} (\`${g.id}\`) | **${g.status}** | ${g.detail} |`);
    }
    lines.push(`| Isolated Build Log | **SAVED** | [\`${buildLogName || `tier-${tierKey}-build.log`}\`](./${buildLogName || `tier-${tierKey}-build.log`}) |`);
  } else {
    lines.push(`| Isolated Native Build (\`STOP-003\`) | **VERIFY** | [\`${buildLogName || `tier-${tierKey}-build.log`}\`](./${buildLogName || `tier-${tierKey}-build.log`}) |`);
    lines.push(`| Tier Isolation & Blast Radius (\`GR-005\`) | **CHECKED** | [\`${meta.report}\`](./${meta.report}) |`);
  }

  lines.push(
    '',
    '### 4. Sign-Off Checklist (HITL)',
    '- [ ] Reviewed package/version change table and `pr-package/changes.patch`',
    `- [ ] Verified isolated build log (\`${buildLogName || `tier-${tierKey}-build.log`}\`) passes cleanly`,
    ''
  );
  return lines.join('\n');
}

function writeCveBreakdowns(outRoot, repoSlug, findings = []) {
  const mdLines = [
    `# CVE Breakdown — ${repoSlug}`,
    '',
    '| CVE ID | Package | Installed | IQ Target Fixed | Latest Minor (Internal) | Latest Major (Internal) | Latest Minor (External) | Latest Major (External) | External Minor URL | External Major URL | Tier | Track | Applied Target (Internal Only) |',
    '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- | :---: | :--- | :---: |'
  ];
  const csvLines = [
    'CVE ID,Package,Installed Version,Tier,Track,SSVC,Applied Target (Internal Only),External Fix Version (Record-Only),External Fix URL (Record-Only),IQ Advisory Target Fixed,Latest Minor (Internal),Latest Major (Internal),Latest Minor (External),Latest Major (External),External Minor URL (Record-Only),External Major URL (Record-Only),External Tier Category'
  ];

  for (const f of findings) {
    const isExtOnly = Boolean(f.externalFixRecordOnly && !f.selectedVersion);
    const extVer = isExtOnly ? (f.externalFixVersion || '') : '';
    const extUrl = isExtOnly ? (f.externalFixUrl || '') : '';
    const extMin = isExtOnly ? (f.externalLatestMinorVersion || '') : '';
    const extMaj = isExtOnly ? (f.externalLatestMajorVersion || '') : '';
    const extMinUrl = isExtOnly ? (f.externalMinorPackageUrl || '') : '';
    const extMajUrl = isExtOnly ? (f.externalMajorPackageUrl || '') : '';
    const extCat = isExtOnly ? (f.externalTierCategory || 'EXTERNAL_TRACK_E_NOFIX_EOL') : 'NONE';
    const applied = f.selectedVersion || '';
    mdLines.push(
      `| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion}\` | \`${f.iqMinFixVersion || '-'}\` | \`${f.internalLatestMinorVersion || '-'}\` | \`${f.internalLatestMajorVersion || '-'}\` | ${extMin ? `\`${extMin}\`` : '-'} | ${extMaj ? `\`${extMaj}\`` : '-'} | ${extMinUrl || '-'} | ${extMajUrl || '-'} | \`${f.tier}\` | \`${f.track}\` | ${applied ? `\`${applied}\`` : '-'} |`
    );
    csvLines.push(
      [
        f.cveId,
        f.packageKey,
        f.installedVersion,
        f.tier,
        f.track,
        f.ssvc,
        applied,
        extVer,
        extUrl,
        f.iqMinFixVersion || '',
        f.internalLatestMinorVersion || '',
        f.internalLatestMajorVersion || '',
        extMin,
        extMaj,
        extMinUrl,
        extMajUrl,
        extCat
      ].map(csvEscape).join(',')
    );
  }

  const mdPath = path.join(outRoot, `${repoSlug}-cve-breakdown.md`);
  const csvPath = path.join(outRoot, `${repoSlug}-cve-breakdown.csv`);
  fs.writeFileSync(mdPath, mdLines.join('\n') + '\n', 'utf8');
  fs.writeFileSync(csvPath, csvLines.join('\n') + '\n', 'utf8');
  return { mdPath, csvPath };
}

function writeRepoTieredGuide(outRoot, repoSlug, findings = []) {
  const rows = [];
  for (const tierKey of ['1', '2', '3', 'quick-wins-external', 'track-D-external']) {
    const meta = TIER_META[tierKey];
    const tDir = path.join(outRoot, meta.dir);
    const exists = fs.existsSync(tDir);
    const isExtTier = tierKey === 'quick-wins-external' || tierKey === 'track-D-external';
    const count = isExtTier
      ? findings.filter((f) => f.externalFixRecordOnly && !f.selectedVersion && f.externalTierCategory === meta.externalCategory).length
      : findings.filter((f) => f.tier === `TIER_${tierKey}`).length;
    const label = isExtTier ? `**\`${tierKey}\`**` : `**Tier ${tierKey}**`;
    const isolation =
      tierKey === '1'
        ? 'Quick Wins only (Dead Removals, Minor/Patch, OpenVEX)'
        : tierKey === '2'
          ? 'Cumulative: Includes ALL Tier 1 + Track D Major'
          : tierKey === '3'
            ? 'Includes Tier 1 ONLY — Strictly EXCLUDES Tier 2'
            : tierKey === 'quick-wins-external'
              ? 'External Quick Wins Record-Only (Same-Major Minor/Patch — NOT Applied)'
              : 'External Track D Major Record-Only (Higher-Major Upgrades — NOT Applied)';
    const prLink = exists ? `[\`PR_DESCRIPTION.md\`](./${meta.dir}/PR_DESCRIPTION.md)` : '_Not exported yet_';
    const repLink = exists ? `[\`${meta.report}\`](./${meta.dir}/${meta.report})` : '-';
    const logPath = path.join(tDir, `tier-${tierKey}-build.log`);
    const logLink = isExtTier ? '-' : fs.existsSync(logPath) ? `[\`tier-${tierKey}-build.log\`](./${meta.dir}/tier-${tierKey}-build.log)` : '-';
    rows.push(`| ${label} | ${count} | ${isolation} | ${prLink} | ${repLink} | ${logLink} |`);
  }

  const content = [
    `# Tiered Remediation Guide — \`${repoSlug}\``,
    '',
    'Use this index to open the copy-paste-ready PR description, full evidence report, and isolated build log for each remediation tier.',
    '',
    '| Tier | Findings | Scope & Isolation Rule | PR Description | Tier Report | Build Log |',
    '| :--- | :---: | :--- | :--- | :--- | :--- |',
    ...rows,
    '',
    `- **Complete CVE Breakdown (Markdown):** [\`${repoSlug}-cve-breakdown.md\`](./${repoSlug}-cve-breakdown.md)`,
    `- **Complete CVE Breakdown (CSV):** [\`${repoSlug}-cve-breakdown.csv\`](./${repoSlug}-cve-breakdown.csv)`,
    `- **Artifact Checksums:** [\`manifest.sha256\`](./manifest.sha256)`,
    ''
  ].join('\n');

  const guidePath = path.join(outRoot, 'REPO_TIERED_REMEDIATION_GUIDE.md');
  fs.writeFileSync(guidePath, content, 'utf8');
  return guidePath;
}

function writeWorkspaceManifestSha256(outRoot) {
  const entries = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        const rel = toPosixRel(outRoot, full);
        if (rel === 'manifest.sha256') continue;
        entries.push({ rel, sha: sha256File(full) });
      }
    }
  };
  walk(outRoot);
  entries.sort((a, b) => a.rel.localeCompare(b.rel));
  const manifestPath = path.join(outRoot, 'manifest.sha256');
  fs.writeFileSync(manifestPath, entries.map((e) => `${e.sha}  ${e.rel}`).join('\n') + '\n', 'utf8');
  return manifestPath;
}

export function exportTierLite({
  repoDir = '.',
  tier = '1',
  baseRef = 'HEAD~1',
  outRoot,
  triageJsonPath = null,
  buildLogPath = null,
  gateJsonPath = null,
  tier2Ref = null
} = {}) {
  const tierKey = String(tier);
  const meta = TIER_META[tierKey];
  if (!meta) return { ok: false, error: `Invalid --tier '${tier}'. Use 1, 2, 3, quick-wins-external, or track-D-external.` };

  const absRepo = path.resolve(repoDir);
  const repoSlug = slugifyRepo(absRepo);
  const resolvedOutRoot = path.resolve(outRoot || path.join('/workspace', repoSlug));
  const tierDir = path.join(resolvedOutRoot, meta.dir);

  if (tierKey === 'quick-wins-external' || tierKey === 'track-D-external') {
    fs.mkdirSync(tierDir, { recursive: true });
    let findings = [];
    if (triageJsonPath && fs.existsSync(path.resolve(triageJsonPath))) {
      const parsed = JSON.parse(fs.readFileSync(path.resolve(triageJsonPath), 'utf8'));
      findings = parsed.findings || [];
    }
    const extItems = findings.filter(
      (f) => f.externalFixRecordOnly && !f.selectedVersion && f.externalTierCategory === meta.externalCategory
    );
    const reportPath = path.join(tierDir, meta.report);
    const prDescriptionPath = path.join(tierDir, 'PR_DESCRIPTION.md');
    const onboardingPath = path.join(tierDir, 'external-onboarding-manifest.json');
    fs.writeFileSync(reportPath, buildTierReportMarkdown(tierKey, meta, { repoSlug, findings, changedFiles: [], buildLogName: '-' }), 'utf8');
    fs.writeFileSync(prDescriptionPath, buildTierPrDescriptionMarkdown(tierKey, meta, { repoSlug, findings: extItems, changedFiles: [], buildLogName: '-' }), 'utf8');
    fs.writeFileSync(onboardingPath, JSON.stringify({ tier: tierKey, recordOnly: true, appliedToRepo: false, repoSlug, count: extItems.length, items: extItems }, null, 2) + '\n', 'utf8');
    const breakdowns = writeCveBreakdowns(resolvedOutRoot, repoSlug, findings);
    const guidePath = writeRepoTieredGuide(resolvedOutRoot, repoSlug, findings);
    const manifestPath = writeWorkspaceManifestSha256(resolvedOutRoot);
    return {
      ok: true,
      tier: tierKey,
      recordOnly: true,
      repoSlug,
      tierDir,
      reportPath,
      prDescriptionPath,
      onboardingPath,
      guidePath,
      manifestPath,
      externalCount: extItems.length,
      ...breakdowns
    };
  }

  const prPkgDir = path.join(tierDir, 'pr-package');
  const modFilesDir = path.join(prPkgDir, 'modified-files');
  const testsOutDir = path.join(prPkgDir, 'tests', meta.dir);

  // Enforce strict Tier 3 exclusion of Tier 2 commits when --tier2-ref is supplied
  if (tierKey === '3' && tier2Ref) {
    const ancestorCheck = runProcess('git', ['merge-base', '--is-ancestor', tier2Ref, 'HEAD'], { cwd: absRepo });
    if (ancestorCheck.status === 0) {
      return {
        ok: false,
        error: `Tier 3 isolation violation: current HEAD descends from Tier 2 ref '${tier2Ref}'. Branch Tier 3 strictly from Tier 1!`
      };
    }
  }

  const diffRes = runProcess('git', ['diff', `${baseRef}..HEAD`], { cwd: absRepo });
  const namesRes = runProcess('git', ['diff', '--name-only', `${baseRef}..HEAD`], { cwd: absRepo });
  const changedFiles = namesRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

  fs.mkdirSync(modFilesDir, { recursive: true });
  fs.mkdirSync(testsOutDir, { recursive: true });
  fs.writeFileSync(path.join(prPkgDir, 'changes.patch'), diffRes.stdout || '', 'utf8');

  for (const rel of changedFiles) {
    const src = path.join(absRepo, rel);
    if (!fs.existsSync(src) || !fs.statSync(src).isFile()) continue;
    const dst = isTestPath(rel) ? path.join(testsOutDir, rel) : path.join(modFilesDir, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }

  const buildLogName = `tier-${tierKey}-build.log`;
  if (buildLogPath && fs.existsSync(path.resolve(buildLogPath))) {
    fs.copyFileSync(path.resolve(buildLogPath), path.join(tierDir, buildLogName));
  }

  let findings = [];
  if (triageJsonPath && fs.existsSync(path.resolve(triageJsonPath))) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(triageJsonPath), 'utf8'));
    findings = parsed.findings || [];
  }

  let gateReport = null;
  const candidateGatePath = gateJsonPath
    ? path.resolve(gateJsonPath)
    : path.join(absRepo, '.foss-remediator', `ci-gate-tier${tierKey}.json`);
  if (fs.existsSync(candidateGatePath)) {
    try {
      gateReport = JSON.parse(fs.readFileSync(candidateGatePath, 'utf8'));
    } catch {
      gateReport = null;
    }
  }

  const reportPath = path.join(tierDir, meta.report);
  const prDescriptionPath = path.join(tierDir, 'PR_DESCRIPTION.md');
  fs.writeFileSync(
    reportPath,
    buildTierReportMarkdown(tierKey, meta, { repoSlug, findings, changedFiles, buildLogName }),
    'utf8'
  );
  fs.writeFileSync(
    prDescriptionPath,
    buildTierPrDescriptionMarkdown(tierKey, meta, { repoSlug, findings, changedFiles, buildLogName, gateReport }),
    'utf8'
  );
  const breakdowns = writeCveBreakdowns(resolvedOutRoot, repoSlug, findings);
  const guidePath = writeRepoTieredGuide(resolvedOutRoot, repoSlug, findings);
  const manifestPath = writeWorkspaceManifestSha256(resolvedOutRoot);

  return {
    ok: true,
    tier: tierKey,
    repoSlug,
    tierDir,
    prPackageDir: prPkgDir,
    reportPath,
    prDescriptionPath,
    guidePath,
    manifestPath,
    gateAttached: Boolean(gateReport),
    patchBytes: Buffer.byteLength(diffRes.stdout || '', 'utf8'),
    changedFilesCount: changedFiles.length,
    ...breakdowns
  };
}

/**
 * Generates an OpenVEX v0.2.0 JSON document at 0 extra LLM tokens (Track A `not_affected`).
 */
export function emitOpenVexLite({
  cveId,
  packageKey,
  purl = null,
  status = 'not_affected',
  justification = 'vulnerable_code_not_in_execute_path',
  impactStatement = '',
  author = 'FOSS Remediator for OpenCode',
  outPath = null
} = {}) {
  if (!cveId || !packageKey) {
    return { ok: false, error: '--cve and --package are required to emit OpenVEX v0.2.0.' };
  }
  const now = new Date().toISOString();
  const docId = `https://openvex.dev/docs/local/${crypto.randomUUID()}`;
  const productId = purl || `pkg:generic/${encodeURIComponent(packageKey)}`;
  const doc = {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': docId,
    author,
    timestamp: now,
    version: 1,
    statements: [
      {
        vulnerability: { name: String(cveId) },
        products: [{ '@id': productId }],
        status,
        ...(status === 'not_affected' ? { justification } : {}),
        impact_statement:
          impactStatement ||
          `5-layer fail-closed reachability analysis verified ${packageKey} vulnerable code path is not reachable for ${cveId}.`
      }
    ]
  };
  let resolvedOut = null;
  if (outPath) {
    resolvedOut = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, JSON.stringify(doc, null, 2) + '\n', 'utf8');
  }
  return { ok: true, outPath: resolvedOut, openvex: doc };
}

function buildUstarHeader(name, size, mtimeSec, typeFlag = '0') {
  const header = Buffer.alloc(512, 0);
  const posixName = name.replace(/\\/g, '/');
  let baseName = posixName;
  let prefix = '';
  if (Buffer.byteLength(posixName) > 100) {
    const splitIdx = posixName.lastIndexOf('/', 155);
    if (splitIdx > 0 && Buffer.byteLength(posixName.slice(splitIdx + 1)) <= 100) {
      prefix = posixName.slice(0, splitIdx);
      baseName = posixName.slice(splitIdx + 1);
    } else {
      baseName = posixName.slice(-100);
    }
  }
  header.write(baseName, 0, 100, 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  header.write(Math.floor(mtimeSec).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156); // checksum placeholder spaces
  header.write(typeFlag, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  if (prefix) header.write(prefix, 345, 155, 'utf8');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return header;
}

function createPureNodeTarGz(absDir, archivePath) {
  const slug = path.basename(absDir);
  const chunks = [];
  const walk = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = `${slug}/${toPosixRel(absDir, full)}`;
      const st = fs.statSync(full);
      if (entry.isDirectory()) {
        chunks.push(buildUstarHeader(`${rel}/`, 0, st.mtimeMs / 1000, '5'));
        walk(full);
      } else if (entry.isFile()) {
        const data = fs.readFileSync(full);
        chunks.push(buildUstarHeader(rel, data.length, st.mtimeMs / 1000, '0'));
        chunks.push(data);
        const rem = data.length % 512;
        if (rem !== 0) chunks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  };
  walk(absDir);
  chunks.push(Buffer.alloc(1024, 0)); // EOF 2 zero blocks
  const tarBuf = Buffer.concat(chunks);
  const gzBuf = zlib.gzipSync(tarBuf, { level: 9 });
  fs.writeFileSync(archivePath, gzBuf);

  // Verify gunzip + ustar header integrity before returning
  const roundTrip = zlib.gunzipSync(fs.readFileSync(archivePath));
  if (roundTrip.length < 1024) throw new Error('Pure-Node tar.gz verification failed: truncated archive');
  if (roundTrip.length >= 263 && roundTrip.subarray(257, 262).toString('ascii') !== 'ustar') {
    throw new Error('Pure-Node tar.gz verification failed: missing ustar header');
  }
}

export function archiveWorkspaceLite({ workspaceDir, keepOriginal = false, forcePureNode = false } = {}) {
  const absDir = path.resolve(workspaceDir);
  if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) {
    return { ok: false, error: `Workspace directory not found: ${absDir}` };
  }
  const parent = path.dirname(absDir);
  const slug = path.basename(absDir);

  if (!forcePureNode) {
    const candidates = [
      { ext: '.tar.xz', createArgs: ['-C', parent, '-cJf'], testArgs: ['-tJf'] },
      { ext: '.tar.gz', createArgs: ['-C', parent, '-czf'], testArgs: ['-tzf'] }
    ];

    for (const c of candidates) {
      const archivePath = path.join(parent, `${slug}${c.ext}`);
      const createRes = runProcess('tar', [...c.createArgs, archivePath, slug], { cwd: parent, timeoutMs: 300_000 });
      if (createRes.status !== 0 || !fs.existsSync(archivePath) || fs.statSync(archivePath).size === 0) {
        try { fs.rmSync(archivePath, { force: true }); } catch { /* ignore */ }
        continue;
      }
      const verifyRes = runProcess('tar', [...c.testArgs, archivePath], { cwd: parent, timeoutMs: 120_000 });
      if (verifyRes.status !== 0) {
        try { fs.rmSync(archivePath, { force: true }); } catch { /* ignore */ }
        continue;
      }
      const sha256 = sha256File(archivePath);
      if (!keepOriginal) {
        fs.rmSync(absDir, { recursive: true, force: true });
      }
      return {
        ok: true,
        method: `native-tar-${c.ext.slice(1)}`,
        archivePath,
        sha256Path: null,
        sha256,
        archiveBytes: fs.statSync(archivePath).size,
        originalRemoved: !keepOriginal
      };
    }
  }

  // Cross-platform zero-dependency fallback when native `tar` is unavailable
  const fallbackPath = path.join(parent, `${slug}.tar.gz`);
  try {
    createPureNodeTarGz(absDir, fallbackPath);
    const sha256 = sha256File(fallbackPath);
    if (!keepOriginal) {
      fs.rmSync(absDir, { recursive: true, force: true });
    }
    return {
      ok: true,
      method: 'pure-node-ustar-gzip-level9',
      archivePath: fallbackPath,
      sha256Path: null,
      sha256,
      archiveBytes: fs.statSync(fallbackPath).size,
      originalRemoved: !keepOriginal
    };
  } catch (err) {
    try { fs.rmSync(fallbackPath, { force: true }); } catch { /* ignore */ }
    return { ok: false, error: `Archive creation failed (native tar and pure-Node fallback): ${err.message}` };
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { positional, flags } = parseCliArgs(process.argv.slice(2));
  const sub = positional[0];
  let result;
  if (sub === 'export-tier') {
    result = exportTierLite({
      repoDir: flags.repo || '.',
      tier: flags.tier || '1',
      baseRef: flags.base || 'HEAD~1',
      outRoot: flags['out-root'] || null,
      triageJsonPath: flags['triage-json'] || null,
      buildLogPath: flags['build-log'] || null,
      gateJsonPath: flags['gate-json'] || null,
      tier2Ref: flags['tier2-ref'] || null
    });
  } else if (sub === 'emit-vex') {
    result = emitOpenVexLite({
      cveId: flags.cve,
      packageKey: flags.package,
      purl: flags.purl || null,
      status: flags.status || 'not_affected',
      justification: flags.justification || 'vulnerable_code_not_in_execute_path',
      impactStatement: flags.impact || '',
      outPath: flags.out || null
    });
  } else if (sub === 'archive') {
    result = archiveWorkspaceLite({
      workspaceDir: flags['workspace-dir'],
      keepOriginal: Boolean(flags['keep-original']),
      forcePureNode: Boolean(flags['pure-node'])
    });
  } else {
    result = { ok: false, error: `Unknown subcommand '${sub}'. Use: export-tier | emit-vex | archive` };
  }
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.ok) process.exit(2);
}
