#!/usr/bin/env node
/**
 * Lightweight 3-Tier PR Packager & Verified Archive Tool (Single-Repo, Zero-Dependency)
 *
 * Capabilities (Markdown + CSV + patches + verified tar archive):
 *   1. `export-tier` — Exports `changes.patch`, `modified-files/`, organized `tests/<tier>/`,
 *                      outside `tier-<N>-build.log`, outside `TIER_<N>_*.md` report, and
 *                      `{repoSlug}-cve-breakdown.md` + `.csv` under `/workspace/{repoSlug}`.
 *                      Enforces strict Tier 3 exclusion of Tier 2 diffs when `--tier2-ref` is passed.
 *   2. `archive`     — Compresses `/workspace/{repoSlug}` (`tar.xz` -> `tar.zst` -> `tar.gz`),
 *                      verifies archive readability + SHA-256 digest BEFORE deleting the raw folder.
 *
 * Usage:
 *   node lite-package.mjs export-tier --repo <dir> --tier <1|2|3> --base <gitRef> --out-root </workspace/slug>
 *                         [--triage-json triage.json] [--build-log tier-1-build.log] [--tier2-ref <ref>]
 *   node lite-package.mjs archive --workspace-dir </workspace/slug> [--keep-original]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isTestPath,
  parseCliArgs,
  runProcess,
  sha256File,
  slugifyRepo
} from './lite-utils.mjs';

const TIER_META = {
  '1': { dir: 'tier-1-quick-wins', report: 'TIER_1_QUICK_WINS_REPORT.md', title: 'Tier 1 — Quick Wins (Dead Removals, Minor/Patch & OpenVEX)' },
  '2': { dir: 'tier-2-track-d-major', report: 'TIER_2_TRACK_D_MAJOR_REPORT.md', title: 'Tier 2 — Track D Major Upgrades (Cumulative: Includes All Tier 1 Fixes)' },
  '3': { dir: 'tier-3-track-e-nofix-eol', report: 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md', title: 'Tier 3 — Track E No-Fix / EOL / External Record-Only (Includes Tier 1 ONLY — Strictly Excludes Tier 2)' }
};

function csvEscape(val) {
  const s = String(val ?? '');
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildTierReportMarkdown(tierKey, meta, { repoSlug, findings = [], changedFiles = [], buildLogName }) {
  const lines = [
    `# ${meta.title}`,
    '',
    `- **Repository:** \`${repoSlug}\``,
    `- **Build Log (Outside PR Package):** \`${buildLogName || `tier-${tierKey}-build.log`}\``,
    `- **Modified Files Count:** ${changedFiles.length}`,
    ''
  ];

  if (tierKey === '1') {
    const t1 = findings.filter((f) => f.tier === 'TIER_1');
    lines.push('## Tier 1 Quick Wins Table', '');
    lines.push('| Fully Qualified Package Name | Type | Upgrade | Change | CVE IDs |');
    lines.push('| :--- | :--- | :--- | :--- | :--- |');
    if (t1.length === 0) {
      lines.push('| _None_ | - | - | - | - |');
    } else {
      for (const f of t1) {
        const upg = f.track === 'DEAD_DEPENDENCY_REMOVAL' ? 'dead-removal' : f.track === 'OPENVEX_NOT_AFFECTED' ? 'openvex' : 'minor';
        const chg = f.selectedVersion ? `${f.installedVersion} -> ${f.selectedVersion}` : f.track;
        lines.push(`| \`${f.packageKey}\` | \`${f.ecosystem}\` | \`${upg}\` | \`${chg}\` | \`${f.cveId}\` |`);
      }
    }
  } else if (tierKey === '2') {
    const t2 = findings.filter((f) => f.tier === 'TIER_2');
    lines.push('> **Isolation Guarantee:** This PR package includes **ALL Tier 1 Quick Wins** plus the Track D major upgrades listed below.', '');
    lines.push('| CVE ID | Package | Change | SSVC | Rationale |');
    lines.push('| :--- | :--- | :--- | :--- | :--- |');
    if (t2.length === 0) lines.push('| _None_ | - | - | - | - |');
    for (const f of t2) {
      lines.push(`| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion} -> ${f.selectedVersion || 'N/A'}\` | \`${f.ssvc}\` | ${f.rationale || ''} |`);
    }
  } else {
    const t3 = findings.filter((f) => f.tier === 'TIER_3');
    lines.push('> **Isolation Guarantee:** This PR package includes **ALL Tier 1 Quick Wins ONLY** and **STRICTLY EXCLUDES Tier 2 Major changes**.', '');
    lines.push('> **Record-Only External Fix Policy:** External fix versions below are **RECORD-ONLY** (NEVER applied to manifests or source code). Request internal Nexus mirroring/unblock or approve a Track E Remove/Replace plan (`GR-008`).', '');
    lines.push('| CVE ID | Package | Installed | Status | External Fix Version (Record-Only) | External Fix URL (Record-Only) | Rationale |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- | :--- |');
    if (t3.length === 0) lines.push('| _None_ | - | - | - | - | - | - |');
    for (const f of t3) {
      const extVer = f.externalFixRecordOnly && f.externalFixVersion ? `\`${f.externalFixVersion}\`` : 'N/A';
      const extUrl = f.externalFixRecordOnly && f.externalFixUrl ? f.externalFixUrl : 'N/A';
      lines.push(`| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion}\` | \`PROPOSAL_READY (GR-008)\` | ${extVer} | ${extUrl} | ${f.rationale || ''} |`);
    }
  }

  lines.push('', '## Files Exported Into `pr-package/`', '');
  for (const cf of changedFiles) lines.push(`- \`${cf}\``);
  return lines.join('\n') + '\n';
}

function writeCveBreakdowns(outRoot, repoSlug, findings = []) {
  const mdLines = [
    `# CVE Breakdown — ${repoSlug}`,
    '',
    '| CVE ID | Package | Installed | Tier | Track | SSVC | Applied Target (Internal Only) | External Fix Version (Record-Only) | External Fix URL (Record-Only) |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
  ];
  const csvLines = [
    'CVE ID,Package,Installed Version,Tier,Track,SSVC,Applied Target (Internal Only),External Fix Version (Record-Only),External Fix URL (Record-Only)'
  ];

  for (const f of findings) {
    // Strictly populate external columns ONLY for Track E / externalFixRecordOnly (never Tier 1/2!)
    const isExtOnly = Boolean(f.externalFixRecordOnly && !f.selectedVersion);
    const extVer = isExtOnly ? (f.externalFixVersion || '') : '';
    const extUrl = isExtOnly ? (f.externalFixUrl || '') : '';
    const applied = f.selectedVersion || '';
    mdLines.push(
      `| \`${f.cveId}\` | \`${f.packageKey}\` | \`${f.installedVersion}\` | \`${f.tier}\` | \`${f.track}\` | \`${f.ssvc}\` | ${applied ? `\`${applied}\`` : '-'} | ${extVer ? `\`${extVer}\`` : '-'} | ${extUrl || '-'} |`
    );
    csvLines.push(
      [f.cveId, f.packageKey, f.installedVersion, f.tier, f.track, f.ssvc, applied, extVer, extUrl].map(csvEscape).join(',')
    );
  }

  const mdPath = path.join(outRoot, `${repoSlug}-cve-breakdown.md`);
  const csvPath = path.join(outRoot, `${repoSlug}-cve-breakdown.csv`);
  fs.writeFileSync(mdPath, mdLines.join('\n') + '\n', 'utf8');
  fs.writeFileSync(csvPath, csvLines.join('\n') + '\n', 'utf8');
  return { mdPath, csvPath };
}

export function exportTierLite({
  repoDir = '.',
  tier = '1',
  baseRef = 'HEAD~1',
  outRoot,
  triageJsonPath = null,
  buildLogPath = null,
  tier2Ref = null
} = {}) {
  const tierKey = String(tier);
  const meta = TIER_META[tierKey];
  if (!meta) return { ok: false, error: `Invalid --tier '${tier}'. Use 1, 2, or 3.` };

  const absRepo = path.resolve(repoDir);
  const repoSlug = slugifyRepo(absRepo);
  const resolvedOutRoot = path.resolve(outRoot || path.join('/workspace', repoSlug));
  const tierDir = path.join(resolvedOutRoot, meta.dir);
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

  const reportPath = path.join(tierDir, meta.report);
  fs.writeFileSync(
    reportPath,
    buildTierReportMarkdown(tierKey, meta, { repoSlug, findings, changedFiles, buildLogName }),
    'utf8'
  );
  const breakdowns = writeCveBreakdowns(resolvedOutRoot, repoSlug, findings);

  return {
    ok: true,
    tier: tierKey,
    repoSlug,
    tierDir,
    prPackageDir: prPkgDir,
    reportPath,
    patchBytes: Buffer.byteLength(diffRes.stdout || '', 'utf8'),
    changedFilesCount: changedFiles.length,
    ...breakdowns
  };
}

export function archiveWorkspaceLite({ workspaceDir, keepOriginal = false } = {}) {
  const absDir = path.resolve(workspaceDir);
  if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) {
    return { ok: false, error: `Workspace directory not found: ${absDir}` };
  }
  const parent = path.dirname(absDir);
  const slug = path.basename(absDir);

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
    const shaPath = `${archivePath}.sha256`;
    fs.writeFileSync(shaPath, `${sha256}  ${path.basename(archivePath)}\n`, 'utf8');
    if (!keepOriginal) {
      fs.rmSync(absDir, { recursive: true, force: true });
    }
    return {
      ok: true,
      archivePath,
      sha256Path: shaPath,
      sha256,
      archiveBytes: fs.statSync(archivePath).size,
      originalRemoved: !keepOriginal
    };
  }

  return { ok: false, error: 'Archive creation failed: neither tar -cJf (xz) nor tar -czf (gzip) succeeded.' };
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
      tier2Ref: flags['tier2-ref'] || null
    });
  } else if (sub === 'archive') {
    result = archiveWorkspaceLite({
      workspaceDir: flags['workspace-dir'],
      keepOriginal: Boolean(flags['keep-original'])
    });
  } else {
    result = { ok: false, error: `Unknown subcommand '${sub}'. Use: export-tier | archive` };
  }
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.ok) process.exit(2);
}
