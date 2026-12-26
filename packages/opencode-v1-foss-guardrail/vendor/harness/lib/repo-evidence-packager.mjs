import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { createKeyedMutex } from './exec-async.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { slugifyRepoUrl } from './repo-manager.mjs';
import { mapWithConcurrency } from './resilience.mjs';
import { getStateDir } from './state-machine.mjs';

const bundleMutex = createKeyedMutex();
const _evidenceIndexCache = new Map(); // indexPath -> { meta, bySlug: Map }

function safeSlug(str, fallback = 'repo') {
  return String(str || fallback)
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 90) || fallback;
}

export function canonicalGitRepoSlug(gitRepoUrl, fallbackId = 'repo') {
  const cleaned = String(gitRepoUrl || '').trim().replace(/\/+$/, '').replace(/\.git$/i, '');
  if (!cleaned) return safeSlug(fallbackId, 'repo');
  return slugifyRepoUrl(cleaned) || safeSlug(fallbackId, 'repo');
}

async function copyFileAndHashAsync(srcPath, dstPath, bundleDir, hashMap) {
  const buf = await fsp.readFile(srcPath);
  await fsp.mkdir(path.dirname(dstPath), { recursive: true });
  await fsp.writeFile(dstPath, buf);
  if (hashMap && bundleDir) {
    const rel = path.relative(bundleDir, dstPath).replace(/\\/g, '/');
    hashMap.set(rel, crypto.createHash('sha256').update(buf).digest('hex'));
  }
}

async function copyTreeAndHashAsync(srcDir, dstDir, bundleDir, hashMap) {
  if (!srcDir || !fs.existsSync(srcDir)) return 0;
  await fsp.mkdir(dstDir, { recursive: true });
  const files = [];
  const walk = async (curSrc, curDst) => {
    const entries = await fsp.readdir(curSrc, { withFileTypes: true });
    const subDirs = [];
    for (const entry of entries) {
      const s = path.join(curSrc, entry.name);
      const d = path.join(curDst, entry.name);
      if (entry.isDirectory()) {
        subDirs.push({ s, d });
      } else if (entry.isFile()) {
        files.push({ s, d });
      }
    }
    if (subDirs.length > 0) {
      await mapWithConcurrency(subDirs, 8, ({ s, d }) => walk(s, d));
    }
  };
  await walk(srcDir, dstDir);
  await mapWithConcurrency(files, 16, ({ s, d }) => copyFileAndHashAsync(s, d, bundleDir, hashMap));
  return files.length;
}

async function promoteTreeToLatestAsync(srcDir, dstDir) {
  await fsp.rm(dstDir, { recursive: true, force: true });
  await fsp.mkdir(dstDir, { recursive: true });
  const files = [];
  const walk = async (curSrc, curDst) => {
    const entries = await fsp.readdir(curSrc, { withFileTypes: true });
    const subDirs = [];
    for (const entry of entries) {
      const s = path.join(curSrc, entry.name);
      const d = path.join(curDst, entry.name);
      if (entry.isDirectory()) {
        subDirs.push({ s, d });
      } else if (entry.isFile()) {
        files.push({ s, d });
      }
    }
    if (subDirs.length > 0) {
      await mapWithConcurrency(subDirs, 8, async ({ s, d }) => {
        await fsp.mkdir(d, { recursive: true });
        await walk(s, d);
      });
    }
  };
  await walk(srcDir, dstDir);
  // Zero-copy hardlink promotion on same mount, falling back cleanly to async copyFile across mounts
  await mapWithConcurrency(files, 16, async ({ s, d }) => {
    try {
      await fsp.link(s, d);
    } catch {
      await fsp.copyFile(s, d);
    }
  });
}

async function collectFilesRecursiveAsync(rootDir, baseDir = rootDir, out = []) {
  try {
    const entries = await fsp.readdir(rootDir, { withFileTypes: true });
    const subDirs = [];
    for (const entry of entries) {
      const full = path.join(rootDir, entry.name);
      if (entry.isDirectory()) {
        subDirs.push(full);
      } else if (entry.isFile()) {
        const rel = path.relative(baseDir, full).replace(/\\/g, '/');
        if (rel === 'manifest.sha256') continue;
        out.push({ abs: full, rel });
      }
    }
    if (subDirs.length > 0) {
      await mapWithConcurrency(subDirs, 8, (sub) => collectFilesRecursiveAsync(sub, baseDir, out));
    }
  } catch {
    // ignore missing dir
  }
  return out;
}

async function writeSha256ManifestAsync(bundleDir, precomputedHashes = new Map()) {
  const files = (await collectFilesRecursiveAsync(bundleDir)).sort((a, b) => a.rel.localeCompare(b.rel));
  const lines = await mapWithConcurrency(files, 16, async (f) => {
    const cached = precomputedHashes.get(f.rel);
    if (cached) return `${cached}  ${f.rel}`;
    const buf = await fsp.readFile(f.abs);
    const hash = crypto.createHash('sha256').update(buf).digest('hex');
    return `${hash}  ${f.rel}`;
  });
  const manifestPath = path.join(bundleDir, 'manifest.sha256');
  atomicWriteFileSync(manifestPath, lines.join('\n') + (lines.length > 0 ? '\n' : ''));
  return { manifestPath, fileCount: files.length + 1 };
}

function toRelPosix(fromDir, targetPath) {
  if (!targetPath) return null;
  return path.relative(fromDir, targetPath).replace(/\\/g, '/');
}

function remapPathUnder(oldPath, oldBase, newBase) {
  if (!oldPath || !oldBase || !newBase) return oldPath || null;
  const rel = path.relative(path.resolve(oldBase), path.resolve(oldPath));
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return oldPath;
  const candidate = path.join(newBase, rel);
  return fs.existsSync(candidate) ? candidate : oldPath;
}

function renderRepoConsolidatedReportMd(pkgDoc, bundleDir) {
  const apps = pkgDoc.applications || [];
  const totalFindings = pkgDoc.summary.totalFindings;
  const clearedFindings = pkgDoc.summary.clearedFindings;
  const openFindings = pkgDoc.summary.openFindings;
  const quickWins = pkgDoc.summary.quickWinCount;
  const scrutiny = pkgDoc.summary.scrutinyCount;

  const lines = [
    `# Repository Security Evidence Package — \`${pkgDoc.repoSlug}\``,
    '',
    '> **Plain-English Guide for Developers:** This folder is the **complete, permanent evidence bundle** for this Git repository. It survives temporary workspace cleanup and contains every report, deep dive, generated test scaffold, build log, and SHA-256 audit checksum (`manifest.sha256`).',
    '',
    `- **Git Repository:** \`${pkgDoc.gitRepoUrl}\``,
    `- **Snapshot Date / Run ID:** \`${pkgDoc.snapshotDate}\` / \`${pkgDoc.runId}\``,
    `- **Commit SHA / Branch:** \`${pkgDoc.commitSha || 'N/A'}\` (\`${pkgDoc.defaultBranch || 'main'}\`)`,
    `- **Applications / Modules in Repo:** **${apps.length}** (${apps.map((a) => `\`${a.applicationId}\``).join(', ')})`,
    `- **At a Glance:** ${totalFindings === 0 ? '**No findings** (0 vulnerabilities detected — clean repository)' : `**${clearedFindings}/${totalFindings}** findings cleared · **${openFindings}** remaining open · **${quickWins}** Quick Win(s) · **${scrutiny}** Scrutiny Item(s)`}`,
    `- **Structured Data Manifest:** [repo-evidence-package.json](./repo-evidence-package.json) · **Integrity Checksums:** [manifest.sha256](./manifest.sha256)`,
    '',
    '## 1. Applications & Reports Included in This Repository Bundle',
    '',
    '| Application ID | Subpath | Ecosystem | Build Status | Verified | Findings (Cleared / Total) | Sonatype IQ Report | Human Review Report |',
    '| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- |',
    ...apps.map((a) => {
      const relReport = a.reviewReportRelPath ? `[HUMAN_REVIEW_REPORT.md](./${a.reviewReportRelPath})` : '-';
      const iqLink = a.iqReportUrl
        ? /^https?:\/\//i.test(a.iqReportUrl)
          ? `[Sonatype IQ Report](${a.iqReportUrl})`
          : `\`${a.iqReportUrl}\``
        : '-';
      return mdTableRow([
        `\`${a.applicationId}\``,
        a.subpath ? `\`${a.subpath}\`` : '`/` (root)',
        `\`${a.ecosystem || 'unknown'}\``,
        `**${a.buildStatus || 'UNKNOWN'}**`,
        a.buildVerified ? 'YES' : 'NO',
        a.totalFindings === 0 ? 'No findings' : `${a.clearedFindings}/${a.totalFindings}`,
        iqLink,
        relReport
      ]);
    }),
    '',
    '## 2. All Findings Across This Repository (Plain-English Summary)',
    ''
  ];

  const allFindings = apps.flatMap((a) => (a.findings || []).map((f) => ({ app: a, f })));
  if (allFindings.length > 0) {
    lines.push(
      '| App | CVE | Package & Change | Severity | Blast Risk | Track | Status | Plain-English Next Step | Deep Dive |',
      '| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :--- | :--- |'
    );
    for (const { app, f } of allFindings) {
      const relDd = f.deepDivePath && fs.existsSync(f.deepDivePath) ? toRelPosix(bundleDir, f.deepDivePath) : null;
      lines.push(
        mdTableRow([
          `\`${app.applicationId}\``,
          `\`${f.cveId || f.findingId}\``,
          `\`${f.packageKey || '-'}\` (\`${f.installedVersion || '-'} -> ${f.targetVersion || 'N/A'}\`)`,
          `**${f.severity || 'UNKNOWN'}**${f.kev ? ' (KEV)' : ''}`,
          f.blastRiskTier ? `**${f.blastRiskTier}** (${f.blastScore ?? 0})` : '-',
          `\`${f.track || '-'}\``,
          `**${f.status || '-'}**`,
          f.plainEnglishSummary || f.recommendedAction || '-',
          relDd ? `[DEEP_DIVE.md](./${relDd})` : '-'
        ])
      );
    }
  } else {
    lines.push('- **No findings** — zero vulnerabilities detected in this repository (no PR package required).');
  }

  lines.push(
    '',
    '## 3. How to Use This Evidence Bundle (3 Steps)',
    '1. Open the app **HUMAN_REVIEW_REPORT.md** linked above and start with **Section 0 (Plain-English Action Plan)** and **Section 1 (Quick Wins)**.',
    '2. For any **Major Upgrade (Track D)** or **No-Fix Library (Track E)**, open its **DEEP_DIVE.md** and run the starter tests under `generated-tests/` before editing production code.',
    '3. Attach `repo-evidence-package.json`, `manifest.sha256`, and `build-logs/` to your Pull Request or CAB ticket for HKMA TM-G-1 / C-RAF audit compliance.',
    ''
  );

  return normalizeMarkdown(lines.join('\n'));
}

/**
 * Exports a self-contained, persistent, tamper-evident **Per-Git-Repo Evidence Package Bundle**
 * BEFORE any workspace pruning occurs. Monorepo-safe (merges multiple `application_id`s from the
 * same `gitRepoUrl` into one canonical `<evidenceRootDir>/<repoSlug>/` folder under per-repo mutex).
 *
 * Also rewrites `appResult` report/evidence paths to point permanently inside the exported bundle!
 */
export async function exportRepoEvidencePackage({
  gitRepoUrl,
  applicationId = null,
  appName = null,
  subpath = null,
  workDir = null,
  repoDir = null,
  appResult,
  evidenceRootDir,
  latestEvidenceRootDir = null,
  snapshotDate = new Date().toISOString().slice(0, 10),
  runId = 'run',
  taskType = 'foss-remediation'
}) {
  if (!evidenceRootDir || !appResult) return null;

  const effectiveGitUrl = gitRepoUrl || appResult.gitRepoUrl || appResult.repoUrl || applicationId || appName || 'repo';
  const effectiveAppId = String(applicationId || appResult.applicationId || appResult.appName || 'app');
  const repoSlug = canonicalGitRepoSlug(effectiveGitUrl, effectiveAppId);
  const absRoot = path.resolve(evidenceRootDir);
  const bundleDir = path.join(absRoot, repoSlug);

  return bundleMutex.withLock(bundleDir, async () => {
    fs.mkdirSync(bundleDir, { recursive: true });

    const pkgJsonPath = path.join(bundleDir, 'repo-evidence-package.json');
    let existingPkg = null;
    if (fs.existsSync(pkgJsonPath)) {
      try {
        existingPkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
      } catch {
        existingPkg = null;
      }
    }

    // Determine whether this Git repo holds multiple apps (monorepo) or a single app
    const existingAppIds = new Set((existingPkg?.applications || []).map((a) => a.applicationId));
    const isMonorepoBundle = Boolean(subpath || appResult.subpath || (existingAppIds.size > 0 && !existingAppIds.has(effectiveAppId)));
    const appSlug = safeSlug(effectiveAppId, 'app');
    const appBundleBase = isMonorepoBundle ? path.join(bundleDir, 'apps', appSlug) : bundleDir;
    const dstEvidenceDir = path.join(appBundleBase, 'evidence');
    const dstBuildLogsDir = path.join(appBundleBase, 'build-logs');
    fs.mkdirSync(dstEvidenceDir, { recursive: true });

    const sourceWorkDir = workDir || appResult.repoDir || repoDir || null;
    const precomputedHashes = new Map();
    let srcEvidenceDir = null;
    if (sourceWorkDir && fs.existsSync(sourceWorkDir)) {
      const stateDir = getStateDir(sourceWorkDir);
      srcEvidenceDir = path.join(stateDir, 'evidence');
      if (fs.existsSync(srcEvidenceDir)) {
        await copyTreeAndHashAsync(srcEvidenceDir, dstEvidenceDir, bundleDir, precomputedHashes);
      }

      // Copy guardrail audit trail, SDLC context, & session state into the permanent bundle (hashed in-flight!)
      for (const fileName of ['audit-log.jsonl', 'sdlc-context.json', 'state.json']) {
        const srcFile = path.join(stateDir, fileName);
        if (fs.existsSync(srcFile)) {
          await copyFileAndHashAsync(srcFile, path.join(appBundleBase, fileName), bundleDir, precomputedHashes);
        }
      }

      // Copy real build & test verification logs (STOP-003 proof) so they survive `--prune-workspaces`!
      const srcLogsDir = path.join(stateDir, 'logs');
      if (fs.existsSync(srcLogsDir)) {
        await copyTreeAndHashAsync(srcLogsDir, dstBuildLogsDir, bundleDir, precomputedHashes);
      }
      for (const relLog of [appResult.buildEvidence?.logPath, appResult.buildEvidence?.buildLogPath].filter(Boolean)) {
        const absLog = path.isAbsolute(relLog) ? relLog : path.join(sourceWorkDir, relLog);
        if (fs.existsSync(absLog) && fs.statSync(absLog).isFile()) {
          await copyFileAndHashAsync(absLog, path.join(dstBuildLogsDir, path.basename(absLog)), bundleDir, precomputedHashes);
        }
      }
    }

    // Remap every ephemeral workspace evidence path onto the permanent per-Git-repo bundle!
    const remappedReviewPath = srcEvidenceDir
      ? remapPathUnder(appResult.reviewReportPath, srcEvidenceDir, dstEvidenceDir)
      : appResult.reviewReportPath || null;

    if (remappedReviewPath && fs.existsSync(remappedReviewPath)) {
      appResult.reviewReportPath = remappedReviewPath;
    }
    if (Array.isArray(appResult.deepDivePaths) && srcEvidenceDir) {
      appResult.deepDivePaths = appResult.deepDivePaths.map((p) => remapPathUnder(p, srcEvidenceDir, dstEvidenceDir));
    }

    const remapFindingPaths = (list) => {
      if (!Array.isArray(list) || !srcEvidenceDir) return;
      for (const f of list) {
        if (f.evidencePath) f.evidencePath = remapPathUnder(f.evidencePath, srcEvidenceDir, dstEvidenceDir);
        if (f.deepDivePath) f.deepDivePath = remapPathUnder(f.deepDivePath, srcEvidenceDir, dstEvidenceDir);
        if (f.vexPath) f.vexPath = remapPathUnder(f.vexPath, srcEvidenceDir, dstEvidenceDir);
        if (f.proposalPath) f.proposalPath = remapPathUnder(f.proposalPath, srcEvidenceDir, dstEvidenceDir);
      }
    };
    remapFindingPaths(appResult.cves);
    if (appResult.findings && appResult.findings !== appResult.cves) {
      remapFindingPaths(appResult.findings);
    }

    const findingsList = appResult.findings || appResult.cves || [];
    const clearedFindings = findingsList.filter((f) => f.cleared).length;
    const openByCriticality = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    for (const f of findingsList) {
      if (f.cleared) continue;
      const sev = String(f.severity || 'UNKNOWN').toUpperCase();
      if (openByCriticality[sev] !== undefined) openByCriticality[sev] += 1;
      else openByCriticality.UNKNOWN += 1;
    }

    const appIqReportUrl =
      appResult.iqReportUrl ||
      appResult.iqSummary?.primaryReportUrl ||
      appResult.iqSummary?.reportUrls?.[0] ||
      findingsList.find((f) => f.iqReportUrl || f.sonatypeIqReport)?.iqReportUrl ||
      findingsList.find((f) => f.sonatypeIqReport)?.sonatypeIqReport ||
      null;
    const appPostIqReportUrl = appResult.postIqReportUrl || appResult.postRemediationScan?.reportUrl || null;

    const structuredAppRecord = {
      applicationId: effectiveAppId,
      appName: appResult.appName || effectiveAppId,
      subpath: subpath || appResult.subpath || null,
      ecosystem: appResult.ecosystem || 'unknown',
      orgUnit: appResult.orgUnit || null,
      ownerTeam: appResult.ownerTeam || null,
      region: appResult.region || 'HK',
      tier: appResult.tier ?? 2,
      commitSha: appResult.commitSha || null,
      status: appResult.status || 'COMPLETED',
      discoverySource: appResult.discoverySource || null,
      iqServerUrl: appResult.iqServerUrl || null,
      iqReportId: appResult.iqReportId || null,
      iqReportUrl: appIqReportUrl,
      postIqReportUrl: appPostIqReportUrl,
      buildStatus: appResult.buildStatus || null,
      buildVerified: Boolean(appResult.buildVerified),
      buildDetail: appResult.buildDetail || null,
      buildEvidence: appResult.buildEvidence || null,
      postRemediationScan: appResult.postRemediationScan || null,
      bomSummary: appResult.bomSummary || null,
      iqSummary: appResult.iqSummary || null,
      sdlcContextSummary: appResult.sdlcContextSummary || null,
      quarantineDetected: Boolean(appResult.quarantineDetected),
      quarantineInfo: appResult.quarantineInfo || null,
      parallelTelemetry: appResult.parallelTelemetry || null,
      totalFindings: findingsList.length,
      clearedFindings,
      openFindings: findingsList.length - clearedFindings,
      openByCriticality,
      quickWinCount: appResult.quickWinCount ?? 0,
      scrutinyCount: appResult.scrutinyCount ?? 0,
      reviewReportPath: appResult.reviewReportPath || null,
      reviewReportRelPath: appResult.reviewReportPath ? toRelPosix(bundleDir, appResult.reviewReportPath) : null,
      durationMs: appResult.durationMs ?? 0,
      findings: findingsList.map((f) => ({
        findingId: f.findingId || f.cveId,
        cveId: f.cveId || f.findingId,
        packageKey: f.packageKey || null,
        packageUrl: f.packageUrl || f.resourceKey || null,
        installedVersion: f.installedVersion || null,
        targetVersion: f.targetVersion || null,
        severity: f.severity || 'UNKNOWN',
        cvss: f.cvss ?? null,
        kev: Boolean(f.kev),
        epss: f.epss ?? null,
        cwe: f.cwe || f.iqDetail?.cwe || null,
        reachability: f.reachability || null,
        track: f.track || null,
        status: f.status || null,
        cleared: Boolean(f.cleared),
        prReady: Boolean(f.prReady),
        iqReportUrl: f.iqReportUrl || f.sonatypeIqReport || appIqReportUrl || null,
        blastRiskTier: f.blastRiskTier || f.detail?.architecturalImpact?.riskTier || null,
        blastScore: f.blastScore ?? f.detail?.architecturalImpact?.structuralBlastScore ?? null,
        confidenceScore: f.confidenceScore ?? null,
        advisoryStatus: f.advisoryStatus || null,
        nexusComparisonStatus: f.nexusComparisonStatus || null,
        bomRole: f.bomRole || null,
        subsumedByParent: f.subsumedByParent || null,
        baselineQuarantined: Boolean(f.baselineQuarantined),
        recommendedAction: f.recommendedAction || null,
        plainEnglishSummary: f.plainEnglishSummary || f.juniorGuide?.headline || f.recommendedAction || null,
        juniorGuide: f.juniorGuide || f.detail?.juniorGuide || null,
        detail: f.detail || null,
        evidencePath: f.evidencePath || null,
        deepDivePath: f.deepDivePath || null,
        vexPath: f.vexPath || null,
        proposalPath: f.proposalPath || null
      }))
    };

    // Merge into existing per-Git-repo package (idempotent upsert by applicationId)
    const prevApps = (existingPkg?.applications || []).filter((a) => a.applicationId !== effectiveAppId);
    const mergedApps = [...prevApps, structuredAppRecord].sort((a, b) => a.applicationId.localeCompare(b.applicationId));

    const summary = {
      totalApps: mergedApps.length,
      buildVerifiedApps: mergedApps.filter((a) => a.buildVerified).length,
      totalFindings: mergedApps.reduce((acc, a) => acc + a.totalFindings, 0),
      clearedFindings: mergedApps.reduce((acc, a) => acc + a.clearedFindings, 0),
      openFindings: mergedApps.reduce((acc, a) => acc + a.openFindings, 0),
      quickWinCount: mergedApps.reduce((acc, a) => acc + (a.quickWinCount || 0), 0),
      scrutinyCount: mergedApps.reduce((acc, a) => acc + (a.scrutinyCount || 0), 0),
      iqReportUrls: Array.from(
        new Set(mergedApps.flatMap((a) => [a.iqReportUrl, a.postIqReportUrl].filter(Boolean)))
      ),
      openByCriticality: {
        CRITICAL: mergedApps.reduce((acc, a) => acc + (a.openByCriticality?.CRITICAL || 0), 0),
        HIGH: mergedApps.reduce((acc, a) => acc + (a.openByCriticality?.HIGH || 0), 0),
        MEDIUM: mergedApps.reduce((acc, a) => acc + (a.openByCriticality?.MEDIUM || 0), 0),
        LOW: mergedApps.reduce((acc, a) => acc + (a.openByCriticality?.LOW || 0), 0)
      }
    };

    const pkgDoc = {
      schemaVersion: '2.0.0',
      generatedAt: new Date().toISOString(),
      snapshotDate,
      runId,
      taskType,
      repoSlug,
      gitRepoUrl: effectiveGitUrl,
      commitSha: appResult.commitSha || existingPkg?.commitSha || null,
      defaultBranch: appResult.defaultBranch || appResult.branch || existingPkg?.defaultBranch || 'main',
      bundleDir,
      summary,
      applications: mergedApps
    };

    const pkgJsonText = JSON.stringify(pkgDoc, null, 2) + '\n';
    atomicWriteFileSync(pkgJsonPath, pkgJsonText);
    precomputedHashes.set('repo-evidence-package.json', crypto.createHash('sha256').update(pkgJsonText, 'utf8').digest('hex'));

    // Write repo-level consolidated junior-friendly review report at <bundleDir>/REPO_REVIEW_REPORT.md
    // AND copy/write <bundleDir>/HUMAN_REVIEW_REPORT.md so opening the repo bundle root always works in 1 click!
    const repoReportPath = path.join(bundleDir, 'REPO_REVIEW_REPORT.md');
    const repoReportMd = renderRepoConsolidatedReportMd(pkgDoc, bundleDir);
    atomicWriteFileSync(repoReportPath, repoReportMd);
    precomputedHashes.set('REPO_REVIEW_REPORT.md', crypto.createHash('sha256').update(repoReportMd, 'utf8').digest('hex'));

    const rootHumanPath = path.join(bundleDir, 'HUMAN_REVIEW_REPORT.md');
    let rootHumanMd = repoReportMd;
    if (mergedApps.length === 1 && remappedReviewPath && fs.existsSync(remappedReviewPath)) {
      // Rewrite relative links (`./CVE-ID/...`) to `./evidence/CVE-ID/...` for the root convenience copy
      const inner = await fsp.readFile(remappedReviewPath, 'utf8');
      rootHumanMd = inner.replace(/\]\(\.\/(CVE-[A-Za-z0-9-]+|SEC-[A-Za-z0-9-]+)/g, '](./evidence/$1');
    }
    atomicWriteFileSync(rootHumanPath, rootHumanMd);
    precomputedHashes.set('HUMAN_REVIEW_REPORT.md', crypto.createHash('sha256').update(rootHumanMd, 'utf8').digest('hex'));

    const { manifestPath, fileCount } = await writeSha256ManifestAsync(bundleDir, precomputedHashes);

    // Optional atomic zero-copy hardlink promotion into latest/evidence-bundles/<repoSlug>/
    let latestBundleDir = null;
    if (latestEvidenceRootDir) {
      latestBundleDir = path.join(path.resolve(latestEvidenceRootDir), repoSlug);
      await promoteTreeToLatestAsync(bundleDir, latestBundleDir);
    }

    // Keep an in-memory map per indexPath (eliminates O(N^2) synchronous readFileSync + JSON.parse across 400+ repos!)
    const indexPath = path.join(absRoot, 'index.json');
    const bundleEntry = {
      repoSlug,
      gitRepoUrl: effectiveGitUrl,
      bundleDir,
      latestBundleDir,
      structuredReportPath: pkgJsonPath,
      repoReviewReportPath: repoReportPath,
      humanReviewReportPath: rootHumanPath,
      manifestSha256Path: manifestPath,
      fileCount,
      applicationIds: mergedApps.map((a) => a.applicationId),
      summary
    };
    await bundleMutex.withLock(indexPath, async () => {
      let cachedIndex = _evidenceIndexCache.get(indexPath);
      if (!cachedIndex || !fs.existsSync(indexPath)) {
        const bySlug = new Map();
        let meta = { schemaVersion: '1.0.0', snapshotDate, runId };
        if (fs.existsSync(indexPath)) {
          try {
            const diskDoc = JSON.parse(await fsp.readFile(indexPath, 'utf8'));
            meta = {
              schemaVersion: diskDoc.schemaVersion || '1.0.0',
              snapshotDate: diskDoc.snapshotDate || snapshotDate,
              runId: diskDoc.runId || runId
            };
            for (const r of diskDoc.repositories || []) {
              if (r?.repoSlug) bySlug.set(r.repoSlug, r);
            }
          } catch {
            // reset corrupt index
          }
        }
        cachedIndex = { meta, bySlug };
        if (_evidenceIndexCache.size > 32) _evidenceIndexCache.clear();
        _evidenceIndexCache.set(indexPath, cachedIndex);
      }
      cachedIndex.bySlug.set(repoSlug, bundleEntry);
      const indexDoc = {
        ...cachedIndex.meta,
        updatedAt: new Date().toISOString(),
        repositories: Array.from(cachedIndex.bySlug.values()).sort((a, b) => a.repoSlug.localeCompare(b.repoSlug))
      };
      atomicWriteFileSync(indexPath, JSON.stringify(indexDoc, null, 2) + '\n');
    });

    // Annotate appResult with permanent bundle references
    appResult.evidenceBundleDir = bundleDir;
    appResult.repoEvidencePackagePath = pkgJsonPath;
    appResult.repoReviewReportPath = repoReportPath;
    appResult.manifestSha256Path = manifestPath;

    return bundleEntry;
  });
}
