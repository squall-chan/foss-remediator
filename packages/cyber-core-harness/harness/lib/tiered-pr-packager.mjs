/**
 * 3-Tier PR-Ready Repository Packager & Extreme Archive Compressor (v7.0)
 *
 * Outputs per-repository PR-ready packages under `/workspace/{repoSlug}` (configurable via
 * `workspaceOutputRoot` / `FOSS_WORKSPACE_OUTPUT_ROOT`):
 *
 *   /workspace/{repoSlug}/
 *   ├── REPO_TIERED_REMEDIATION_GUIDE.md       (Developer guide + full CVE ID Breakdown)
 *   ├── {repoSlug}-cve-breakdown.xlsx          (Multi-sheet Excel workbook)
 *   ├── manifest.sha256                        (Integrity manifest before compression)
 *   ├── tier-1-quick-wins/
 *   │   ├── TIER_1_QUICK_WINS_REPORT.md        (OUTSIDE pr-package/: FQN | Type | Upgrade | Change table)
 *   │   ├── tier-1-build.log                   (Isolated Tier 1 build log)
 *   │   ├── tier-1-manifest.json
 *   │   └── pr-package/                        (ONLY Tier 1: Dead removals + Minor/Patch + OpenVEX + organized tests)
 *   ├── tier-2-track-d-major/
 *   │   ├── TIER_2_TRACK_D_MAJOR_REPORT.md     (OUTSIDE pr-package/: Tier 1 + Major upgrades, call-site lines, failure modes, retired methods, Confluence arch)
 *   │   ├── tier-2-build.log                   (Isolated Tier 2 build log)
 *   │   ├── tier-2-llm-context.json            (Complete LLM context bundle for Tier 2)
 *   │   └── pr-package/                        (ALL Tier 1 fixes + Tier 2 Major upgrades & retired-method fixes + organized tests)
 *   └── tier-3-track-e-nofix-eol/
 *       ├── TIER_3_TRACK_E_NOFIX_EOL_REPORT.md (OUTSIDE pr-package/: Tier 1 + Remove/Replace strategy — EXCLUDES Tier 2!)
 *       ├── tier-3-build.log                   (Isolated Tier 3 build log)
 *       ├── tier-3-strategy.json               (Blueprints, virtual patches & MCP GR-008 elicitation)
 *       └── pr-package/                        (ALL Tier 1 fixes + Tier 3 virtual patches/seam tests — ZERO Tier 2 files!)
 *
 * Once complete, compresses `/workspace/{repoSlug}` with extreme compression (`tar.xz -9e` ->
 * `tar.zst --ultra -22` -> built-in Node `tar.gz level 9`), verifies archive magic + SHA-256,
 * and removes the original uncompressed folder to reclaim disk space.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import util from 'node:util';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { executeDeterministicCodemod, findDeterministicCodemodRecipe } from './codemod-executor.mjs';
import { runFastLocalSyntaxPrecheck } from './flaky-test-quarantine.mjs';
import { buildSanitizedSubprocessEnv, spawnAsync } from './exec-async.mjs';
import {
  classifyRemediationTier,
  exportRepoCveBreakdownExcel,
  inferDependencyTypeLabel,
  inferUpgradeTypeLabel
} from './excel-exporter.mjs';
import { buildTrackDRemediationPacket, generateTrackEVirtualPatchShims } from './impact-analyzer.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { canonicalGitRepoSlug } from './repo-evidence-packager.mjs';
import { TRACKS, normalizeRelPath } from './state-machine.mjs';
import { auditStructuredTestComments, auditTestSuiteQuality } from './test-generator.mjs';
import { buildTrackEElicitationRequest } from './tool-dispatcher.mjs';

const gzipAsync = util.promisify(zlib.gzip);

function safeSlug(val, fallback = 'item') {
  return (
    String(val || fallback)
      .replace(/[^a-zA-Z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 90) || fallback
  );
}

/**
 * Resolves the canonical per-repo workspace output directory `/workspace/{repoSlug}`.
 * On Linux/container environments, defaults directly to `/workspace/{repoSlug}`.
 */
export function resolveWorkspaceRepoOutputDir(
  repoSlugOrUrl,
  { workspaceOutputRoot = null, env = process.env } = {}
) {
  const slug = canonicalGitRepoSlug(repoSlugOrUrl, safeSlug(repoSlugOrUrl, 'repo'));
  const baseRoot =
    workspaceOutputRoot ||
    env?.FOSS_WORKSPACE_OUTPUT_ROOT ||
    (process.platform === 'win32' ? path.resolve('workspace') : '/workspace');
  return {
    repoSlug: slug,
    rootDir: path.resolve(baseRoot),
    repoOutputDir: path.join(path.resolve(baseRoot), slug)
  };
}

function collectFilesRecursive(rootDir, baseDir = rootDir, out = []) {
  if (!fs.existsSync(rootDir)) return out;
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursive(full, baseDir, out);
    } else if (entry.isFile()) {
      const rel = path.relative(baseDir, full).replace(/\\/g, '/');
      out.push({ abs: full, rel, size: fs.statSync(full).size });
    }
  }
  return out;
}

function writeFilesMapToDir(baseDir, fileMap = {}) {
  const written = [];
  for (const [relPath, content] of Object.entries(fileMap || {})) {
    const cleanRel = normalizeRelPath(relPath);
    if (!cleanRel || cleanRel.startsWith('..') || path.isAbsolute(cleanRel)) continue;
    const dst = path.join(baseDir, cleanRel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, String(content ?? ''), 'utf8');
    written.push(cleanRel);
  }
  return written;
}

function generateUnifiedDiffPatch(baseFiles = {}, modifiedFiles = {}) {
  const hunks = [];
  const allPaths = Array.from(new Set([...Object.keys(baseFiles), ...Object.keys(modifiedFiles)])).sort();
  for (const rel of allPaths) {
    const before = baseFiles[rel];
    const after = modifiedFiles[rel];
    if (before === after) continue;
    const aLines = before != null ? String(before).split(/\r?\n/) : [];
    const bLines = after != null ? String(after).split(/\r?\n/) : [];
    hunks.push(`diff --git a/${rel} b/${rel}`);
    hunks.push(`--- ${before != null ? `a/${rel}` : '/dev/null'}`);
    hunks.push(`+++ ${after != null ? `b/${rel}` : '/dev/null'}`);
    hunks.push(`@@ -1,${aLines.length} +1,${bLines.length} @@`);
    for (const l of aLines) hunks.push(`-${l}`);
    for (const l of bLines) hunks.push(`+${l}`);
  }
  return hunks.join('\n') + (hunks.length > 0 ? '\n' : '');
}

/**
 * Formats a clean, easy-to-understand structured header comment block for organized per-tier tests
 * (compatible with GR-010v2 6-tag structured developer comment auditing).
 */
function ensureStructuredTierTestComment(testCode, { tierLabel, cveId, packageKey, callSite, failureMode, rationale, fileName }) {
  const raw = String(testCode || '');
  const hasCore = /\bCVE\s*:/i.test(raw) && /\bCall[\s-]?Site\s*:/i.test(raw) && /\bRationale\s*:/i.test(raw);
  if (hasCore) return raw;

  const isHashLang = /\.(py|rb|sh|yml|yaml)$/i.test(String(fileName || ''));
  const prefix = isHashLang ? '#' : '//';
  const header = [
    `${prefix} ============================================================================`,
    `${prefix} Tier: ${tierLabel}`,
    `${prefix} CVE: ${cveId || 'N/A'} (${packageKey || 'unknown'})`,
    `${prefix} Call-Site: ${callSite || 'Affected repository service boundary'}`,
    `${prefix} Return-Contract: Verifies downstream keys, types, null guards & error mapping remain identical before and after change`,
    `${prefix} Failure-Mode: ${failureMode || 'Regression, retired method signature break, or behavioral default drift'}`,
    `${prefix} Principles: P1 (Characterization), P2 (Mock Isolation), P3 (Repo-Specific), P4 (Boundary), P6 (Parity), P10 (Exploit/Removal Proof)`,
    `${prefix} Rationale: ${rationale || 'Guarantees behavioral parity and security clearance for developer PR review.'}`,
    `${prefix} ============================================================================`,
    ''
  ].join('\n');
  return `${header}${raw}`;
}

/**
 * Pure-Node zero-dependency POSIX USTAR `.tar` archive creator (used as guaranteed fallback
 * when native `xz` / `zstd` binaries are not present on the host).
 */
function buildPosixTarBuffer(rootDir, archivePrefix) {
  const files = collectFilesRecursive(rootDir).sort((a, b) => a.rel.localeCompare(b.rel));
  const blocks = [];

  const writeStr = (buf, offset, str, maxLen) => {
    const bytes = Buffer.from(str, 'utf8');
    bytes.copy(buf, offset, 0, Math.min(bytes.length, maxLen));
  };
  const writeOctal = (buf, offset, num, len) => {
    const oct = Math.max(0, Number(num || 0)).toString(8).padStart(len - 1, '0');
    writeStr(buf, offset, `${oct}\0`, len);
  };

  for (const f of files) {
    const data = fs.readFileSync(f.abs);
    const fullRel = `${archivePrefix}/${f.rel}`.replace(/\/+/g, '/');
    let name = fullRel;
    let prefix = '';
    if (Buffer.byteLength(fullRel, 'utf8') > 100) {
      const idx = fullRel.lastIndexOf('/');
      if (idx > 0 && Buffer.byteLength(fullRel.slice(idx + 1), 'utf8') <= 100 && Buffer.byteLength(fullRel.slice(0, idx), 'utf8') <= 155) {
        prefix = fullRel.slice(0, idx);
        name = fullRel.slice(idx + 1);
      } else {
        name = fullRel.slice(-100);
      }
    }

    const header = Buffer.alloc(512, 0);
    writeStr(header, 0, name, 100);
    writeOctal(header, 100, 0o644, 8);
    writeOctal(header, 108, 0, 8);
    writeOctal(header, 116, 0, 8);
    writeOctal(header, 124, data.length, 12);
    writeOctal(header, 136, Math.floor(Date.now() / 1000), 12);
    header.fill(0x20, 148, 156); // checksum placeholder spaces
    header[156] = 0x30; // '0' regular file
    writeStr(header, 257, 'ustar\0', 6);
    writeStr(header, 263, '00', 2);
    if (prefix) writeStr(header, 345, prefix, 155);

    let chksum = 0;
    for (let i = 0; i < 512; i++) chksum += header[i];
    const chkStr = chksum.toString(8).padStart(6, '0') + '\0 ';
    writeStr(header, 148, chkStr, 8);

    blocks.push(header);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) {
        blocks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }

  // Two 512-byte zero blocks terminate a POSIX tar archive
  blocks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(blocks);
}

/**
 * Compresses `/workspace/{repoSlug}` with extreme compression (`tar.xz -9e` -> `tar.zst --ultra -22`
 * -> built-in Node `tar.gz level 9`), verifies archive magic bytes & SHA-256 checksum, and removes
 * the original uncompressed directory to save disk space.
 */
export function compressRepoBundleExtreme(
  repoBundleDir,
  { removeOriginal = true, preferNative = true } = {}
) {
  const absDir = path.resolve(repoBundleDir);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Cannot compress missing repository bundle directory: ${absDir}`);
  }
  const parentDir = path.dirname(absDir);
  const slug = path.basename(absDir);
  const allFiles = collectFilesRecursive(absDir);
  const originalBytes = allFiles.reduce((s, f) => s + f.size, 0);

  let archivePath = null;
  let compressionMethod = null;

  const safeEnv = buildSanitizedSubprocessEnv(process.env);
  // Priority 1: Native `tar` + `xz -9e` (LZMA2 extreme compression!)
  if (preferNative) {
    const xzCandidate = path.join(parentDir, `${slug}.tar.xz`);
    try {
      const xzCheck = spawnSync('xz', ['--version'], { stdio: 'ignore', env: safeEnv, timeout: 3000 });
      const tarCheck = spawnSync('tar', ['--version'], { stdio: 'ignore', env: safeEnv, timeout: 3000 });
      if (xzCheck.status === 0 && tarCheck.status === 0) {
        const res = spawnSync('tar', ['-cf', xzCandidate, '-I', 'xz -9e -T0', '-C', parentDir, slug], {
          stdio: 'pipe',
          env: safeEnv,
          timeout: 300_000
        });
        if (res.status === 0 && fs.existsSync(xzCandidate) && fs.statSync(xzCandidate).size > 32) {
          archivePath = xzCandidate;
          compressionMethod = 'tar.xz (LZMA2 -9e extreme)';
        }
      }
    } catch {
      // fall through
    }
  }

  // Priority 2: Native `tar` + `zstd --ultra -22`
  if (!archivePath && preferNative) {
    const zstCandidate = path.join(parentDir, `${slug}.tar.zst`);
    try {
      const zstCheck = spawnSync('zstd', ['--version'], { stdio: 'ignore', env: safeEnv, timeout: 3000 });
      const tarCheck = spawnSync('tar', ['--version'], { stdio: 'ignore', env: safeEnv, timeout: 3000 });
      if (zstCheck.status === 0 && tarCheck.status === 0) {
        const res = spawnSync('tar', ['-cf', zstCandidate, '-I', 'zstd --ultra -22 -T0', '-C', parentDir, slug], {
          stdio: 'pipe',
          env: safeEnv,
          timeout: 300_000
        });
        if (res.status === 0 && fs.existsSync(zstCandidate) && fs.statSync(zstCandidate).size > 32) {
          archivePath = zstCandidate;
          compressionMethod = 'tar.zst (Zstandard --ultra -22)';
        }
      }
    } catch {
      // fall through
    }
  }

  // Priority 3: Zero-dependency built-in Node POSIX USTAR `.tar` + zlib GZIP Level 9 (`Z_BEST_COMPRESSION`)
  if (!archivePath) {
    const gzCandidate = path.join(parentDir, `${slug}.tar.gz`);
    const tarBuf = buildPosixTarBuffer(absDir, slug);
    const gzBuf = zlib.gzipSync(tarBuf, { level: zlib.constants.Z_BEST_COMPRESSION, memLevel: 9 });
    fs.writeFileSync(gzCandidate, gzBuf);
    archivePath = gzCandidate;
    compressionMethod = 'tar.gz (Node zlib level 9 Z_BEST_COMPRESSION)';
  }

  // Verify archive integrity (non-empty + valid magic bytes) BEFORE deleting originals!
  const archiveBuf = fs.readFileSync(archivePath);
  const isValidMagic =
    (archivePath.endsWith('.tar.xz') && archiveBuf.length >= 6 && archiveBuf[0] === 0xfd && archiveBuf[1] === 0x37 && archiveBuf[2] === 0x7a) ||
    (archivePath.endsWith('.tar.zst') && archiveBuf.length >= 4 && archiveBuf[0] === 0x28 && archiveBuf[1] === 0xb5 && archiveBuf[2] === 0x2f) ||
    (archivePath.endsWith('.tar.gz') && archiveBuf.length >= 2 && archiveBuf[0] === 0x1f && archiveBuf[1] === 0x8b);
  if (!isValidMagic || archiveBuf.length === 0) {
    throw new Error(`Archive integrity verification failed for ${archivePath}; refusing to delete original files.`);
  }

  const archiveSha256 = crypto.createHash('sha256').update(archiveBuf).digest('hex');

  let originalRemoved = false;
  if (removeOriginal) {
    fs.rmSync(absDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    originalRemoved = !fs.existsSync(absDir);
  }

  const compressedBytes = archiveBuf.length;
  const compressionRatioPct =
    originalBytes > 0 ? Number((((originalBytes - compressedBytes) / originalBytes) * 100).toFixed(1)) : 0;

  return {
    repoSlug: slug,
    archivePath,
    checksumPath: null,
    archiveSha256,
    compressionMethod,
    fileCountArchived: allFiles.length,
    originalBytes,
    compressedBytes,
    compressionRatioPct,
    originalRemoved
  };
}

/**
 * Non-blocking async extreme compressor (`tar.xz -9e` -> `tar.zst --ultra -22` -> async Node `zlib.gzip level 9`)
 * so concurrent portfolio Lane 4/5 completions never stall the Node.js event loop.
 */
export async function compressRepoBundleExtremeAsync(
  repoBundleDir,
  { removeOriginal = true, preferNative = true } = {}
) {
  const absDir = path.resolve(repoBundleDir);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Cannot compress missing repository bundle directory: ${absDir}`);
  }
  const parentDir = path.dirname(absDir);
  const slug = path.basename(absDir);
  const allFiles = collectFilesRecursive(absDir);
  const originalBytes = allFiles.reduce((s, f) => s + f.size, 0);

  let archivePath = null;
  let compressionMethod = null;

  if (preferNative) {
    const xzCandidate = path.join(parentDir, `${slug}.tar.xz`);
    try {
      const [xzCheck, tarCheck] = await Promise.all([
        spawnAsync('xz', ['--version'], { timeoutMs: 3000 }),
        spawnAsync('tar', ['--version'], { timeoutMs: 3000 })
      ]);
      if (xzCheck.status === 0 && tarCheck.status === 0) {
        const res = await spawnAsync(
          'tar',
          ['-cf', xzCandidate, '-I', 'xz -9e -T0', '-C', parentDir, slug],
          { timeoutMs: 300_000 }
        );
        if (res.status === 0 && fs.existsSync(xzCandidate) && fs.statSync(xzCandidate).size > 32) {
          archivePath = xzCandidate;
          compressionMethod = 'tar.xz (LZMA2 -9e extreme)';
        }
      }
    } catch {
      // fall through
    }
  }

  if (!archivePath && preferNative) {
    const zstCandidate = path.join(parentDir, `${slug}.tar.zst`);
    try {
      const [zstCheck, tarCheck] = await Promise.all([
        spawnAsync('zstd', ['--version'], { timeoutMs: 3000 }),
        spawnAsync('tar', ['--version'], { timeoutMs: 3000 })
      ]);
      if (zstCheck.status === 0 && tarCheck.status === 0) {
        const res = await spawnAsync(
          'tar',
          ['-cf', zstCandidate, '-I', 'zstd --ultra -22 -T0', '-C', parentDir, slug],
          { timeoutMs: 300_000 }
        );
        if (res.status === 0 && fs.existsSync(zstCandidate) && fs.statSync(zstCandidate).size > 32) {
          archivePath = zstCandidate;
          compressionMethod = 'tar.zst (Zstandard --ultra -22)';
        }
      }
    } catch {
      // fall through
    }
  }

  if (!archivePath) {
    const gzCandidate = path.join(parentDir, `${slug}.tar.gz`);
    const tarBuf = buildPosixTarBuffer(absDir, slug);
    const gzBuf = await gzipAsync(tarBuf, { level: zlib.constants.Z_BEST_COMPRESSION, memLevel: 9 });
    await fs.promises.writeFile(gzCandidate, gzBuf);
    archivePath = gzCandidate;
    compressionMethod = 'tar.gz (Node async zlib level 9 Z_BEST_COMPRESSION)';
  }

  const archiveBuf = await fs.promises.readFile(archivePath);
  const isValidMagic =
    (archivePath.endsWith('.tar.xz') && archiveBuf.length >= 6 && archiveBuf[0] === 0xfd && archiveBuf[1] === 0x37 && archiveBuf[2] === 0x7a) ||
    (archivePath.endsWith('.tar.zst') && archiveBuf.length >= 4 && archiveBuf[0] === 0x28 && archiveBuf[1] === 0xb5 && archiveBuf[2] === 0x2f) ||
    (archivePath.endsWith('.tar.gz') && archiveBuf.length >= 2 && archiveBuf[0] === 0x1f && archiveBuf[1] === 0x8b);
  if (!isValidMagic || archiveBuf.length === 0) {
    throw new Error(`Archive integrity verification failed for ${archivePath}; refusing to delete original files.`);
  }

  const archiveSha256 = crypto.createHash('sha256').update(archiveBuf).digest('hex');

  let originalRemoved = false;
  if (removeOriginal) {
    await fs.promises.rm(absDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    originalRemoved = !fs.existsSync(absDir);
  }

  const compressedBytes = archiveBuf.length;
  const compressionRatioPct =
    originalBytes > 0 ? Number((((originalBytes - compressedBytes) / originalBytes) * 100).toFixed(1)) : 0;

  return {
    repoSlug: slug,
    archivePath,
    checksumPath: null,
    archiveSha256,
    compressionMethod,
    fileCountArchived: allFiles.length,
    originalBytes,
    compressedBytes,
    compressionRatioPct,
    originalRemoved
  };
}

function renderTier1ReportMd({
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  findings,
  buildResult,
  modifiedFiles,
  testFiles,
  parentReleaseContext = null
}) {
  const lines = [
    `# Tier 1 PR-Ready Package Report — Quick Wins (\`${repoSlug}\`)`,
    '',
    `> **Developer Quick-Start:** This Tier 1 package contains **ONLY safe, low-risk Quick Wins** (dead dependency removals, same-major minor/patch upgrades, and OpenVEX unreachable attestations). Open a PR directly from \`pr-package/\`, review the table below, verify \`tier-1-build.log\`, and merge first.`,
    ''
  ];

  // 2-Phase Shared Parent POM Release Gate Banner
  if (parentReleaseContext?.parentKey) {
    const isWait = parentReleaseContext.availability === 'WAIT_FOR_UPSTREAM_RELEASE';
    const statusBadge = isWait
      ? `WAIT_FOR_UPSTREAM_RELEASE (\`${parentReleaseContext.parentKey}@${parentReleaseContext.targetVersion}\` — Phase B: merge AFTER Phase A Parent PR publishes to Nexus)`
      : `ALREADY_IN_NEXUS (\`${parentReleaseContext.parentKey}@${parentReleaseContext.targetVersion}\` — Merge Immediately)`;
    lines.push(
      `> **Shared Parent POM Gate:** ${statusBadge}`
    );
    if (isWait && parentReleaseContext.parentKey.includes(':') && parentReleaseContext.targetVersion) {
      const [pg, pa] = parentReleaseContext.parentKey.split(':');
      const relPom = `${pg.replace(/\./g, '/')}/${pa}/${parentReleaseContext.targetVersion}/${pa}-${parentReleaseContext.targetVersion}.pom`;
      lines.push(
        `> **CI Readiness Check:** \`curl -sf "$NEXUS_URL/${relPom}" > /dev/null && echo READY\``
      );
    }
    if ((parentReleaseContext.cleanedStaleOverrides || []).length > 0) {
      lines.push(
        `> **Stale Child Overrides Auto-Scrubbed (${parentReleaseContext.cleanedStaleOverrides.length}):** ${parentReleaseContext.cleanedStaleOverrides.map((c) => `\`${c.file || 'pom.xml'}:${c.propertyName || c.packageKey}\``).join(', ')}`
      );
    }
    lines.push('');
  }

  lines.push(
    '## 0. Tier 1 Metadata & Scope Summary',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | branch \`${branch}\`)`]),
    mdTableRow(['Remediation Scope', 'Dead Dependency Removals (Track B) + Same-Major Minor/Patch Upgrades (Track C) + OpenVEX (Track A)']),
    mdTableRow(['Tier 1 Findings / Build Status', `**${findings.length}** finding(s) | **${buildResult.status}** (exit=\`${buildResult.exitCode}\` | log: [\`tier-1-build.log\`](./tier-1-build.log))`]),
    mdTableRow(['PR-Ready Package Folder', `[\`pr-package/\`](./pr-package/) (${modifiedFiles.length} modified file(s), ${testFiles.length} organized test file(s))`]),
    '',
    '## 1. Detailed Package & Upgrade Change Table (Structured Explanation)',
    '',
    '| Fully Qualified Package Name | Type | Upgrade | Change (From -> To) | CVE IDs | Severity | Structured Change Explanation & Rationale | Status |',
    '| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :---: |'
  );

  if (findings.length > 0) {
    // Group identical packageKey changes cleanly while preserving every CVE ID
    const byPkg = new Map();
    for (const f of findings) {
      const key = `${f.packageKey || '-'}:${f.installedVersion || '-'}->${f.targetVersion || '-'}:${f.track || ''}`;
      if (!byPkg.has(key)) {
        byPkg.set(key, { ...f, cveIds: new Set([f.cveId || f.findingId]) });
      } else {
        byPkg.get(key).cveIds.add(f.cveId || f.findingId);
      }
    }
    for (const row of byPkg.values()) {
      const fromV = row.installedVersion || '-';
      const toV = row.track === TRACKS.DEAD_DEPENDENCY_REMOVAL ? 'REMOVED' : row.targetVersion || 'Unchanged (OpenVEX)';
      const explanation =
        row.track === TRACKS.DEAD_DEPENDENCY_REMOVAL
          ? '5-layer reachability verified zero code/runtime references; safely pruned unused dependency from manifest.'
          : row.track === TRACKS.OPENVEX_NOT_AFFECTED
            ? 'Vulnerable symbol unreachable in execution graph; attested via OpenVEX without mutating runtime code.'
            : `Same-major internal Nexus minor/patch upgrade (\`${fromV} -> ${toV}\`) meeting IQ advisory minimum with zero breaking API changes.`;
      lines.push(
        mdTableRow([
          `\`${row.packageKey || '-'}\``,
          inferDependencyTypeLabel(row),
          inferUpgradeTypeLabel(row),
          `\`${fromV} -> ${toV}\``,
          Array.from(row.cveIds).map((c) => `\`${c}\``).join(', '),
          `**${String(row.severity || 'UNKNOWN').toUpperCase()}**${row.kev ? ' (KEV)' : ''}`,
          explanation,
          `**${row.status || (row.cleared ? 'CLEARED' : 'OPEN')}**`
        ])
      );
    }
  } else {
    lines.push(mdTableRow(['-', '-', 'No Tier 1 quick wins applicable', '-', '-', '-', 'No internal Tier 1 quick-win manifest edits required.', '-']));
  }

  lines.push(
    '',
    '## 2. CVE ID Breakdown (Tier 1)',
    '',
    '| CVE ID | Package (FQN) | Track | Change | Reachability | PR Ready |',
    '| :--- | :--- | :--- | :--- | :--- | :---: |',
    ...(findings.length > 0
      ? findings.map((f) => {
          const toV = f.track === TRACKS.DEAD_DEPENDENCY_REMOVAL ? 'REMOVED' : f.targetVersion || 'OpenVEX';
          return mdTableRow([
            `\`${f.cveId || f.findingId}\``,
            `\`${f.packageKey || '-'}\``,
            `\`${f.track || '-'}\``,
            `\`${f.installedVersion || '-'} -> ${toV}\``,
            `\`${typeof f.reachability === 'object' ? f.reachability?.status || '-' : f.reachability || '-'}\``,
            f.prReady || buildResult.passed ? '**YES**' : '**CHECK**'
          ]);
        })
      : [mdTableRow(['-', '-', '-', '-', '-', '-'])]),
    '',
    '## 3. Modified Files & Artifacts Explanation Table',
    '',
    '| File Path | Category | Package Location | Change Explanation |',
    '| :--- | :--- | :--- | :--- |',
    ...(modifiedFiles.length > 0 || testFiles.length > 0
      ? [
          ...modifiedFiles.map((f) => mdTableRow([`\`${f}\``, 'Manifest / Config', `\`pr-package/modified-files/${f}\``, 'Updated dependency versions / pruned unused dependency for Tier 1 Quick Wins.'])),
          ...testFiles.map((f) => mdTableRow([`\`${f}\``, 'Verification Test', `\`pr-package/tests/tier-1-quick-wins/${f}\``, 'Confirms Tier 1 Quick Wins preserve baseline behavior cleanly.']))
        ]
      : [mdTableRow(['_None_', '-', '`pr-package/changes.patch`', 'No file diffs emitted for Tier 1.'])]),
    '',
    '## 4. Developer Follow-Up Steps (Tier 1)',
    '',
    '| Step | Action | Artifact / Command | Expected Outcome |',
    '| :---: | :--- | :--- | :--- |',
    mdTableRow(['1', 'Create isolated quick-wins branch', '`git checkout -b chore/foss-tier1-quick-wins main`', 'Clean branch off `main`']),
    mdTableRow(['2', 'Apply Tier 1 patch & tests', '`pr-package/changes.patch` + `pr-package/tests/tier-1-quick-wins/`', 'Only Tier 1 manifest/config & test diffs applied']),
    mdTableRow(['3', 'Inspect build log & run local CI', '[`tier-1-build.log`](./tier-1-build.log)', 'Real native build exits `0` (`testsExecuted >= 1`)']),
    mdTableRow(['4', 'Open & merge PR #1 (Quick Wins)', '[`PR_DESCRIPTION.md`](./PR_DESCRIPTION.md)', 'Immediate low-risk vulnerability reduction']),
    ''
  );
  return normalizeMarkdown(lines.join('\n'));
}

function renderTier2ReportMd({
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  tier1Findings,
  tier2Findings,
  tier2Packets,
  tier2AutomationSummary = null,
  testSynthesisStatus = 'NOT_REQUIRED',
  buildResult,
  sdlcContext,
  modifiedFiles,
  testFiles
}) {
  const lines = [
    `# Tier 2 PR-Ready Package Report — Track D Major Upgrades (\`${repoSlug}\`)`,
    '',
    `> **Developer Quick-Start (Cumulative with Tier 1):** This Tier 2 PR-ready package **ALREADY INCLUDES ALL ${tier1Findings.length} Tier 1 Quick-Win fix(es)** PLUS **${tier2Findings.length} Track D Major Version Upgrade(s)** with call-site line-level surrounding code, library major-upgrade failure modes, retired-method code adaptations, Confluence architecture context, and richly commented SOTA tests. Tackle this PR separately from Tier 3 (No-Fix/EOL).`,
    '',
    '## 0. Tier 2 Metadata & Cumulative Scope Summary',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | branch \`${branch}\`)`]),
    mdTableRow(['Cumulative Baseline', `Includes ALL **${tier1Findings.length}** Tier 1 Quick-Win fix(es) inside \`pr-package/\``]),
    mdTableRow(['Track D Major Items / Build Status', `**${tier2Findings.length}** finding(s) | **${buildResult.status}** (exit=\`${buildResult.exitCode}\` | log: [\`tier-2-build.log\`](./tier-2-build.log))`]),
    mdTableRow(['Test Synthesis Status (`Principle #10 / GR-010v2`)', `**${testSynthesisStatus}** (Zero static templates; ${testFiles.length} organized LLM-synthesized test file(s))`]),
    ...(tier2AutomationSummary
      ? [
          mdTableRow([
            'Computation-First vs. Inference ROI',
            `${tier2AutomationSummary.deterministicCodemodMatches} deterministic Tier-0.5/distilled codemod match(es) (\`0\` tokens) | ${tier2AutomationSummary.llmInvocations} bounded LLM remediation call(s)`
          ])
        ]
      : []),
    mdTableRow(['Context & PR-Ready Package', `[\`tier-2-llm-context.json\`](./tier-2-llm-context.json) | [\`pr-package/\`](./pr-package/) (${modifiedFiles.length} modified file(s), ${testFiles.length} test file(s))`]),
    '',
    '## 1. Track D Major Upgrade & CVE ID Breakdown Table',
    '',
    '| CVE ID | Fully Qualified Package Name | Type | Upgrade | Change (From -> To) | Severity | Failure Modes | Retired Methods | Structured Change Summary | Status |',
    '| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: |'
  ];

  if (tier2Findings.length > 0) {
    for (const f of tier2Findings) {
      const pkt = tier2Packets.find((p) => p.cveId === (f.cveId || f.findingId));
      const retiredNames = (pkt?.retiredMethods || []).slice(0, 2).map((r) => `\`${r.symbol}\``).join(', ');
      const changeSummary = retiredNames
        ? `Major upgrade with call-site adaptation for retired/changed API (${retiredNames}) + SOTA parity tests.`
        : `Major version upgrade (\`${f.installedVersion || '-'} -> ${f.targetVersion || '?'}\`) guarded by call-site failure-mode parity tests.`;
      lines.push(
        mdTableRow([
          `\`${f.cveId || f.findingId}\``,
          `\`${f.packageKey || '-'}\``,
          inferDependencyTypeLabel(f),
          'Upgrade (Major)',
          `\`${f.installedVersion || '-'} -> ${f.targetVersion || '?'}\``,
          `**${String(f.severity || 'UNKNOWN').toUpperCase()}**${f.kev ? ' (KEV)' : ''}`,
          String(pkt?.failureModes?.length ?? 0),
          String(pkt?.retiredMethods?.length ?? 0),
          changeSummary,
          `**${f.status || 'MAJOR_UPGRADE_READY'}**`
        ])
      );
    }
  } else {
    lines.push(mdTableRow(['-', '-', '-', 'No Track D major upgrades', '-', '-', '0', '0', 'No internal Track D major upgrades required.', '-']));
  }

  lines.push(
    '',
    '## 2. Structured Code, Call-Site & Retired-Method Change Explanation Table',
    '',
    '| CVE ID | Package & Version Change | Impacted Call-Site(s) | Retired / Changed API | Concrete Code Change Explanation | Before -> After Snippet |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |'
  );
  let emittedStructuredChangeRows = 0;
  for (const pkt of tier2Packets) {
    const csList = (pkt.callSites || []).slice(0, 3).map((cs) => `\`${cs.file}:${cs.line || '?'}\``).join(', ') || 'Manifest / transitive';
    if ((pkt.retiredMethods || []).length > 0) {
      for (const rm of pkt.retiredMethods) {
        const beforeAfter =
          rm.codeExampleBefore && rm.codeExampleAfter
            ? `\`${rm.codeExampleBefore.replace(/\n/g, ' ')}\` -> \`${rm.codeExampleAfter.replace(/\n/g, ' ')}\``
            : '-';
        lines.push(
          mdTableRow([
            `\`${pkt.cveId}\``,
            `\`${pkt.packageKey}\` (\`${pkt.installedVersion || '?'} -> ${pkt.targetVersion || '?'}\`)`,
            csList,
            `\`${rm.symbol}\` (\`${rm.changeKind}\`)`,
            `${rm.reason} Fix: ${rm.concreteFixStrategy}`,
            beforeAfter
          ])
        );
        emittedStructuredChangeRows += 1;
      }
    } else {
      lines.push(
        mdTableRow([
          `\`${pkt.cveId}\``,
          `\`${pkt.packageKey}\` (\`${pkt.installedVersion || '?'} -> ${pkt.targetVersion || '?'}\`)`,
          csList,
          'None detected statically',
          'Updated dependency version & synthesized call-site behavioral parity tests covering major-upgrade failure modes.',
          '-'
        ])
      );
      emittedStructuredChangeRows += 1;
    }
  }
  if (emittedStructuredChangeRows === 0) {
    lines.push(mdTableRow(['-', 'No Track D code adaptations', '-', '-', '-', '-']));
  }

  if (sdlcContext && ((sdlcContext.confluencePages || []).length > 0 || (sdlcContext.sdlcDirectives || []).length > 0)) {
    lines.push(
      '',
      '## 3. Repository Confluence Architecture & SDLC Context Table',
      '',
      '| Source / Document | Architecture / SDLC Directive | Reference |',
      '| :--- | :--- | :--- |'
    );
    for (const p of (sdlcContext.confluencePages || []).slice(0, 5)) {
      lines.push(mdTableRow([`**${p.title || 'Confluence Page'}**`, String(p.excerpt || p.summary || 'See architecture page').slice(0, 260), p.url || '-']));
    }
    for (const d of (sdlcContext.sdlcDirectives || []).slice(0, 6)) {
      lines.push(mdTableRow(['SDLC Directive', String(d), '`Agent.md` / Confluence']));
    }
  }

  lines.push('', '## 4. Per-CVE Failure Modes & Call-Site Surrounding Code', '');
  if (tier2Packets.length === 0) {
    lines.push('| CVE ID | Notes |', '| :--- | :--- |', mdTableRow(['-', 'No Track D major upgrades required in this repository.']));
  } else {
    for (const pkt of tier2Packets) {
      lines.push(`### \`${pkt.cveId}\` — \`${pkt.packageKey}\` (\`${pkt.installedVersion || '?'} -> ${pkt.targetVersion || '?'}\`)`, '');
      if ((pkt.failureModes || []).length > 0) {
        lines.push('#### Library CVE Major-Upgrade Failure Modes', '');
        lines.push('| Code | Severity | Category | Failure Mechanism & Required Test Assertion |');
        lines.push('| :--- | :---: | :--- | :--- |');
        for (const fm of pkt.failureModes) {
          lines.push(
            mdTableRow([
              `\`${fm.code}\``,
              `**${fm.severity}**`,
              `\`${fm.category}\``,
              `${fm.concreteFailureMechanism} *(Assert: ${(fm.mustAssert || [])[0] || 'behavioral parity'})*`
            ])
          );
        }
        lines.push('');
      }
      if ((pkt.callSites || []).length > 0) {
        lines.push('#### Original Call-Site Line-Level Surrounding Context', '');
        for (const cs of pkt.callSites.slice(0, 4)) {
          lines.push(`- **\`${cs.file}:${cs.line || '?'}\`** in \`${cs.enclosingMethod || 'method'}\` -> \`${cs.exactCallText || cs.libraryCall || ''}\``);
          if (cs.surroundingCodeWithLines || cs.snippet) {
            lines.push('```', String(cs.surroundingCodeWithLines || cs.snippet).slice(0, 1200), '```');
          }
        }
        lines.push('');
      }
    }
  }

  lines.push(
    '## 5. Developer Follow-Up Steps (Tier 2 — Major Upgrades)',
    '',
    '| Step | Action | Artifact / Command | Expected Outcome |',
    '| :---: | :--- | :--- | :--- |',
    mdTableRow(['1', 'Create Tier 2 major-upgrade branch', '`git checkout -b feat/foss-tier2-major-upgrades main`', 'Clean branch ready for cumulative Tier 1 + Track D patch']),
    mdTableRow(['2', 'Review structured change table & SOTA tests', 'Section 2 table + `pr-package/tests/tier-2-track-d-major/`', 'Retired-method fixes and behavioral parity confirmed']),
    mdTableRow(['3', 'Verify isolated build & CI gate', '[`tier-2-build.log`](./tier-2-build.log) + `cli.mjs ci-gate`', 'Real build exits `0` with all parity checks green']),
    mdTableRow(['4', 'Request Tech Lead & QA sign-off', '[`PR_DESCRIPTION.md`](./PR_DESCRIPTION.md)', 'Approved production rollout for major version upgrades']),
    ''
  );
  return normalizeMarkdown(lines.join('\n'));
}

function renderTier3ReportMd({
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  tier1Findings,
  tier3Findings,
  tier3Strategies,
  testSynthesisStatus = 'NOT_REQUIRED',
  buildResult,
  modifiedFiles,
  testFiles
}) {
  const lines = [
    `# Tier 3 PR-Ready Package Report — No-Fix & EOL Track E (\`${repoSlug}\`)`,
    '',
    `> **Developer Quick-Start (Includes Tier 1 ONLY — Excludes Tier 2):** This Tier 3 package **INCLUDES ALL ${tier1Findings.length} Tier 1 Quick-Win fix(es)** and **INTENTIONALLY EXCLUDES Tier 2 Major Upgrades** so No-Fix / EOL library removal or replacement can be reviewed and merged independently without cross-contamination.`,
    '',
    '## 0. Tier 3 Metadata & Isolation Summary',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | branch \`${branch}\`)`]),
    mdTableRow(['Isolation Guarantee', `Includes Tier 1 Fixes (**${tier1Findings.length}** item(s)) | **Excludes Tier 2** Major Upgrades (Isolated)`]),
    mdTableRow(['Track E No-Fix / EOL Items', `**${tier3Findings.length}** finding(s) | Isolated Build Status: **${buildResult.status}** (exit=\`${buildResult.exitCode}\` | log: [\`tier-3-build.log\`](./tier-3-build.log))`]),
    mdTableRow(['Test Synthesis Status (`Principle #10 / GR-010v2`)', `**${testSynthesisStatus}** (Zero static templates; ${testFiles.length} organized seam/removal test file(s))`]),
    mdTableRow(['Strategy & PR-Ready Package', `[\`tier-3-strategy.json\`](./tier-3-strategy.json) | [\`pr-package/\`](./pr-package/) (${modifiedFiles.length} modified file(s), ${testFiles.length} test file(s))`]),
    '',
    '## 1. Track E No-Fix / EOL CVE ID Breakdown & Remove-or-Replace Table',
    '',
    '| CVE ID | Fully Qualified Package Name | Type | Current Version | Severity | Recommended Strategy | Interim Virtual Patches | Status |',
    '| :--- | :--- | :--- | :--- | :---: | :--- | :--- | :---: |'
  ];

  if (tier3Findings.length > 0) {
    for (const f of tier3Findings) {
      const strat = tier3Strategies.find((s) => s.cveId === (f.cveId || f.findingId));
      lines.push(
        mdTableRow([
          `\`${f.cveId || f.findingId}\``,
          `\`${f.packageKey || '-'}\``,
          inferDependencyTypeLabel(f),
          `\`${f.installedVersion || '-'}\``,
          `**${String(f.severity || 'UNKNOWN').toUpperCase()}**${f.kev ? ' (KEV)' : ''}`,
          strat?.recommendedStrategy || 'Option 1: Replace behind micro-seam wrapper (GR-008)',
          (strat?.virtualPatches?.shims || []).map((s) => `\`${s.kind}\``).join(', ') || '-',
          `**${f.status || 'PROPOSAL_READY_GR008'}**`
        ])
      );
    }
  } else {
    lines.push(mdTableRow(['-', '-', '-', '-', '-', 'No Track E No-Fix/EOL items', '-', '-']));
  }

  lines.push(
    '',
    '## 2. Structured Remove-or-Replace Change Explanation Table',
    '',
    '| CVE ID | Package & Version | Impacted Call-Sites | Remove vs. Replace Assessment | Recommended Path (`GR-008`) | Interim Virtual Patch / Seam Change | External Fix (Record-Only — NOT Applied) |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
  );
  if (tier3Strategies.length === 0) {
    lines.push(mdTableRow(['-', 'No Track E No-Fix/EOL items', '-', '-', '-', '-', '-']));
  } else {
    for (const st of tier3Strategies) {
      const extInfo =
        st.externalFixVersion || st.externalFixUrl
          ? `${st.externalFixVersion ? `\`${st.externalFixVersion}\`` : 'Ref'}${st.externalFixUrl ? ` ([Link](${st.externalFixUrl}))` : ''} *(Record-Only)*`
          : '-';
      const csText = (st.callSites || []).length > 0 ? st.callSites.map((c) => `\`${c}\``).join(', ') : 'None statically detected';
      const shimsText = (st.virtualPatches?.shims || []).length > 0
        ? st.virtualPatches.shims.map((s) => `\`${s.kind}\``).join(', ') + ' (`pr-package/virtual-patches/`)'
        : 'Micro-seam wrapper prep';
      lines.push(
        mdTableRow([
          `\`${st.cveId}\``,
          `\`${st.packageKey}@${st.installedVersion || '?'}\``,
          csText,
          st.removeVsReplaceAnalysis || 'Requires human-approved remove or micro-seam replacement plan.',
          st.recommendedStrategy || 'Option 1: Replace behind micro-seam wrapper',
          shimsText,
          extInfo
        ])
      );
    }
  }

  lines.push(
    '',
    '## 3. Developer & Architect Follow-Up Steps (Tier 3 — No-Fix / EOL)',
    '',
    '| Step | Action | Artifact / Command | Expected Outcome |',
    '| :---: | :--- | :--- | :--- |',
    mdTableRow(['1', 'Create isolated Tier 3 branch', '`git checkout -b chore/foss-tier3-nofix-eol main`', 'Bundles Tier 1 Quick Wins ONLY (**Excludes Tier 2**)']),
    mdTableRow(['2', 'Obtain Tech Lead / Architect & AppSec sign-off', 'Section 2 table + `tier-3-strategy.json`', 'Approved Option 1–5 (`GR-008`) before invasive replacement']),
    mdTableRow(['3', 'Deploy interim compensating controls if urgent', '`pr-package/virtual-patches/`', 'Immediate runtime protection while replacement proceeds']),
    mdTableRow(['4', 'Verify seam tests & isolated Tier 3 build', '`pr-package/tests/tier-3-track-e-nofix-eol/` + [`tier-3-build.log`](./tier-3-build.log)', 'Wire-contract behavioral parity verified']),
    ''
  );
  return normalizeMarkdown(lines.join('\n'));
}

function renderTierPrDescriptionMd({
  tierNumber,
  tierLabel,
  scopeNote,
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  findings = [],
  includedTier1Count = 0,
  excludesTier2 = false,
  buildResult,
  buildLogFile,
  reportFile,
  modifiedFiles = [],
  testFiles = [],
  virtualPatchFiles = [],
  testSynthesisStatus = 'NOT_REQUIRED',
  parentReleaseContext = null
}) {
  const lines = [
    `## Pull Request Description — ${tierLabel} (\`${repoSlug}\`)`,
    '',
    `> **Copy-Paste Ready PR Description:** Structured in table format per Architecture Principle #13 to highlight every dependency change, modified file, and verification gate at a glance.`,
    '',
    '### 1. PR Metadata & Scope Isolation',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | base \`${branch}\`)`]),
    mdTableRow(['Remediation Tier', `**${tierLabel}**`]),
    mdTableRow(['Scope & Isolation Guarantee', scopeNote]),
    ...(tierNumber === 2
      ? [mdTableRow(['Cumulative Baseline', `Includes all **${includedTier1Count}** Tier 1 Quick-Win fix(es)`])]
      : []),
    ...(tierNumber === 3
      ? [
          mdTableRow([
            'Isolation Boundary',
            `Includes all **${includedTier1Count}** Tier 1 Quick-Win fix(es); **${excludesTier2 ? 'STRICTLY EXCLUDES Tier 2 Major Upgrades' : 'Isolated'}**`
          ])
        ]
      : []),
    ...(parentReleaseContext?.parentKey
      ? [
          mdTableRow([
            'Shared Parent POM Gate',
            `\`${parentReleaseContext.parentKey}@${parentReleaseContext.targetVersion}\` (**${parentReleaseContext.availability || 'CHECK'}**)`
          ])
        ]
      : []),
    mdTableRow(['Detailed Tier Report', `[\`${reportFile}\`](./${reportFile})`]),
    mdTableRow(['Isolated Build Log', `[\`${buildLogFile}\`](./${buildLogFile})`]),
    '',
    '### 2. Summary of Vulnerability & Dependency Changes',
    ''
  ];

  if (tierNumber === 3) {
    lines.push(
      '| CVE ID | Fully Qualified Package Name | Type | Installed | Action / Strategy | External Fix (Record-Only — NOT Applied) | Severity | Status |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |'
    );
    if (findings.length > 0) {
      for (const f of findings) {
        const extVer = !f.targetVersion
          ? f.externalFixVersion || f.detail?.nexusReconciliation?.externalFixVersion || f.nexusReconciliation?.externalFixVersion || null
          : null;
        const extUrl = !f.targetVersion
          ? f.externalFixUrl || f.detail?.nexusReconciliation?.externalFixUrl || f.nexusReconciliation?.externalFixUrl || null
          : null;
        const extCell = extVer ? (extUrl ? `[\`${extVer}\`](${extUrl})` : `\`${extVer}\``) : extUrl ? `[Ref](${extUrl})` : '-';
        lines.push(
          mdTableRow([
            `\`${f.cveId || f.findingId}\``,
            `\`${f.packageKey || '-'}\``,
            inferDependencyTypeLabel(f),
            `\`${f.installedVersion || '-'}\``,
            'Track E Remove / Replace Proposal (`GR-008`)',
            extCell,
            `**${String(f.severity || 'UNKNOWN').toUpperCase()}**${f.kev ? ' (KEV)' : ''}`,
            `**${f.status || 'PROPOSAL_READY_GR008'}**`
          ])
        );
      }
    } else {
      lines.push(mdTableRow(['-', '-', '-', '-', 'No Tier 3 No-Fix / EOL items', '-', '-', '-']));
    }
  } else {
    lines.push(
      '| Fully Qualified Package Name | Type | Upgrade / Action | Change (From -> To) | CVE IDs | Severity | Status |',
      '| :--- | :--- | :--- | :--- | :--- | :---: | :---: |'
    );
    if (findings.length > 0) {
      const byPkg = new Map();
      for (const f of findings) {
        const key = `${f.packageKey || '-'}:${f.installedVersion || '-'}->${f.targetVersion || '-'}:${f.track || ''}`;
        if (!byPkg.has(key)) byPkg.set(key, { ...f, cveIds: new Set([f.cveId || f.findingId]) });
        else byPkg.get(key).cveIds.add(f.cveId || f.findingId);
      }
      for (const row of byPkg.values()) {
        const toV =
          row.track === TRACKS.DEAD_DEPENDENCY_REMOVAL
            ? 'REMOVED'
            : row.targetVersion || 'Unchanged (OpenVEX)';
        lines.push(
          mdTableRow([
            `\`${row.packageKey || '-'}\``,
            inferDependencyTypeLabel(row),
            inferUpgradeTypeLabel(row),
            `\`${row.installedVersion || '-'} -> ${toV}\``,
            Array.from(row.cveIds)
              .map((c) => `\`${c}\``)
              .join(', '),
            `**${String(row.severity || 'UNKNOWN').toUpperCase()}**${row.kev ? ' (KEV)' : ''}`,
            `**${row.status || (row.cleared ? 'CLEARED' : 'OPEN')}**`
          ])
        );
      }
    } else {
      lines.push(mdTableRow(['-', '-', `No Tier ${tierNumber} changes applicable`, '-', '-', '-', '-']));
    }
  }

  lines.push(
    '',
    '### 3. Changed Files & Artifacts Table',
    '',
    '| Category | File Path | Package Location |',
    '| :--- | :--- | :--- |'
  );
  const fileRows = [
    ...modifiedFiles.map((f) => ['Modified Source / Manifest', `\`${f}\``, `\`pr-package/modified-files/${f}\``]),
    ...testFiles.map((f) => ['Behavioral Parity Test', `\`${f}\``, `\`pr-package/tests/...\``]),
    ...virtualPatchFiles.map((f) => ['Interim Virtual-Patch Shim', `\`${f}\``, `\`pr-package/virtual-patches/${f}\``])
  ];
  if (fileRows.length > 0) {
    for (const r of fileRows) lines.push(mdTableRow(r));
  } else {
    lines.push(mdTableRow(['_None_', '_No file diffs in this tier_', '`pr-package/changes.patch`']));
  }

  lines.push(
    '',
    '### 4. Verification, Build & Guardrail Gates',
    '',
    '| Gate / Verification Check | Status | Evidence / Notes |',
    '| :--- | :---: | :--- |',
    mdTableRow([
      'Isolated Tier Native Build & Tests (`STOP-003`)',
      buildResult.passed ? '**PASS**' : '**CHECK**',
      `Status: \`${buildResult.status}\` (exit=\`${buildResult.exitCode}\`, log: [\`${buildLogFile}\`](./${buildLogFile}))`
    ]),
    mdTableRow([
      'Context-Backed LLM Test Synthesis (`Principle #10 / GR-010v2`)',
      /FAILED/i.test(String(testSynthesisStatus)) ? '**BLOCK**' : '**PASS**',
      `${testSynthesisStatus} (${testFiles.length} organized test file(s); zero static templates)`
    ]),
    mdTableRow([
      'Minimal-Impact Blast Radius (`GR-005`)',
      modifiedFiles.length <= 5 * Math.max(1, findings.length) ? '**PASS**' : '**CHECK**',
      `${modifiedFiles.length} modified file(s); zero unsolicited MVC refactoring`
    ]),
    mdTableRow([
      'Internal-First & Record-Only External Policy (`GR-009`)',
      '**PASS**',
      'Only non-quarantined, >= 3m EOL internal versions applied; external fixes strictly record-only'
    ]),
    '',
    '### 5. Reviewer Sign-Off Checklist (HITL)',
    '- [ ] Reviewed dependency/version change table and `pr-package/changes.patch`',
    `- [ ] Verified isolated build log (\`${buildLogFile}\`) and CI pipeline green`,
    ...(tierNumber === 2 ? ['- [ ] Verified Track D breaking API adaptations, retired-method fixes & SOTA parity tests'] : []),
    ...(tierNumber === 3 ? ['- [ ] Confirmed Tech Lead / Architect & AppSec sign-off on Track E Option 1–5 (`GR-008`)'] : []),
    ''
  );
  return normalizeMarkdown(lines.join('\n'));
}

function extractExternalTierMeta(f) {
  const nr = f?.detail?.nexusReconciliation || f?.nexusReconciliation || {};
  const isExternalOnly = Boolean(
    !f?.targetVersion &&
      (f?.externalFixRecordOnly ||
        nr.externalFixRecordOnly ||
        f?.externalLatestMinorVersion ||
        f?.externalLatestMajorVersion ||
        nr.externalLatestMinorVersion ||
        nr.externalLatestMajorVersion ||
        f?.externalFixVersion ||
        nr.externalFixVersion)
  );
  if (!isExternalOnly) return { isExternalOnly: false, externalTierCategory: 'NONE' };

  const installedVersion = f?.installedVersion || '-';
  const iqMinFixVersion = f?.iqMinFixVersion || nr.iqMinFixVersion || nr.advisoryMinRequirement || '-';
  const internalLatestMinorVersion = f?.internalLatestMinorVersion || nr.internalLatestMinorVersion || nr.latestInternalSameMajorVersion || 'None';
  const internalLatestMajorVersion = f?.internalLatestMajorVersion || nr.internalLatestMajorVersion || 'None';
  const externalLatestMinorVersion = f?.externalLatestMinorVersion || nr.externalLatestMinorVersion || null;
  const externalLatestMajorVersion = f?.externalLatestMajorVersion || nr.externalLatestMajorVersion || null;
  const externalMinorPackageUrl = f?.externalMinorPackageUrl || nr.externalMinorPackageUrl || null;
  const externalMajorPackageUrl = f?.externalMajorPackageUrl || nr.externalMajorPackageUrl || null;
  const externalFixVersion = f?.externalFixVersion || nr.externalFixVersion || externalLatestMinorVersion || externalLatestMajorVersion || null;
  const externalFixUrl = f?.externalFixUrl || nr.externalFixUrl || externalMinorPackageUrl || externalMajorPackageUrl || null;
  const externalTierCategory =
    f?.externalTierCategory ||
    nr.externalTierCategory ||
    (externalLatestMinorVersion ? 'EXTERNAL_QUICK_WIN' : externalLatestMajorVersion ? 'EXTERNAL_TRACK_D_MAJOR' : 'EXTERNAL_TRACK_E_NOFIX_EOL');
  const triageReasoning = Array.isArray(f?.triageReasoning)
    ? f.triageReasoning
    : Array.isArray(nr.triageReasoning)
      ? nr.triageReasoning
      : [];

  return {
    isExternalOnly: true,
    cveId: f?.cveId || f?.findingId || 'UNKNOWN',
    packageKey: f?.packageKey || f?.resourceKey || '-',
    severity: String(f?.severity || 'UNKNOWN').toUpperCase(),
    kev: Boolean(f?.kev),
    installedVersion,
    iqMinFixVersion,
    internalLatestMinorVersion,
    internalLatestMajorVersion,
    externalLatestMinorVersion,
    externalLatestMajorVersion,
    externalMinorPackageUrl,
    externalMajorPackageUrl,
    externalFixVersion,
    externalFixUrl,
    externalTierCategory,
    triageReasoning
  };
}

function renderExternalTier8ColTable(rows = []) {
  const out = [
    '| CVE ID | Package (FQN) | Installed | IQ Target Fixed | Latest Minor (Internal) | Latest Major (Internal) | Latest Minor (External) | Latest Major (External) | External Minor URL | External Major URL |',
    '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |'
  ];
  if (rows.length === 0) {
    out.push(mdTableRow(['-', 'None in this external tier', '-', '-', '-', '-', '-', '-', '-', '-']));
    return out;
  }
  for (const r of rows) {
    out.push(
      mdTableRow([
        `\`${r.cveId}\``,
        `\`${r.packageKey}\``,
        `\`${r.installedVersion}\``,
        `\`${r.iqMinFixVersion}\``,
        `\`${r.internalLatestMinorVersion}\``,
        `\`${r.internalLatestMajorVersion}\``,
        r.externalLatestMinorVersion ? `\`${r.externalLatestMinorVersion}\`` : '-',
        r.externalLatestMajorVersion ? `\`${r.externalLatestMajorVersion}\`` : '-',
        r.externalMinorPackageUrl ? `[Minor Pkg](${r.externalMinorPackageUrl})` : '-',
        r.externalMajorPackageUrl ? `[Major Pkg](${r.externalMajorPackageUrl})` : '-'
      ])
    );
  }
  return out;
}

function renderDedicatedExternalTierReportMd({
  tierKey,
  tierTitle,
  scopeSummary,
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  items = [],
  nextSteps = []
}) {
  const lines = [
    `# ${tierTitle} (\`${repoSlug}\`)`,
    '',
    `> **STRICT INTERNAL-FIRST & RECORD-ONLY POLICY (\`Principle #2 / GR-009\`):** Every item in \`${tierKey}/\` was queried from external public upstream registries **ONLY** after confirming that NO non-quarantined, EOL-safe version across ALL configured internal Nexus/Artifactory servers met the Sonatype IQ advisory minimum fix requirement. **NONE of these external versions have been applied to Tier 1, Tier 2, or Tier 3 manifests/code.**`,
    '',
    '## 0. External Tier Metadata Summary',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | branch \`${branch}\`)`]),
    mdTableRow(['External Tier & Scope', `\`${tierKey}\` — ${scopeSummary}`]),
    mdTableRow(['Findings / Mutation Policy', `**${items.length}** finding(s) | Applied to Repo: **NO (Strictly Record-Only)**`]),
    mdTableRow(['Onboarding Artifacts', '[`external-onboarding-manifest.json`](./external-onboarding-manifest.json) | [`PR_DESCRIPTION.md`](./PR_DESCRIPTION.md)']),
    '',
    '## 1. Complete 8-Column Internal vs. External Version & URL Matrix',
    '',
    ...renderExternalTier8ColTable(items),
    '',
    '## 2. Structured Triage Reasoning & External Change Explanation Table',
    '',
    '| CVE ID | Package (FQN) | Category | Decision Stage | Decision | Structured Explanation (Why Internal Missed IQ Minimum & Next Step) |',
    '| :--- | :--- | :--- | :--- | :---: | :--- |'
  ];

  if (items.length === 0) {
    lines.push(mdTableRow(['-', `Zero \`${tierKey}\` findings`, '`NONE`', 'INTERNAL_SATISFIED', '**PASS**', 'Internal Nexus/Artifactory satisfied all qualifying advisories in this category.']));
  } else {
    for (const item of items) {
      if (item.triageReasoning.length > 0) {
        for (const step of item.triageReasoning) {
          lines.push(
            mdTableRow([
              `\`${item.cveId}\``,
              `\`${item.packageKey}\``,
              `\`${item.externalTierCategory}\``,
              `\`${step.stage}\``,
              `**${step.decision}**`,
              step.detail
            ])
          );
        }
      } else {
        lines.push(
          mdTableRow([
            `\`${item.cveId}\``,
            `\`${item.packageKey}\``,
            `\`${item.externalTierCategory}\``,
            '`EXTERNAL_RECORD_ONLY_GATE`',
            '**RECORD_ONLY**',
            `Internal Nexus lacked a qualifying version for IQ target \`${item.iqMinFixVersion}\`; recorded external minor=\`${item.externalLatestMinorVersion || 'none'}\`, major=\`${item.externalLatestMajorVersion || 'none'}\` strictly as record-only.`
          ])
        );
      }
    }
  }

  lines.push(
    '',
    `## 3. Developer & Platform Ops Follow-Up Steps (\`${tierKey}\`)`,
    '',
    '| Step | Action |',
    '| :---: | :--- |',
    ...nextSteps.map((s, idx) => mdTableRow([String(idx + 1), String(s).replace(/^\d+\.\s*/, '')])),
    ''
  );
  return normalizeMarkdown(lines.join('\n'));
}

function renderDedicatedExternalTierPrDescriptionMd({
  tierKey,
  tierTitle,
  reportFile,
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  items = []
}) {
  const lines = [
    `## Nexus Onboarding & Governance Ticket — ${tierTitle} (\`${repoSlug}\`)`,
    '',
    `> **STRICTLY RECORD-ONLY (ZERO CODE / MANIFEST MUTATIONS):** Every row below belongs strictly to \`${tierKey}/\` and was verified absent or quarantined across internal Nexus registries relative to the Sonatype IQ advisory minimum fix requirement. Mirror or unblock these artifacts internally before opening a remediation PR.`,
    '',
    '### 1. Request Metadata',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | base \`${branch}\`)`]),
    mdTableRow(['External Tier Folder', `\`${tierKey}/\``]),
    mdTableRow(['Isolation Guarantee', '**Zero edits applied to Tier 1 / Tier 2 / Tier 3 manifests or source files**']),
    mdTableRow(['Detailed Report', `[\`${reportFile}\`](./${reportFile})`]),
    mdTableRow(['Machine-Readable Manifest', '[`external-onboarding-manifest.json`](./external-onboarding-manifest.json)']),
    '',
    '### 2. Complete 8-Column Internal vs. External Version & URL Matrix',
    '',
    ...renderExternalTier8ColTable(items),
    '',
    '### 3. Governance Sign-Off Checklist',
    '- [ ] Verified external upstream artifact provenance & checksums before internal Nexus import',
    '- [ ] Confirmed Sonatype IQ Firewall policy clearance for mirrored version(s)',
    ...(tierKey === 'track-D-external'
      ? ['- [ ] Scheduled Track D major-upgrade impact review & LLM SOTA behavioral-parity test synthesis once mirrored internally']
      : ['- [ ] Re-ran `foss-remediator` post-import to auto-promote into Tier 1 Quick Wins with verified native build']),
    ''
  ];
  return normalizeMarkdown(lines.join('\n'));
}

function renderRepoTieredGuideMd({ repoSlug, gitRepoUrl, ecosystem, branch, snapshotDate, findings, t1, t2, t3, qwExt, tdExt, excelFileName }) {
  const lines = [
    `# Repository Tiered PR-Ready Remediation Guide — \`${repoSlug}\``,
    '',
    '## 0. Repository & Deliverable Metadata',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Git Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | branch \`${branch}\` | date \`${snapshotDate}\`)`]),
    mdTableRow(['Excel CVE ID Breakdown', `[\`${excelFileName}\`](./${excelFileName})`]),
    mdTableRow(['Internal File Checksums', '[`manifest.sha256`](./manifest.sha256) *(no external `archive.sha256` sidecar written)*']),
    '',
    '## 1. Tiered PR-Ready & External-Sourced Delivery Matrix',
    '',
    '| Tier | Folder | Scope & Inheritance | CVEs | Isolated Build Status | Build Log | PR Description (Table) | Detailed Report |',
    '| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- |',
    mdTableRow([
      '**Tier 1**',
      '[`tier-1-quick-wins/`](./tier-1-quick-wins/)',
      'Internal Dead Dependency Removals + Minor/Patch Upgrades + OpenVEX (Quick Wins ONLY)',
      String(t1.findings.length),
      `**${t1.buildStatus}**`,
      '[`tier-1-build.log`](./tier-1-quick-wins/tier-1-build.log)',
      '[`PR_DESCRIPTION.md`](./tier-1-quick-wins/PR_DESCRIPTION.md)',
      '[`TIER_1_QUICK_WINS_REPORT.md`](./tier-1-quick-wins/TIER_1_QUICK_WINS_REPORT.md)'
    ]),
    mdTableRow([
      '**Tier 2**',
      '[`tier-2-track-d-major/`](./tier-2-track-d-major/)',
      '**Tier 1 fixes** + Internal Track D Major Upgrades, Retired-Method Fixes & SOTA Tests',
      String(t2.findings.length),
      `**${t2.buildStatus}**`,
      '[`tier-2-build.log`](./tier-2-track-d-major/tier-2-build.log)',
      '[`PR_DESCRIPTION.md`](./tier-2-track-d-major/PR_DESCRIPTION.md)',
      '[`TIER_2_TRACK_D_MAJOR_REPORT.md`](./tier-2-track-d-major/TIER_2_TRACK_D_MAJOR_REPORT.md)'
    ]),
    mdTableRow([
      '**Tier 3**',
      '[`tier-3-track-e-nofix-eol/`](./tier-3-track-e-nofix-eol/)',
      '**Tier 1 fixes** + Track E No-Fix/EOL Strategy & Shims (**Excludes Tier 2**)',
      String(t3.findings.length),
      `**${t3.buildStatus}**`,
      '[`tier-3-build.log`](./tier-3-track-e-nofix-eol/tier-3-build.log)',
      '[`PR_DESCRIPTION.md`](./tier-3-track-e-nofix-eol/PR_DESCRIPTION.md)',
      '[`TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`](./tier-3-track-e-nofix-eol/TIER_3_TRACK_E_NOFIX_EOL_REPORT.md)'
    ]),
    mdTableRow([
      '**`quick-wins-external`**',
      '[`quick-wins-external/`](./quick-wins-external/)',
      '**Record-Only External Quick Wins** (Same-Major Minor/Patch missing internally — **NOT Applied**; Nexus mirror onboarding)',
      String(qwExt?.items?.length || 0),
      '**RECORD_ONLY_NOT_APPLIED**',
      '-',
      '[`PR_DESCRIPTION.md`](./quick-wins-external/PR_DESCRIPTION.md)',
      '[`QUICK_WINS_EXTERNAL_REPORT.md`](./quick-wins-external/QUICK_WINS_EXTERNAL_REPORT.md)'
    ]),
    mdTableRow([
      '**`track-D-external`**',
      '[`track-D-external/`](./track-D-external/)',
      '**Record-Only External Track D Major** (Major upgrades missing internally — **NOT Applied**; Nexus mirror + Track D planning)',
      String(tdExt?.items?.length || 0),
      '**RECORD_ONLY_NOT_APPLIED**',
      '-',
      '[`PR_DESCRIPTION.md`](./track-D-external/PR_DESCRIPTION.md)',
      '[`TRACK_D_EXTERNAL_REPORT.md`](./track-D-external/TRACK_D_EXTERNAL_REPORT.md)'
    ]),
    '',
    '## 2. Complete Repository CVE ID Breakdown',
    '',
    '| CVE ID | Tier | Fully Qualified Package Name | Type | Upgrade | Installed | IQ Target | Int Minor / Major | Ext Minor / Major | Severity | Status |',
    '| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
    ...(findings.length > 0
      ? findings.map((f) => {
          const tier = classifyRemediationTier(f);
          const nr = f.detail?.nexusReconciliation || f.nexusReconciliation || {};
          const iqMin = f.iqMinFixVersion || nr.iqMinFixVersion || '-';
          const intPair = `${f.internalLatestMinorVersion || nr.internalLatestMinorVersion || '-'} / ${f.internalLatestMajorVersion || nr.internalLatestMajorVersion || '-'}`;
          const isExt = !f.targetVersion && Boolean(f.externalFixRecordOnly || nr.externalFixRecordOnly || f.externalLatestMinorVersion || f.externalLatestMajorVersion || nr.externalLatestMinorVersion || nr.externalLatestMajorVersion);
          const extPair = isExt
            ? `${f.externalLatestMinorVersion || nr.externalLatestMinorVersion || '-'} / ${f.externalLatestMajorVersion || nr.externalLatestMajorVersion || '-'}`
            : '-';
          return mdTableRow([
            `\`${f.cveId || f.findingId}\``,
            tier.tierLabel,
            `\`${f.packageKey || '-'}\``,
            inferDependencyTypeLabel(f),
            inferUpgradeTypeLabel(f),
            `\`${f.installedVersion || '-'}\``,
            `\`${iqMin}\``,
            `\`${intPair}\``,
            `\`${extPair}\``,
            `**${String(f.severity || 'UNKNOWN').toUpperCase()}**${f.kev ? ' (KEV)' : ''}`,
            `**${f.status || f.phase || 'OPEN'}**`
          ]);
        })
      : [mdTableRow(['-', '-', '-', '-', '-', '-', '-', '-', '-', '-', '-'])]),
    '',
    '## 3. Recommended Execution & Change Rollout Sequence',
    '',
    '| Order | Tier / Folder | Structured Explanation of Changes & Merge Strategy | Gate / Pre-Condition |',
    '| :---: | :--- | :--- | :--- |',
    mdTableRow(['1', '**Tier 1 (`tier-1-quick-wins/`)**', 'Internal dead dependency removals + same-major minor/patch bumps + OpenVEX; zero breaking API drift.', '`tier-1-build.log` exit `0`']),
    mdTableRow(['2', '**Tier 2 (`tier-2-track-d-major/`)**', 'Cumulative Tier 1 + internal Track D major upgrades, retired-method code adaptations & SOTA parity tests.', '`tier-2-build.log` exit `0` + Tech Lead / QA review']),
    mdTableRow(['3', '**Tier 3 (`tier-3-track-e-nofix-eol/`)**', 'Includes Tier 1 ONLY (strictly excludes Tier 2) + Track E No-Fix/EOL remove/replace strategy & interim virtual patches.', 'AppSec / Architect sign-off (`GR-008`)']),
    mdTableRow(['4', '**`quick-wins-external/`**', 'Record-only external same-major minor/patch versions missing internally (zero edits applied); submit for Nexus mirror sync.', 'Internal Nexus import -> re-run to auto-promote to Tier 1']),
    mdTableRow(['5', '**`track-D-external/`**', 'Record-only external major upgrades missing internally (zero edits applied); submit to Nexus governance & schedule Track D review.', 'Internal Nexus import + Track D migration plan']),
    ''
  ];
  return normalizeMarkdown(lines.join('\n'));
}

/**
 * Builds the full 3-Tier PR-Ready Package Bundle under `/workspace/{repoSlug}`, emits isolated
 * per-tier build logs, outside-folder Markdown reports, structured richly commented tests,
 * `{repoSlug}-cve-breakdown.xlsx`, and optionally compresses with extreme compression & deletes
 * the original uncompressed folder to save disk space.
 */
export async function buildTieredPrPackagesForRepo({
  repoUrl = null,
  repoSlug = null,
  appName = null,
  repoDir = null,
  ecosystem = 'unknown',
  branch = 'main',
  snapshotDate = new Date().toISOString().slice(0, 10),
  workspaceOutputRoot = null,
  findings = [],
  baseFiles = {},
  tier1Files = {},
  tier2Files = {},
  tier3Files = {},
  tier1Tests = {},
  tier2Tests = {},
  tier3Tests = {},
  tier1BuildLog = null,
  tier2BuildLog = null,
  tier3BuildLog = null,
  tier1BuildProbe = null,
  tier2BuildProbe = null,
  tier3BuildProbe = null,
  tier1BuildStatus = null,
  tier2BuildStatus = null,
  tier3BuildStatus = null,
  testSynthesisContextByCve = {},
  abiDiffByCve = {},
  sdlcContext = null,
  repoMap = null,
  ledger = null,
  parentReleaseContext = null,
  canaryCertificate = null,
  enableTier2DeterministicCodemods = true,
  trackDRemediatorCallback = null,
  tier2TestSynthesizerCallback = null,
  tier3TestSynthesizerCallback = null,
  compress = true,
  removeOriginalAfterCompress = true,
  preferNativeCompression = true
} = {}) {
  const resolved = resolveWorkspaceRepoOutputDir(repoSlug || repoUrl || appName || 'repo', {
    workspaceOutputRoot
  });
  const slug = resolved.repoSlug;
  const repoOutputDir = resolved.repoOutputDir;

  fs.rmSync(repoOutputDir, { recursive: true, force: true });
  fs.mkdirSync(repoOutputDir, { recursive: true });

  // Single-pass classification into internal Tiers 1/2/3 AND separate external tiers (quick-wins-external / track-D-external)
  const allFindings = Array.isArray(findings) ? findings : [];
  const tier1Findings = [];
  const tier2Findings = [];
  const tier3Findings = [];
  const quickWinsExternalItems = [];
  const trackDExternalItems = [];
  const trackEExternalItems = [];
  for (const f of allFindings) {
    const tNum = classifyRemediationTier(f).tierNumber;
    if (tNum === 1) tier1Findings.push(f);
    else if (tNum === 2) tier2Findings.push(f);
    else tier3Findings.push(f);
    const extMeta = extractExternalTierMeta(f);
    if (extMeta.isExternalOnly) {
      if (extMeta.externalTierCategory === 'EXTERNAL_QUICK_WIN') quickWinsExternalItems.push(extMeta);
      else if (extMeta.externalTierCategory === 'EXTERNAL_TRACK_D_MAJOR') trackDExternalItems.push(extMeta);
      else trackEExternalItems.push(extMeta);
    }
  }

  const runOrFormatBuild = async (tierName, probeFn, explicitLog, explicitStatus, applicableCount) => {
    if (typeof probeFn === 'function') {
      const t0 = Date.now();
      try {
        const r = await probeFn();
        const passed = Boolean(r?.passed ?? r?.exitCode === 0);
        const exitCode = r?.exitCode ?? (passed ? 0 : 1);
        const rawLog = [
          `[${tierName}] Build Command: ${r?.command || 'native build & test'}`,
          `[${tierName}] Exit Code: ${exitCode} | Duration: ${r?.durationMs ?? Date.now() - t0}ms | Passed: ${passed}`,
          '--- OUTPUT ---',
          String(r?.output || r?.stdout || ''),
          ...(r?.error || r?.stderr ? ['--- STDERR / ERROR ---', String(r?.error || r?.stderr)] : [])
        ].join('\n');
        return {
          passed,
          exitCode,
          status: r?.status || (passed ? 'BUILD_PASSED' : 'BUILD_FAILED'),
          logText: rawLog
        };
      } catch (err) {
        return {
          passed: false,
          exitCode: 1,
          status: 'BUILD_FAILED',
          logText: `[${tierName}] Build Exception: ${err.message}\n`
        };
      }
    }
    // STOP-003 Fail-Closed Discipline: never treat unexecuted builds on non-empty tiers as passing!
    const status =
      explicitStatus ||
      (applicableCount === 0
        ? 'NO_CHANGES_SKIPPED'
        : explicitLog
          ? 'BUILD_LOG_RECORDED_UNVERIFIED'
          : 'BUILD_NOT_EXECUTED_UNVERIFIED');
    const passed = /^(?:BUILD_PASSED|NO_CHANGES_SKIPPED)/i.test(status);
    const logText =
      explicitLog ||
      `[${tierName}] Status: ${status}\n[${tierName}] Findings in tier: ${applicableCount}\n`;
    return {
      passed,
      exitCode: passed ? 0 : 1,
      status,
      logText
    };
  };

  // =========================================================================
  // TIER 1: Quick Wins ONLY (Dead Dependency Removal + Minor/Patch + OpenVEX)
  // =========================================================================
  const t1Dir = path.join(repoOutputDir, 'tier-1-quick-wins');
  const t1PkgDir = path.join(t1Dir, 'pr-package');
  fs.mkdirSync(t1PkgDir, { recursive: true });

  const t1EffectiveFiles = { ...tier1Files };
  const t1WrittenFiles = writeFilesMapToDir(path.join(t1PkgDir, 'modified-files'), t1EffectiveFiles);
  fs.writeFileSync(path.join(t1PkgDir, 'changes.patch'), generateUnifiedDiffPatch(baseFiles, t1EffectiveFiles), 'utf8');

  const t1TestWritten = [];
  for (const [rel, code] of Object.entries(tier1Tests || {})) {
    const primary = tier1Findings[0] || {};
    const commented = ensureStructuredTierTestComment(code, {
      tierLabel: 'Tier 1 — Quick Wins (Dead Removal / Minor Upgrade)',
      cveId: primary.cveId || 'TIER-1',
      packageKey: primary.packageKey || 'quick-win-dependencies',
      callSite: rel,
      failureMode: 'Minor/patch regression or dead dependency removal proof',
      rationale: 'Confirms Tier 1 Quick-Win upgrades and dead removals keep baseline application behavior 100% green.',
      fileName: rel
    });
    const outRel = normalizeRelPath(rel);
    const dst = path.join(t1PkgDir, 'tests', 'tier-1-quick-wins', outRel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, commented, 'utf8');
    t1TestWritten.push(outRel);
  }

  const t1Build = await runOrFormatBuild('TIER-1-QUICK-WINS', tier1BuildProbe, tier1BuildLog, tier1BuildStatus, tier1Findings.length);
  fs.writeFileSync(path.join(t1Dir, 'tier-1-build.log'), t1Build.logText, 'utf8');
  fs.writeFileSync(
    path.join(t1Dir, 'TIER_1_QUICK_WINS_REPORT.md'),
    renderTier1ReportMd({
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      findings: tier1Findings,
      buildResult: t1Build,
      modifiedFiles: t1WrittenFiles,
      testFiles: t1TestWritten,
      parentReleaseContext
    }),
    'utf8'
  );
  fs.writeFileSync(
    path.join(t1Dir, 'PR_DESCRIPTION.md'),
    renderTierPrDescriptionMd({
      tierNumber: 1,
      tierLabel: 'Tier 1 — Quick Wins',
      scopeNote: 'Dead Dependency Removals (Track B) + Minor/Patch Upgrades (Track C) + OpenVEX (Track A) ONLY',
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      findings: tier1Findings,
      buildResult: t1Build,
      buildLogFile: 'tier-1-build.log',
      reportFile: 'TIER_1_QUICK_WINS_REPORT.md',
      modifiedFiles: t1WrittenFiles,
      testFiles: t1TestWritten,
      parentReleaseContext
    }),
    'utf8'
  );
  if (canaryCertificate) {
    const certLines = [
      `# Phase A — Parent POM Canary Verification Certificate (\`${canaryCertificate.parentKey || slug}\`)`,
      '',
      `> **Platform Team Sign-Off Proof:** Downstream Canary repositories below were compiled and tested against the preview Parent POM inside an isolated Maven Split Local Repository overlay before opening Phase B consumer PRs.`,
      '',
      `- **Parent Artifact:** \`${canaryCertificate.parentKey || slug}@${canaryCertificate.parentVersion || '?'}\``,
      `- **Canary Pass Rate:** **${canaryCertificate.passRatePct ?? 100}%** (${canaryCertificate.passedCanaries ?? canaryCertificate.passedCount ?? 0}/${canaryCertificate.totalCanaries ?? canaryCertificate.totalTested ?? 0} green)`,
      `- **Fleet Flood Released:** **${canaryCertificate.floodReleasedCount ?? 0}** consumer repo(s) | **Isolated Legacy Sub-Cohort:** **${canaryCertificate.isolatedLegacyCount ?? 0}** repo(s)`,
      `- **Verified At:** \`${canaryCertificate.verifiedAt || new Date().toISOString()}\``,
      '',
      '## Stratified Canaries Tested',
      '',
      '| Canary Application | Stratification Reason | Java Version | Result |',
      '| :--- | :--- | :---: | :---: |',
      ...((canaryCertificate.canariesTested || []).length > 0
        ? canaryCertificate.canariesTested.map((c) =>
            mdTableRow([
              `\`${c.appName || c.repoUrl}\``,
              `\`${c.reason || 'CANARY'}\``,
              `Java ${c.javaVersion ?? '?'}`,
              c.passed ? '**PASSED**' : '**FAILED**'
            ])
          )
        : [mdTableRow(['(Direct parallel cohort)', 'DIRECT_PARALLEL', '-', '**PASSED**'])]),
      ''
    ];
    fs.writeFileSync(
      path.join(repoOutputDir, 'CANARY_VERIFICATION_CERTIFICATE.md'),
      normalizeMarkdown(certLines.join('\n')),
      'utf8'
    );
  }
  fs.writeFileSync(
    path.join(t1Dir, 'tier-1-manifest.json'),
    JSON.stringify(
      {
        tier: 1,
        includesTier1: true,
        includesTier2: false,
        includesTier3: false,
        buildStatus: t1Build.status,
        findingCount: tier1Findings.length,
        modifiedFiles: t1WrittenFiles,
        testFiles: t1TestWritten,
        parentReleaseContext: parentReleaseContext || null,
        hasCanaryCertificate: Boolean(canaryCertificate)
      },
      null,
      2
    ) + '\n',
    'utf8'
  );

  // =========================================================================
  // TIER 2: ALL Tier 1 Fixes + Track D Major Upgrades & Retired-Method Fixes
  // Follows "Computation First, Inference on Top":
  //   1. 0-Token Tier-0.5 / SQLite verified_codemods check first
  //   2. Bounded LLM escalation (trackDRemediatorCallback) ONLY for unresolved Track D items,
  //      guarded by GR-005 diff budget (<= 5 files) and <5s fast syntax pre-check!
  // =========================================================================
  const t2Dir = path.join(repoOutputDir, 'tier-2-track-d-major');
  const t2PkgDir = path.join(t2Dir, 'pr-package');
  fs.mkdirSync(t2PkgDir, { recursive: true });

  const tier2Packets = tier2Findings.map((f) => {
    const cid = f.cveId || f.findingId;
    return buildTrackDRemediationPacket({
      repoDir,
      finding: f,
      repoMap,
      sdlcContext,
      abiDiff: abiDiffByCve[cid] || null,
      buildErrorOutput: tier2BuildLog || '',
      testSynthesisContext: testSynthesisContextByCve[cid] || null
    });
  });

  const computedTier2Files = { ...tier2Files };
  const computedTier2Tests = { ...tier2Tests };
  const tier2AutomationSummary = {
    deterministicCodemodMatches: 0,
    deterministicCodemodRecipes: [],
    deterministicCodemodFiles: [],
    llmInvocations: 0,
    llmModelTiersUsed: [],
    policyFenceRejections: []
  };

  // Step 2A (0 LLM tokens — Computation First): check built-in + SQLite distilled codemods!
  if (enableTier2DeterministicCodemods && repoDir && fs.existsSync(repoDir) && tier2Findings.length > 0) {
    for (const f of tier2Findings) {
      try {
        const recipe = findDeterministicCodemodRecipe({
          ecosystem,
          packageKey: f.packageKey,
          installedVersion: f.installedVersion,
          targetVersion: f.targetVersion,
          ledger
        });
        if (!recipe) continue;
        const dry = await executeDeterministicCodemod({
          repoDir,
          ecosystem,
          packageKey: f.packageKey,
          installedVersion: f.installedVersion,
          targetVersion: f.targetVersion,
          cveId: f.cveId || f.findingId,
          ledger,
          dryRun: true
        });
        if (dry.matched && (dry.filesModified || []).length > 0) {
          tier2AutomationSummary.deterministicCodemodMatches += 1;
          tier2AutomationSummary.deterministicCodemodRecipes.push({
            cveId: f.cveId || f.findingId,
            recipeId: dry.recipeId,
            tool: dry.tool,
            tokensUsed: 0,
            filesModified: dry.filesModified
          });
          // Materialize deterministic transformed content in memory without mutating the live repoDir!
          for (const rel of dry.filesModified) {
            if (computedTier2Files[rel]) continue;
            const abs = path.join(repoDir, rel);
            if (!fs.existsSync(abs)) continue;
            const src = fs.readFileSync(abs, 'utf8');
            const xform = recipe.transform(src);
            if (xform?.changed && typeof xform.output === 'string') {
              computedTier2Files[rel] = xform.output;
              tier2AutomationSummary.deterministicCodemodFiles.push(rel);
            }
          }
        }
      } catch {
        // non-fatal; fall through to bounded inference
      }
    }
  }

  // Step 2B (Bounded Inference on Top): invoke optional trackDRemediatorCallback ONLY when needed
  if (typeof trackDRemediatorCallback === 'function' && tier2Packets.length > 0) {
    const codemodHandledCves = new Set(tier2AutomationSummary.deterministicCodemodRecipes.map((r) => r.cveId));
    for (const pkt of tier2Packets) {
      if (codemodHandledCves.has(pkt.cveId) && Object.keys(computedTier2Files).length > 0 && (pkt.retiredMethods || []).length <= 1) {
        continue; // Already solved deterministically at 0 tokens!
      }
      tier2AutomationSummary.llmInvocations += 1;
      if (pkt.modelRouting?.tier) tier2AutomationSummary.llmModelTiersUsed.push(pkt.modelRouting.tier);
      const llmRes = await trackDRemediatorCallback({ packet: pkt, repoDir, tier1Files: t1EffectiveFiles });
      const proposedFiles = llmRes?.modifiedFiles || llmRes?.files || {};
      const proposedKeys = Object.keys(proposedFiles);
      let proposedNetLines = 0;
      for (const [rel, content] of Object.entries(proposedFiles)) {
        const cleanCheck = normalizeRelPath(String(rel || '').trim());
        const baseText = baseFiles[cleanCheck] ?? t1EffectiveFiles[cleanCheck] ?? '';
        const prevLines = String(baseText).split(/\r?\n/);
        const nextLines = String(content ?? '').split(/\r?\n/);
        const prevSet = new Set(prevLines);
        const nextSet = new Set(nextLines);
        const added = nextLines.filter((l) => !prevSet.has(l)).length;
        const removed = prevLines.filter((l) => !nextSet.has(l)).length;
        proposedNetLines += added + removed;
      }
      if (proposedKeys.length > 5 || proposedNetLines > 150) {
        tier2AutomationSummary.policyFenceRejections.push(
          `GR-005 blocked ${pkt.cveId}: proposed ${proposedKeys.length} non-test file(s) / ~${proposedNetLines} changed lines (max 5 files, <= 150 lines).`
        );
      } else {
        for (const [rel, content] of Object.entries(proposedFiles)) {
          const rawStr = String(rel || '').trim();
          const clean = normalizeRelPath(rawStr);
          if (
            !clean ||
            path.isAbsolute(rawStr) ||
            /(?:^|\/)\.\.(?:\/|$)/.test(clean) ||
            /^\.foss-remediator\//i.test(clean) ||
            /(?:^|\/)\.env(?:\.|$)|\.(?:pem|key|jks|p12|pfx|keystore)$|credentials|application-prod\.(?:properties|ya?ml)|secrets?\./i.test(clean) ||
            /(?:^|\/)(?:src\/test|tests?|__tests__|specs?)\//i.test(clean) ||
            /(?:test|tests|spec)\.(?:java|kt|kts|ts|tsx|js|jsx|mjs|cjs|py|cs|go|rb|php|rs)$/i.test(clean) ||
            /(?:^|\/)test_[^/]+\.py$/i.test(clean) ||
            /(?:^|\/)[^/]+_test\.(?:go|rb|py|rs)$/i.test(clean)
          ) {
            tier2AutomationSummary.policyFenceRejections.push(`GR-002/004/005/006 blocked unsafe path mutation: ${rel}`);
            continue;
          }
          computedTier2Files[clean] = String(content);
        }
      }
      if (llmRes?.tests && typeof llmRes.tests === 'object') {
        for (const [tRel, tCode] of Object.entries(llmRes.tests)) {
          computedTier2Tests[tRel] = String(tCode);
        }
      }
    }
  }

  if (typeof tier2TestSynthesizerCallback === 'function' && tier2Packets.length > 0 && Object.keys(computedTier2Tests).length === 0) {
    const synthT2 = await tier2TestSynthesizerCallback({ packets: tier2Packets, repoDir });
    if (synthT2 && typeof synthT2 === 'object') {
      for (const [tRel, tCode] of Object.entries(synthT2.tests || synthT2)) {
        if (typeof tCode === 'string') computedTier2Tests[tRel] = tCode;
      }
    }
  }

  // Tier 2 strictly inherits ALL Tier 1 files + overlays Tier 2 major fixes!
  const t2EffectiveFiles = { ...t1EffectiveFiles, ...computedTier2Files };
  const t2WrittenFiles = writeFilesMapToDir(path.join(t2PkgDir, 'modified-files'), t2EffectiveFiles);
  fs.writeFileSync(path.join(t2PkgDir, 'changes.patch'), generateUnifiedDiffPatch(baseFiles, t2EffectiveFiles), 'utf8');

  // Fast <5s local syntax pre-check over materialized Tier 2 modified files (0 tokens)
  const t2SyntaxCheck =
    t2WrittenFiles.length > 0
      ? runFastLocalSyntaxPrecheck({ repoDir: path.join(t2PkgDir, 'modified-files'), changedFiles: t2WrittenFiles })
      : { passed: true, errors: [], durationMs: 0 };

  const HARD_GR010V2_CODES = new Set([
    'STATIC_TEMPLATE_FORBIDDEN',
    'TAUTOLOGICAL_ASSERTION',
    'MOCKED_TARGET_FOSS_LIBRARY',
    'TARGET_LIBRARY_MOCKED',
    'EMPTY_TEST_BODY',
    'GENERIC_BOILERPLATE_PATTERN',
    'UNIMPLEMENTED_EXPLOIT_STUB'
  ]);
  const t2TestWritten = [];
  const t2CommentAudits = [];
  const t2TestRoot = path.join(t2PkgDir, 'tests', 'tier-2-track-d-major');
  for (const [rel, code] of Object.entries(computedTier2Tests || {})) {
    const matchedCve = tier2Findings.find((f) => rel.toLowerCase().includes(String(f.cveId || '').toLowerCase().replace(/[^a-z0-9]/g, ''))) || tier2Findings[0] || {};
    const pkt = tier2Packets.find((p) => p.cveId === matchedCve.cveId);
    const outRel = normalizeRelPath(rel);
    const dst = path.join(t2TestRoot, outRel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    // P0-6 (Principle #10 / GR-010v2): Audit RAW LLM-authored code FIRST (never fake authoredCommentsPassed via auto-stamping!).
    const rawAudit = auditStructuredTestComments(code, { file: rel });
    fs.writeFileSync(dst, String(code), 'utf8');
    const qAudit = auditTestSuiteQuality({
      repoDir: t2TestRoot,
      testFiles: [outRel],
      plan: matchedCve.packageKey
        ? {
            packageKey: matchedCve.packageKey,
            forbiddenMockPrefixes: pkt?.forbiddenMockPrefixes || []
          }
        : null,
      forbidStaticTemplates: true,
      requireStructuredComments: false
    });
    const hardViolations = (qAudit.violations || []).filter((v) => HARD_GR010V2_CODES.has(v.code));
    if (hardViolations.length > 0) {
      fs.rmSync(dst, { force: true });
      tier2AutomationSummary.policyFenceRejections.push(
        `GR-010v2 rejected Tier 2 test ${rel}: ${hardViolations.map((v) => v.code).join(', ')}`
      );
    } else {
      const commented = ensureStructuredTierTestComment(code, {
        tierLabel: 'Tier 2 — Track D Major Upgrade (Includes Tier 1)',
        cveId: matchedCve.cveId || 'TIER-2',
        packageKey: matchedCve.packageKey || 'major-upgrade-package',
        callSite: pkt?.callSites?.[0] ? `${pkt.callSites[0].file}:${pkt.callSites[0].line}` : rel,
        failureMode: pkt?.failureModes?.[0]?.code || 'Major version breaking API / retired method / default shift',
        rationale: `Guards major upgrade ${matchedCve.packageKey || ''} (${matchedCve.installedVersion || '?'} -> ${matchedCve.targetVersion || '?'}) including retired method adaptations and before==after behavioral parity.`,
        fileName: rel
      });
      fs.writeFileSync(dst, commented, 'utf8');
      t2TestWritten.push(outRel);
    }
    t2CommentAudits.push({
      file: rel,
      passed: rawAudit.passed && hardViolations.length === 0,
      authoredCommentsPassed: rawAudit.passed,
      qualityPassed: hardViolations.length === 0,
      qualityViolations: qAudit.violations || [],
      missingTags: rawAudit.missingTags || []
    });
  }
  const t2TestSynthesisStatus =
    tier2Findings.length === 0
      ? 'NOT_REQUIRED'
      : t2CommentAudits.some((a) => !a.qualityPassed)
        ? 'FAILED_GR010V2_STATIC_OR_TAUTOLOGY'
        : t2TestWritten.length > 0
          ? t2CommentAudits.every((a) => a.authoredCommentsPassed)
            ? 'VERIFIED_LLM_TESTS_WITH_6TAG_COMMENTS'
            : 'LLM_TESTS_COMMENT_AUDIT_WARNINGS'
          : 'TEST_SYNTHESIS_PENDING_LLM';

  const t2Build = await runOrFormatBuild('TIER-2-TRACK-D-MAJOR', tier2BuildProbe, tier2BuildLog, tier2BuildStatus, tier2Findings.length);
  fs.writeFileSync(path.join(t2Dir, 'tier-2-build.log'), t2Build.logText, 'utf8');
  fs.writeFileSync(
    path.join(t2Dir, 'tier-2-llm-context.json'),
    JSON.stringify(
      {
        tier: 2,
        includesTier1: true,
        includesTier2: true,
        includesTier3: false,
        tier1IncludedCves: tier1Findings.map((f) => f.cveId || f.findingId),
        automationSummary: tier2AutomationSummary,
        syntaxPrecheck: t2SyntaxCheck,
        testSynthesisStatus: t2TestSynthesisStatus,
        structuredCommentAudits: t2CommentAudits,
        trackDPackets: tier2Packets
      },
      null,
      2
    ) + '\n',
    'utf8'
  );
  fs.writeFileSync(
    path.join(t2Dir, 'TIER_2_TRACK_D_MAJOR_REPORT.md'),
    renderTier2ReportMd({
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      tier1Findings,
      tier2Findings,
      tier2Packets,
      tier2AutomationSummary,
      testSynthesisStatus: t2TestSynthesisStatus,
      buildResult: t2Build,
      sdlcContext,
      modifiedFiles: t2WrittenFiles,
      testFiles: t2TestWritten
    }),
    'utf8'
  );
  fs.writeFileSync(
    path.join(t2Dir, 'PR_DESCRIPTION.md'),
    renderTierPrDescriptionMd({
      tierNumber: 2,
      tierLabel: 'Tier 2 — Track D Major Upgrades',
      scopeNote: 'Cumulative PR: ALL Tier 1 Quick Wins + Track D Major Upgrades, Retired-Method Fixes & SOTA Parity Tests',
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      findings: [...tier1Findings, ...tier2Findings],
      includedTier1Count: tier1Findings.length,
      buildResult: t2Build,
      buildLogFile: 'tier-2-build.log',
      reportFile: 'TIER_2_TRACK_D_MAJOR_REPORT.md',
      modifiedFiles: t2WrittenFiles,
      testFiles: t2TestWritten,
      testSynthesisStatus: t2TestSynthesisStatus
    }),
    'utf8'
  );

  // =========================================================================
  // TIER 3: ALL Tier 1 Fixes + Track E No-Fix / EOL ONLY (EXCLUDES Tier 2!)
  // =========================================================================
  const t3Dir = path.join(repoOutputDir, 'tier-3-track-e-nofix-eol');
  const t3PkgDir = path.join(t3Dir, 'pr-package');
  fs.mkdirSync(t3PkgDir, { recursive: true });

  // Tier 3 strictly inherits ALL Tier 1 files + overlays ONLY Tier 3 files — NEVER Tier 2!
  const t3EffectiveFiles = { ...t1EffectiveFiles, ...tier3Files };
  const t3WrittenFiles = writeFilesMapToDir(path.join(t3PkgDir, 'modified-files'), t3EffectiveFiles);
  fs.writeFileSync(path.join(t3PkgDir, 'changes.patch'), generateUnifiedDiffPatch(baseFiles, t3EffectiveFiles), 'utf8');

  const tier3Strategies = tier3Findings.map((f) => {
    const cid = f.cveId || f.findingId;
    const virtualPatches = generateTrackEVirtualPatchShims({
      finding: f,
      ecosystem,
      cweId: f.cwe || f.iqDetail?.cwe || null
    });
    const ctx = testSynthesisContextByCve[cid] || null;
    const callSites = (ctx?.callSiteCodeSlices || []).map((c) => `${c.file}:${c.line || '?'}`);
    const removeRecommended = callSites.length === 0;
    return {
      cveId: cid,
      packageKey: f.packageKey,
      installedVersion: f.installedVersion,
      externalFixVersion: !f.targetVersion
        ? f.externalFixVersion || f.detail?.nexusReconciliation?.externalFixVersion || f.nexusReconciliation?.externalFixVersion || null
        : null,
      externalFixUrl: !f.targetVersion
        ? f.externalFixUrl || f.detail?.nexusReconciliation?.externalFixUrl || f.nexusReconciliation?.externalFixUrl || null
        : null,
      callSites,
      removeVsReplaceAnalysis: removeRecommended
        ? '0 direct call sites detected; evaluate clean dependency removal (Option 4) after verifying transitive/framework usage.'
        : `${callSites.length} active call site(s) detected; replace behind a local micro-seam adapter (Option 1) using a Nexus-verified actively maintained library rather than big-bang refactoring.`,
      recommendedStrategy: removeRecommended
        ? 'Option 4: Remove unused component & lock removal-proof test'
        : 'Option 1: Replace behind local micro-seam adapter with Nexus-verified alternative (GR-008 sign-off required)',
      virtualPatches,
      mcpElicitationRequest: buildTrackEElicitationRequest({
        cveId: cid,
        packageKey: f.packageKey,
        proposalPath: `tier-3-track-e-nofix-eol/TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`,
        virtualPatches: virtualPatches.shims
      })
    };
  });

  // Materialize deployable interim virtual-patch shims inside pr-package/virtual-patches/
  const vpDir = path.join(t3PkgDir, 'virtual-patches');
  const t3VirtualPatchWritten = [];
  for (const st of tier3Strategies) {
    for (const shim of st.virtualPatches?.shims || []) {
      fs.mkdirSync(vpDir, { recursive: true });
      const ext =
        shim.language === 'java'
          ? 'java'
          : shim.language === 'javascript'
            ? 'mjs'
            : shim.language === 'python'
              ? 'py'
              : shim.language === 'bash'
                ? 'sh'
                : 'conf';
      const shimFile = `${safeSlug(st.cveId)}-${safeSlug(shim.kind)}.${ext}`;
      fs.writeFileSync(path.join(vpDir, shimFile), `${shim.snippet}\n`, 'utf8');
      t3VirtualPatchWritten.push(shimFile);
    }
  }

  const computedTier3Tests = { ...tier3Tests };
  if (typeof tier3TestSynthesizerCallback === 'function' && tier3Strategies.length > 0 && Object.keys(computedTier3Tests).length === 0) {
    const synthT3 = await tier3TestSynthesizerCallback({ strategies: tier3Strategies, repoDir });
    if (synthT3 && typeof synthT3 === 'object') {
      for (const [tRel, tCode] of Object.entries(synthT3.tests || synthT3)) {
        if (typeof tCode === 'string') computedTier3Tests[tRel] = tCode;
      }
    }
  }

  const t3TestWritten = [];
  const t3CommentAudits = [];
  const t3TestRoot = path.join(t3PkgDir, 'tests', 'tier-3-track-e-nofix-eol');
  for (const [rel, code] of Object.entries(computedTier3Tests || {})) {
    const matchedCve = tier3Findings.find((f) => rel.toLowerCase().includes(String(f.cveId || '').toLowerCase().replace(/[^a-z0-9]/g, ''))) || tier3Findings[0] || {};
    const outRel = normalizeRelPath(rel);
    const dst = path.join(t3TestRoot, outRel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    // P0-6 (Principle #10 / GR-010v2): Audit RAW LLM-authored code FIRST (never fake authoredCommentsPassed via auto-stamping!).
    const rawAudit = auditStructuredTestComments(code, { file: rel });
    fs.writeFileSync(dst, String(code), 'utf8');
    const qAudit = auditTestSuiteQuality({
      repoDir: t3TestRoot,
      testFiles: [outRel],
      plan: matchedCve.packageKey ? { packageKey: matchedCve.packageKey } : null,
      forbidStaticTemplates: true,
      requireStructuredComments: false
    });
    const hardViolations = (qAudit.violations || []).filter((v) => HARD_GR010V2_CODES.has(v.code));
    if (hardViolations.length > 0) {
      fs.rmSync(dst, { force: true });
    } else {
      const commented = ensureStructuredTierTestComment(code, {
        tierLabel: 'Tier 3 — Track E No-Fix / EOL (Includes Tier 1 ONLY; Excludes Tier 2)',
        cveId: matchedCve.cveId || 'TIER-3',
        packageKey: matchedCve.packageKey || 'eol-package',
        callSite: rel,
        failureMode: 'EOL library removal / micro-seam replacement wire-contract parity',
        rationale: `Locks wire-contract behavior before removing or swapping unpatched EOL dependency ${matchedCve.packageKey || ''} (GR-008).`,
        fileName: rel
      });
      fs.writeFileSync(dst, commented, 'utf8');
      t3TestWritten.push(outRel);
    }
    t3CommentAudits.push({
      file: rel,
      passed: rawAudit.passed && hardViolations.length === 0,
      authoredCommentsPassed: rawAudit.passed,
      qualityPassed: hardViolations.length === 0,
      qualityViolations: qAudit.violations || [],
      missingTags: rawAudit.missingTags || []
    });
  }
  const t3TestSynthesisStatus =
    tier3Findings.length === 0
      ? 'NOT_REQUIRED'
      : t3CommentAudits.some((a) => !a.qualityPassed)
        ? 'FAILED_GR010V2_STATIC_OR_TAUTOLOGY'
        : t3TestWritten.length > 0
          ? t3CommentAudits.every((a) => a.authoredCommentsPassed)
            ? 'VERIFIED_LLM_TESTS_WITH_6TAG_COMMENTS'
            : 'LLM_TESTS_COMMENT_AUDIT_WARNINGS'
          : 'TEST_SYNTHESIS_PENDING_LLM';

  const t3Build = await runOrFormatBuild('TIER-3-TRACK-E-NOFIX-EOL', tier3BuildProbe, tier3BuildLog, tier3BuildStatus, tier3Findings.length);
  fs.writeFileSync(path.join(t3Dir, 'tier-3-build.log'), t3Build.logText, 'utf8');
  fs.writeFileSync(
    path.join(t3Dir, 'tier-3-strategy.json'),
    JSON.stringify(
      {
        tier: 3,
        includesTier1: true,
        includesTier2: false,
        includesTier3: true,
        tier1IncludedCves: tier1Findings.map((f) => f.cveId || f.findingId),
        tier2Excluded: true,
        testSynthesisStatus: t3TestSynthesisStatus,
        structuredCommentAudits: t3CommentAudits,
        strategies: tier3Strategies
      },
      null,
      2
    ) + '\n',
    'utf8'
  );
  fs.writeFileSync(
    path.join(t3Dir, 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md'),
    renderTier3ReportMd({
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      tier1Findings,
      tier3Findings,
      tier3Strategies,
      testSynthesisStatus: t3TestSynthesisStatus,
      buildResult: t3Build,
      modifiedFiles: t3WrittenFiles,
      testFiles: t3TestWritten
    }),
    'utf8'
  );
  fs.writeFileSync(
    path.join(t3Dir, 'PR_DESCRIPTION.md'),
    renderTierPrDescriptionMd({
      tierNumber: 3,
      tierLabel: 'Tier 3 — Track E No-Fix & EOL',
      scopeNote: 'Includes ALL Tier 1 Quick Wins + Track E No-Fix/EOL Strategy & Virtual Patches (STRICTLY EXCLUDES Tier 2)',
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      findings: tier3Findings,
      includedTier1Count: tier1Findings.length,
      excludesTier2: true,
      buildResult: t3Build,
      buildLogFile: 'tier-3-build.log',
      reportFile: 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md',
      modifiedFiles: t3WrittenFiles,
      testFiles: t3TestWritten,
      virtualPatchFiles: t3VirtualPatchWritten,
      testSynthesisStatus: t3TestSynthesisStatus
    }),
    'utf8'
  );

  // =========================================================================
  // SEPARATE EXTERNAL-SOURCED TIERS (STRICTLY RECORD-ONLY — NEVER APPLIED!):
  //   - `quick-wins-external/` : Same-major external minor/patch upgrades missing internally
  //   - `track-D-external/`    : Higher-major external upgrades missing internally
  // ZERO mutations to Tier 1/2/3 `pr-package/` folders!
  // =========================================================================
  const qwExtDir = path.join(repoOutputDir, 'quick-wins-external');
  const tdExtDir = path.join(repoOutputDir, 'track-D-external');
  fs.mkdirSync(qwExtDir, { recursive: true });
  fs.mkdirSync(tdExtDir, { recursive: true });

  await Promise.all([
    fs.promises.writeFile(
      path.join(qwExtDir, 'QUICK_WINS_EXTERNAL_REPORT.md'),
      renderDedicatedExternalTierReportMd({
        tierKey: 'quick-wins-external',
        tierTitle: 'External-Sourced Tier — quick-wins-external (Record-Only — NOT Applied)',
        scopeSummary: 'Same-major external minor/patch fixes missing or quarantined in internal Nexus',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        items: quickWinsExternalItems,
        nextSteps: [
          '1. Submit `quick-wins-external/external-onboarding-manifest.json` to your internal Nexus / Artifact Governance team for fast-track mirror sync or quarantine unblock.',
          '2. Because these are same-major minor/patch fixes, once mirrored internally they carry low breaking-change risk.',
          '3. Re-run `foss-remediator` after Nexus import to automatically promote them into `tier-1-quick-wins/` with full native build & test verification.'
        ]
      }),
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(qwExtDir, 'PR_DESCRIPTION.md'),
      renderDedicatedExternalTierPrDescriptionMd({
        tierKey: 'quick-wins-external',
        tierTitle: 'quick-wins-external (Record-Only)',
        reportFile: 'QUICK_WINS_EXTERNAL_REPORT.md',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        items: quickWinsExternalItems
      }),
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(qwExtDir, 'external-onboarding-manifest.json'),
      JSON.stringify(
        {
          schemaVersion: '1.1.0',
          tier: 'quick-wins-external',
          recordOnly: true,
          appliedToRepo: false,
          repoSlug: slug,
          gitRepoUrl: repoUrl || null,
          ecosystem,
          generatedAt: new Date().toISOString(),
          count: quickWinsExternalItems.length,
          items: quickWinsExternalItems
        },
        null,
        2
      ) + '\n',
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(qwExtDir, 'quick-wins-external-manifest.json'),
      JSON.stringify(
        {
          tier: 'quick-wins-external',
          recordOnly: true,
          appliedToManifests: false,
          findingCount: quickWinsExternalItems.length
        },
        null,
        2
      ) + '\n',
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(tdExtDir, 'TRACK_D_EXTERNAL_REPORT.md'),
      renderDedicatedExternalTierReportMd({
        tierKey: 'track-D-external',
        tierTitle: 'External-Sourced Tier — track-D-external (Record-Only — NOT Applied)',
        scopeSummary: 'Higher-major external version upgrades missing or quarantined in internal Nexus',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        items: trackDExternalItems,
        nextSteps: [
          '1. Submit `track-D-external/external-onboarding-manifest.json` to your internal Nexus / Artifact Governance team for major-version onboarding review.',
          '2. Review breaking-API migration scope with Application Tech Lead & QA before importing into internal Nexus.',
          '3. Once available internally, re-run `foss-remediator` so it routes cleanly into `tier-2-track-d-major/` with LLM-synthesized SOTA behavioral-parity tests (`P1`–`P12`).'
        ]
      }),
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(tdExtDir, 'PR_DESCRIPTION.md'),
      renderDedicatedExternalTierPrDescriptionMd({
        tierKey: 'track-D-external',
        tierTitle: 'track-D-external (Record-Only)',
        reportFile: 'TRACK_D_EXTERNAL_REPORT.md',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        items: trackDExternalItems
      }),
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(tdExtDir, 'external-onboarding-manifest.json'),
      JSON.stringify(
        {
          schemaVersion: '1.1.0',
          tier: 'track-D-external',
          recordOnly: true,
          appliedToRepo: false,
          repoSlug: slug,
          gitRepoUrl: repoUrl || null,
          ecosystem,
          generatedAt: new Date().toISOString(),
          count: trackDExternalItems.length,
          items: trackDExternalItems
        },
        null,
        2
      ) + '\n',
      'utf8'
    ),
    fs.promises.writeFile(
      path.join(tdExtDir, 'track-D-external-manifest.json'),
      JSON.stringify(
        {
          tier: 'track-D-external',
          recordOnly: true,
          appliedToManifests: false,
          findingCount: trackDExternalItems.length
        },
        null,
        2
      ) + '\n',
      'utf8'
    )
  ]);

  // =========================================================================
  // Top-Level Repo Guide + Excel CVE ID Breakdown + Integrity Manifest
  // =========================================================================
  const excelFileName = `${slug}-cve-breakdown.xlsx`;
  const excelPath = path.join(repoOutputDir, excelFileName);
  const excelResult = exportRepoCveBreakdownExcel(excelPath, {
    repoSlug: slug,
    gitRepoUrl: repoUrl || '',
    appName: appName || slug,
    ecosystem,
    branch,
    snapshotDate,
    tiers: {
      tier1: { buildStatus: t1Build.status },
      tier2: { buildStatus: t2Build.status },
      tier3: { buildStatus: t3Build.status },
      quickWinsExternal: { findingCount: quickWinsExternalItems.length, recordOnly: true },
      trackDExternal: { findingCount: trackDExternalItems.length, recordOnly: true }
    },
    findings: allFindings
  });

  const guideMdPath = path.join(repoOutputDir, 'REPO_TIERED_REMEDIATION_GUIDE.md');
  fs.writeFileSync(
    guideMdPath,
    renderRepoTieredGuideMd({
      repoSlug: slug,
      gitRepoUrl: repoUrl,
      ecosystem,
      branch,
      snapshotDate,
      findings: allFindings,
      t1: { findings: tier1Findings, buildStatus: t1Build.status },
      t2: { findings: tier2Findings, buildStatus: t2Build.status },
      t3: { findings: tier3Findings, buildStatus: t3Build.status },
      qwExt: { items: quickWinsExternalItems },
      tdExt: { items: trackDExternalItems },
      excelFileName
    }),
    'utf8'
  );

  // Compute SHA-256 manifest in parallel async batches (non-blocking I/O)
  const bundleFiles = collectFilesRecursive(repoOutputDir).sort((a, b) => a.rel.localeCompare(b.rel));
  const manifestLines = await Promise.all(
    bundleFiles.map(async (f) => {
      const buf = await fs.promises.readFile(f.abs);
      const h = crypto.createHash('sha256').update(buf).digest('hex');
      return `${h}  ${f.rel}`;
    })
  );
  await fs.promises.writeFile(path.join(repoOutputDir, 'manifest.sha256'), manifestLines.join('\n') + '\n', 'utf8');

  // Non-blocking Extreme Compression + Original Cleanup (never blocks parallel Node.js event loop!)
  let compression = null;
  if (compress) {
    compression = await compressRepoBundleExtremeAsync(repoOutputDir, {
      removeOriginal: removeOriginalAfterCompress,
      preferNative: preferNativeCompression
    });
  }

  return {
    repoSlug: slug,
    workspaceOutputDir: repoOutputDir,
    excelPath: compression?.originalRemoved ? null : excelPath,
    excelSheets: excelResult.sheetNames,
    tiers: {
      tier1: {
        findingCount: tier1Findings.length,
        buildStatus: t1Build.status,
        buildPassed: t1Build.passed,
        modifiedFiles: t1WrittenFiles,
        testFiles: t1TestWritten,
        includesTier1: true,
        includesTier2: false
      },
      tier2: {
        findingCount: tier2Findings.length,
        buildStatus: t2Build.status,
        buildPassed: t2Build.passed,
        modifiedFiles: t2WrittenFiles,
        testFiles: t2TestWritten,
        testSynthesisStatus: t2TestSynthesisStatus,
        automationSummary: tier2AutomationSummary,
        syntaxPrecheckPassed: t2SyntaxCheck.passed,
        includesTier1: true,
        includesTier2: true
      },
      tier3: {
        findingCount: tier3Findings.length,
        buildStatus: t3Build.status,
        buildPassed: t3Build.passed,
        modifiedFiles: t3WrittenFiles,
        testFiles: t3TestWritten,
        testSynthesisStatus: t3TestSynthesisStatus,
        includesTier1: true,
        includesTier2: false,
        includesTier3: true
      },
      quickWinsExternal: {
        folderName: 'quick-wins-external',
        findingCount: quickWinsExternalItems.length,
        recordOnly: true,
        appliedToManifests: false
      },
      trackDExternal: {
        folderName: 'track-D-external',
        findingCount: trackDExternalItems.length,
        recordOnly: true,
        appliedToManifests: false
      },
      externalSummary: {
        totalExternalFindings: quickWinsExternalItems.length + trackDExternalItems.length + trackEExternalItems.length,
        quickWinsExternalCount: quickWinsExternalItems.length,
        trackDExternalCount: trackDExternalItems.length,
        trackEExternalCount: trackEExternalItems.length,
        recordOnly: true,
        appliedToManifests: false
      }
    },
    compression
  };
}
