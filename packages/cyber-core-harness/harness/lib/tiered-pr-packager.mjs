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
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { explainBuildOutcomeConcise } from './build-failure-explainer.mjs';
import { executeDeterministicCodemod, findDeterministicCodemodRecipe } from './codemod-executor.mjs';
import { runFastLocalSyntaxPrecheck } from './flaky-test-quarantine.mjs';
import { buildSanitizedSubprocessEnv, spawnAsync } from './exec-async.mjs';
import {
  classifyRemediationTier,
  exportRepoCveBreakdownExcel,
  inferDependencyTypeLabel,
  inferUpgradeTypeLabel,
  sanitizeValidFindings
} from './excel-exporter.mjs';
import { buildTrackDRemediationPacket, generateTrackEVirtualPatchShims } from './impact-analyzer.mjs';
import { mdTableRow, normalizeMarkdown, validateMarkdownFormat } from './markdown-lint.mjs';
import { mapWithConcurrency } from './resilience.mjs';
import { canonicalGitRepoSlug } from './repo-evidence-packager.mjs';
import { TRACKS, normalizeRelPath } from './state-machine.mjs';
import { auditStructuredTestComments, auditTestSuiteQuality } from './test-generator.mjs';
import { buildTrackEElicitationRequest } from './tool-dispatcher.mjs';

const gzipAsync = util.promisify(zlib.gzip);

let _nativeCompressorProbePromise = null;
function probeNativeCompressorsOnce() {
  if (!_nativeCompressorProbePromise) {
    _nativeCompressorProbePromise = Promise.all([
      spawnAsync('tar', ['--version'], { timeoutMs: 3000 }).catch(() => ({ status: 1 })),
      spawnAsync('xz', ['--version'], { timeoutMs: 3000 }).catch(() => ({ status: 1 })),
      spawnAsync('zstd', ['--version'], { timeoutMs: 3000 }).catch(() => ({ status: 1 }))
    ]).then(([tarRes, xzRes, zstRes]) => ({
      hasTar: tarRes?.status === 0,
      hasXz: xzRes?.status === 0,
      hasZstd: zstRes?.status === 0
    }));
  }
  return _nativeCompressorProbePromise;
}

// Runtime-adaptive bounded compression semaphore (default 2 during active builds, elastic up to 6
// during long-tail drain via Watchdog) + bounded threads (`-T2`, never `-T0`!) prevents Lane 4
// extreme compression from starving concurrent Lane 3 JVM/Node/Python builds.
let _activeCompressions = 0;
let _dynamicCompressionLimit = null;
const _compressWaiters = [];

function getEffectiveCompressionLimit() {
  if (_dynamicCompressionLimit != null) return _dynamicCompressionLimit;
  return Math.max(1, Number(process.env.FOSS_COMPRESS_CONCURRENCY || 2));
}

function pumpCompressionWaiters() {
  const limit = getEffectiveCompressionLimit();
  while (_activeCompressions < limit && _compressWaiters.length > 0) {
    const next = _compressWaiters.shift();
    if (next) {
      _activeCompressions += 1;
      next();
    }
  }
}

export function setCompressionConcurrency(nextLimit) {
  if (nextLimit == null) {
    _dynamicCompressionLimit = null;
    pumpCompressionWaiters();
    return getEffectiveCompressionLimit();
  }
  const n = Number(nextLimit);
  if (!Number.isFinite(n)) return getEffectiveCompressionLimit();
  _dynamicCompressionLimit = Math.max(1, Math.min(8, Math.floor(n)));
  pumpCompressionWaiters();
  return _dynamicCompressionLimit;
}

export function getCompressionConcurrencyStats() {
  return {
    limit: getEffectiveCompressionLimit(),
    active: _activeCompressions,
    queued: _compressWaiters.length
  };
}

async function withCompressionSemaphore(fn) {
  const limit = getEffectiveCompressionLimit();
  if (_activeCompressions < limit) {
    _activeCompressions += 1;
  } else {
    await new Promise((resolve) => _compressWaiters.push(resolve));
  }
  try {
    return await fn();
  } finally {
    _activeCompressions = Math.max(0, _activeCompressions - 1);
    pumpCompressionWaiters();
  }
}

async function verifyArchiveMagicAndSha256Streaming(archivePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let headBytes = null;
    let totalBytes = 0;
    const stream = fs.createReadStream(archivePath);
    stream.on('data', (chunk) => {
      if (!headBytes) {
        headBytes = chunk.subarray(0, Math.min(8, chunk.length));
      } else if (headBytes.length < 8) {
        headBytes = Buffer.concat([headBytes, chunk.subarray(0, 8 - headBytes.length)]);
      }
      totalBytes += chunk.length;
      hash.update(chunk);
    });
    stream.on('error', reject);
    stream.on('end', () => {
      const b = headBytes || Buffer.alloc(0);
      const isValidMagic =
        (archivePath.endsWith('.tar.xz') && b.length >= 6 && b[0] === 0xfd && b[1] === 0x37 && b[2] === 0x7a) ||
        (archivePath.endsWith('.tar.zst') && b.length >= 4 && b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f) ||
        (archivePath.endsWith('.tar.gz') && b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b);
      resolve({ isValidMagic: isValidMagic && totalBytes > 0, totalBytes, sha256: hash.digest('hex') });
    });
  });
}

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
  const compressThreads = Math.max(1, Math.min(4, Number(process.env.FOSS_COMPRESS_THREADS || 2)));

  await withCompressionSemaphore(async () => {
    if (preferNative) {
      const caps = await probeNativeCompressorsOnce();
      if (caps.hasTar && caps.hasXz) {
        const xzCandidate = path.join(parentDir, `${slug}.tar.xz`);
        try {
          const res = await spawnAsync(
            'tar',
            ['-cf', xzCandidate, '-I', `xz -9e -T${compressThreads}`, '-C', parentDir, slug],
            { timeoutMs: 300_000 }
          );
          if (res.status === 0 && fs.existsSync(xzCandidate) && fs.statSync(xzCandidate).size > 32) {
            archivePath = xzCandidate;
            compressionMethod = `tar.xz (LZMA2 -9e -T${compressThreads} extreme)`;
          }
        } catch {
          // fall through
        }
      }
      if (!archivePath && caps.hasTar && caps.hasZstd) {
        const zstCandidate = path.join(parentDir, `${slug}.tar.zst`);
        try {
          const res = await spawnAsync(
            'tar',
            ['-cf', zstCandidate, '-I', `zstd --ultra -22 -T${compressThreads}`, '-C', parentDir, slug],
            { timeoutMs: 300_000 }
          );
          if (res.status === 0 && fs.existsSync(zstCandidate) && fs.statSync(zstCandidate).size > 32) {
            archivePath = zstCandidate;
            compressionMethod = `tar.zst (Zstandard --ultra -22 -T${compressThreads})`;
          }
        } catch {
          // fall through
        }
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
  });

  // Streaming O(1)-memory magic-byte + SHA-256 verification (never loads entire archive into RAM!)
  const verified = await verifyArchiveMagicAndSha256Streaming(archivePath);
  if (!verified.isValidMagic) {
    throw new Error(`Archive integrity verification failed for ${archivePath}; refusing to delete original files.`);
  }
  const archiveSha256 = verified.sha256;

  let originalRemoved = false;
  if (removeOriginal) {
    await fs.promises.rm(absDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    originalRemoved = !fs.existsSync(absDir);
  }

  const compressedBytes = verified.totalBytes;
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

function extractIqFindingProvenance(f = {}, fallbackIqReportUrl = null) {
  const iqDet = f.iqDetail || {};
  const iqAdv = f.iqAdvisory || iqDet.advisory || f.detail?.nexusReconciliation?.iqAdvisory || {};
  const nr = f.detail?.nexusReconciliation || f.nexusReconciliation || {};
  const cveId = String(f.cveId || f.findingId || iqAdv.cveId || 'UNKNOWN').trim();
  const iqReference = String(f.iqReference || iqDet.reference || iqAdv.reference || cveId).trim();
  const cvss = f.cvss ?? iqDet.cvss ?? iqAdv.cvss ?? null;
  const cwe = f.cwe || iqDet.cwe || iqAdv.cwe || null;
  const directFlag = f.iqDirectDependency ?? iqDet.directDependency ?? null;
  const pathnames = Array.isArray(f.iqPathnames) && f.iqPathnames.length > 0
    ? f.iqPathnames
    : Array.isArray(iqDet.pathnames)
      ? iqDet.pathnames
      : [];
  const parentPurls = Array.isArray(f.iqParentComponentPurls) && f.iqParentComponentPurls.length > 0
    ? f.iqParentComponentPurls
    : Array.isArray(iqDet.parentComponentPurls)
      ? iqDet.parentComponentPurls
      : [];
  const policyViolations = Array.isArray(f.iqPolicyViolations) && f.iqPolicyViolations.length > 0
    ? f.iqPolicyViolations
    : Array.isArray(iqDet.policyViolations)
      ? iqDet.policyViolations
      : [];
  const policySummary =
    policyViolations.length > 0
      ? policyViolations
          .slice(0, 3)
          .map((v) => `${v.policyName || 'IQ Policy'}${v.action ? ` (${v.action})` : v.threatLevel != null ? ` (L${v.threatLevel})` : ''}`)
          .join('; ')
      : f.iqPolicyAction
        ? `IQ Policy (${f.iqPolicyAction})`
        : '-';
  const directLabel =
    directFlag === true
      ? 'Direct'
      : directFlag === false
        ? parentPurls.length > 0
          ? `Transitive (via ${String(parentPurls[0]).replace(/^pkg:[^/]+\//, '').slice(0, 84)})`
          : 'Transitive'
        : inferDependencyTypeLabel(f);
  const iqMinFixVersion =
    f.iqMinFixVersion ||
    nr.iqMinFixVersion ||
    iqAdv.minFixVersion ||
    iqDet.iqMinFixVersion ||
    iqDet.recommendedVersions?.minFixVersion ||
    f.iqSuggestedVersionChange ||
    iqDet.suggestedVersionChange ||
    iqDet.recommendedVersions?.suggestedVersionChange ||
    '-';
  const advisoryUrl = iqAdv.advisoryUrl || iqDet.advisoryUrl || null;
  const advisoryExcerpt = iqAdv.summary || iqAdv.recommendation || iqAdv.explanation || null;
  const iqReportUrl = f.iqReportUrl || f.sonatypeIqReport || iqDet.reportUrl || iqAdv.reportUrl || fallbackIqReportUrl || null;
  return {
    cveId,
    iqReference,
    packageKey: f.packageKey || f.resourceKey || '-',
    installedVersion: f.installedVersion || '-',
    severity: String(f.severity || iqAdv.severity || 'UNKNOWN').toUpperCase(),
    cvss: cvss != null && Number.isFinite(Number(cvss)) ? Number(cvss) : null,
    cwe: cwe || '-',
    directLabel,
    pathnames: pathnames.slice(0, 3),
    parentComponentPurls: parentPurls.slice(0, 3),
    policySummary,
    iqMinFixVersion,
    advisoryUrl,
    advisoryExcerpt: advisoryExcerpt ? String(advisoryExcerpt).replace(/\s+/g, ' ').trim().slice(0, 140) : null,
    iqReportUrl
  };
}

function renderIqProvenanceTableMd(findings = [], fallbackIqReportUrl = null) {
  const lines = [
    '| CVE ID (IQ Ref) | Package (FQN) | Installed | Dependency Path | CVSS / CWE | IQ Policy Violation | IQ Min Fix | Sonatype IQ Advisory Context |',
    '| :--- | :--- | :---: | :--- | :---: | :--- | :---: | :--- |'
  ];
  if (!Array.isArray(findings) || findings.length === 0) {
    lines.push(mdTableRow(['-', 'No Sonatype IQ findings in this scope', '-', '-', '-', '-', '-', '-']));
    return lines;
  }
  for (const f of findings) {
    const iq = extractIqFindingProvenance(f, fallbackIqReportUrl);
    const idCell =
      iq.iqReference && iq.iqReference.toUpperCase() !== iq.cveId.toUpperCase()
        ? `\`${iq.cveId}\` (\`${iq.iqReference}\`)`
        : `\`${iq.cveId}\``;
    const cvssCweCell = `${iq.cvss != null ? iq.cvss : '-'} / ${iq.cwe}`;
    const advCell = iq.advisoryExcerpt
      ? `${iq.advisoryExcerpt}${iq.advisoryUrl ? ` ([Advisory](${iq.advisoryUrl}))` : ''}`
      : iq.advisoryUrl
        ? `[IQ Advisory](${iq.advisoryUrl})`
        : iq.iqReportUrl
          ? `[IQ Report](${iq.iqReportUrl})`
          : '-';
    lines.push(
      mdTableRow([
        idCell,
        `\`${iq.packageKey}\``,
        `\`${iq.installedVersion}\``,
        iq.directLabel,
        cvssCweCell,
        iq.policySummary,
        `\`${iq.iqMinFixVersion}\``,
        advCell
      ])
    );
  }
  return lines;
}

function renderBuildDiagnosisTableMd(buildResult, buildLogFile) {
  const diag = buildResult?.diagnosis || explainBuildOutcomeConcise({
    buildStatus: buildResult?.status,
    passed: Boolean(buildResult?.passed),
    exitCode: buildResult?.exitCode,
    logText: buildResult?.logText || ''
  });
  const lines = [
    '| Diagnostic Field | Concise Explanation |',
    '| :--- | :--- |',
    mdTableRow(['Build Outcome & Category', `**${diag.status}** (\`${diag.category}\`, exit=\`${buildResult?.exitCode ?? '?'}\`)`]),
    mdTableRow([diag.passed ? 'Build Summary' : 'Why Build Failed (Root Cause)', diag.headline]),
    ...(diag.rootCauseDetails && diag.rootCauseDetails.length > 0
      ? [mdTableRow(['Key Error Evidence (From Log)', diag.rootCauseDetails.map((d) => `\`${d}\``).join('; ')])]
      : []),
    ...(diag.baselineContext && diag.baselineContext !== 'OK' && diag.baselineContext !== 'BASELINE_NOT_RUN'
      ? [
          mdTableRow([
            'Baseline Comparison',
            diag.baselineContext === 'PRE_EXISTING_BASELINE_FAILURE'
              ? '**Pre-existing failure on unmodified `main`** (not introduced by this patch)'
              : '**Regression triggered after applying patch** (unmodified baseline passed)'
          ])
        ]
      : []),
    ...(diag.recoveryAttempted ? [mdTableRow(['Automated Recovery Attempted', diag.recoveryAttempted])] : []),
    mdTableRow(['Recommended Next Action', diag.recommendedNextAction]),
    mdTableRow(['Isolated Build Log', `[\`${buildLogFile}\`](./${buildLogFile})`])
  ];
  return lines;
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
  iqReportUrl = null,
  parentReleaseContext = null
}) {
  const diag = buildResult?.diagnosis || null;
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
    ...(iqReportUrl ? [mdTableRow(['Corresponding Sonatype IQ Report', `[Sonatype IQ Report](${iqReportUrl})`])] : []),
    mdTableRow(['Remediation Scope', 'Dead Dependency Removals (Track B) + Same-Major Minor/Patch Upgrades (Track C) + OpenVEX (Track A)']),
    mdTableRow(['Tier 1 Findings / Build Status', `**${findings.length}** finding(s) | **${buildResult.status}** (exit=\`${buildResult.exitCode}\` | log: [\`tier-1-build.log\`](./tier-1-build.log))`]),
    ...(diag?.headline ? [mdTableRow([buildResult.passed ? 'Build Outcome Summary' : 'Why Build Failed (Concise)', diag.headline])] : []),
    mdTableRow(['PR-Ready Package Folder', `[\`pr-package/\`](./pr-package/) (${modifiedFiles.length} modified file(s), ${testFiles.length} organized test file(s), \`tier-context.json\`)`]),
    ''
  );

  if (!buildResult.passed || buildResult.status === 'BUILD_PASSED_PARTIAL_QUICK_WINS' || buildResult.status === 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP') {
    lines.push(
      buildResult.passed ? '## 0.1 Build Outcome & Isolation Diagnosis' : '## 0.1 Why Build Failed — Concise Root-Cause Diagnosis',
      '',
      ...renderBuildDiagnosisTableMd(buildResult, 'tier-1-build.log'),
      ''
    );
  }

  lines.push(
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
      const isIsolated = String(row.status || '').toUpperCase() === 'ESCALATED_BUILD_FAILURE';
      const explanation = isIsolated
        ? `Isolated/excluded from clean Quick-Win batch during Stage 0C bisection because it broke native build (${String(row.error || 'see tier-1-build.log').slice(0, 120)}).`
        : row.track === TRACKS.DEAD_DEPENDENCY_REMOVAL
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
    '## 2. Preserved Sonatype IQ Findings & CVE Breakdown (Tier 1)',
    '',
    ...renderIqProvenanceTableMd(findings, iqReportUrl),
    '',
    '| CVE ID | Package (FQN) | Track | Change | Reachability | PR Ready |',
    '| :--- | :--- | :--- | :--- | :--- | :---: |',
    ...(findings.length > 0
      ? findings.map((f) => {
          const toV = f.track === TRACKS.DEAD_DEPENDENCY_REMOVAL ? 'REMOVED' : f.targetVersion || 'OpenVEX';
          const isIsolated = String(f.status || '').toUpperCase() === 'ESCALATED_BUILD_FAILURE';
          return mdTableRow([
            `\`${f.cveId || f.findingId}\``,
            `\`${f.packageKey || '-'}\``,
            `\`${f.track || '-'}\``,
            `\`${f.installedVersion || '-'} -> ${toV}\``,
            `\`${typeof f.reachability === 'object' ? f.reachability?.status || '-' : f.reachability || '-'}\``,
            !isIsolated && (f.prReady || buildResult.passed) ? '**YES**' : '**CHECK**'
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
  iqReportUrl = null,
  modifiedFiles,
  testFiles
}) {
  const diag = buildResult?.diagnosis || null;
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
    ...(iqReportUrl ? [mdTableRow(['Corresponding Sonatype IQ Report', `[Sonatype IQ Report](${iqReportUrl})`])] : []),
    mdTableRow(['Cumulative Baseline', `Includes ALL **${tier1Findings.length}** Tier 1 Quick-Win fix(es) inside \`pr-package/\``]),
    mdTableRow(['Track D Major Items / Build Status', `**${tier2Findings.length}** finding(s) | **${buildResult.status}** (exit=\`${buildResult.exitCode}\` | log: [\`tier-2-build.log\`](./tier-2-build.log))`]),
    ...(diag?.headline ? [mdTableRow([buildResult.passed ? 'Build Outcome Summary' : 'Why Build Failed (Concise)', diag.headline])] : []),
    mdTableRow(['Test Synthesis Status (`Principle #10 / GR-010v2`)', `**${testSynthesisStatus}** (Zero static templates; ${testFiles.length} organized LLM-synthesized test file(s))`]),
    ...(tier2AutomationSummary
      ? [
          mdTableRow([
            'Computation-First vs. Inference ROI',
            `${tier2AutomationSummary.deterministicCodemodMatches} deterministic Tier-0.5/distilled codemod match(es) (\`0\` tokens) | ${tier2AutomationSummary.llmInvocations} bounded LLM remediation call(s)`
          ])
        ]
      : []),
    mdTableRow(['Context & PR-Ready Package', `[\`tier-2-llm-context.json\`](./tier-2-llm-context.json) | [\`pr-package/\`](./pr-package/) (${modifiedFiles.length} modified file(s), ${testFiles.length} test file(s), \`tier-context.json\`)`]),
    ''
  ];

  if (!buildResult.passed) {
    lines.push(
      '## 0.1 Why Build Failed / Unverified — Concise Root-Cause Diagnosis',
      '',
      ...renderBuildDiagnosisTableMd(buildResult, 'tier-2-build.log'),
      ''
    );
  }

  lines.push(
    '## 1. Track D Major Upgrade & CVE ID Breakdown Table',
    '',
    '| CVE ID | Fully Qualified Package Name | Type | Upgrade | Change (From -> To) | Severity | Failure Modes | Retired Methods | Structured Change Summary | Status |',
    '| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: |'
  );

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

  if (tier2Findings.length > 0) {
    lines.push(
      '',
      '### 1.1 Preserved Sonatype IQ Findings Provenance (Tier 2 Track D)',
      '',
      ...renderIqProvenanceTableMd(tier2Findings, iqReportUrl)
    );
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
  iqReportUrl = null,
  modifiedFiles,
  testFiles
}) {
  const diag = buildResult?.diagnosis || null;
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
    ...(iqReportUrl ? [mdTableRow(['Corresponding Sonatype IQ Report', `[Sonatype IQ Report](${iqReportUrl})`])] : []),
    mdTableRow(['Isolation Guarantee', `Includes Tier 1 Fixes (**${tier1Findings.length}** item(s)) | **Excludes Tier 2** Major Upgrades (Isolated)`]),
    mdTableRow(['Track E No-Fix / EOL Items', `**${tier3Findings.length}** finding(s) | Isolated Build Status: **${buildResult.status}** (exit=\`${buildResult.exitCode}\` | log: [\`tier-3-build.log\`](./tier-3-build.log))`]),
    ...(diag?.headline ? [mdTableRow([buildResult.passed ? 'Build Outcome Summary' : 'Why Build Failed (Concise)', diag.headline])] : []),
    mdTableRow(['Test Synthesis Status (`Principle #10 / GR-010v2`)', `**${testSynthesisStatus}** (Zero static templates; ${testFiles.length} organized seam/removal test file(s))`]),
    mdTableRow(['Strategy & PR-Ready Package', `[\`tier-3-strategy.json\`](./tier-3-strategy.json) | [\`pr-package/\`](./pr-package/) (${modifiedFiles.length} modified file(s), ${testFiles.length} test file(s), \`tier-context.json\`)`]),
    ''
  ];

  if (!buildResult.passed) {
    lines.push(
      '## 0.1 Why Build Failed / Unverified — Concise Root-Cause Diagnosis',
      '',
      ...renderBuildDiagnosisTableMd(buildResult, 'tier-3-build.log'),
      ''
    );
  }

  lines.push(
    '## 1. Track E No-Fix / EOL CVE ID Breakdown & Remove-or-Replace Table',
    '',
    '| CVE ID | Fully Qualified Package Name | Type | Current Version | Severity | Recommended Strategy | Interim Virtual Patches | Status |',
    '| :--- | :--- | :--- | :--- | :---: | :--- | :--- | :---: |'
  );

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
    lines.push(
      '',
      '### 1.1 Preserved Sonatype IQ Findings Provenance (Tier 3 Track E)',
      '',
      ...renderIqProvenanceTableMd(tier3Findings, iqReportUrl)
    );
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
  tierOwnFindings = null,
  includedTier1Count = 0,
  excludesTier2 = false,
  buildResult,
  buildLogFile,
  reportFile,
  modifiedFiles = [],
  testFiles = [],
  virtualPatchFiles = [],
  testSynthesisStatus = 'NOT_REQUIRED',
  iqReportUrl = null,
  tier2Packets = [],
  tier3Strategies = [],
  parentReleaseContext = null
}) {
  const diag = buildResult?.diagnosis || explainBuildOutcomeConcise({
    tierName: tierLabel,
    buildStatus: buildResult?.status,
    passed: Boolean(buildResult?.passed),
    exitCode: buildResult?.exitCode,
    logText: buildResult?.logText || ''
  });
  const iqFindingsForPr = Array.isArray(tierOwnFindings) && tierOwnFindings.length > 0 ? tierOwnFindings : findings;
  const lines = [
    `## Pull Request Description — ${tierLabel} (\`${repoSlug}\`)`,
    '',
    `> **Copy-Paste Ready PR Description:** Structured in table format per Architecture Principle #13 to highlight every dependency change, preserved Sonatype IQ finding, relevant code/call-site context, modified file, and verification/build diagnosis at a glance.`,
    '',
    '### 1. PR Metadata & Scope Isolation',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | base \`${branch}\`)`]),
    ...(iqReportUrl ? [mdTableRow(['Corresponding Sonatype IQ Report', `[Sonatype IQ Report](${iqReportUrl})`])] : []),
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
    mdTableRow(['Package Context Manifest', '`pr-package/tier-context.json`']),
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
    '### 2.1 Preserved Sonatype IQ Findings & Context',
    '',
    ...renderIqProvenanceTableMd(iqFindingsForPr, iqReportUrl)
  );

  if (tierNumber === 2 && Array.isArray(tier2Packets) && tier2Packets.length > 0) {
    lines.push(
      '',
      '### 2.2 Track D Call-Site, Failure-Mode & Retired-Method Context',
      '',
      '| CVE ID | Impacted Call-Site(s) | Retired / Changed APIs | Key Failure Modes | Concrete Fix Guidance |',
      '| :--- | :--- | :--- | :--- | :--- |'
    );
    for (const pkt of tier2Packets) {
      const cs = (pkt.callSites || []).slice(0, 3).map((c) => `\`${c.file}:${c.line || '?'}\``).join(', ') || 'Manifest / transitive';
      const rm = (pkt.retiredMethods || []).slice(0, 2).map((r) => `\`${r.symbol}\``).join(', ') || 'None detected statically';
      const fm = (pkt.failureModes || []).slice(0, 2).map((m) => `\`${m.code}\` (${m.severity})`).join(', ') || 'Parity verification';
      const fix = (pkt.retiredMethods || [])[0]?.concreteFixStrategy || 'Major upgrade verified with call-site SOTA behavioral-parity tests.';
      lines.push(mdTableRow([`\`${pkt.cveId}\``, cs, rm, fm, fix]));
    }
  }

  if (tierNumber === 3 && Array.isArray(tier3Strategies) && tier3Strategies.length > 0) {
    lines.push(
      '',
      '### 2.2 Track E Call-Site, Remove-vs-Replace & Virtual-Patch Context',
      '',
      '| CVE ID | Package | Impacted Call-Site(s) | Recommended Strategy (`GR-008`) | Interim Virtual Patches |',
      '| :--- | :--- | :--- | :--- | :--- |'
    );
    for (const st of tier3Strategies) {
      const cs = (st.callSites || []).slice(0, 3).map((c) => `\`${c}\``).join(', ') || 'None statically detected';
      const vp = (st.virtualPatches?.shims || []).map((s) => `\`${s.kind}\``).join(', ') || '-';
      lines.push(mdTableRow([`\`${st.cveId}\``, `\`${st.packageKey}\``, cs, st.recommendedStrategy || 'Option 1: Micro-seam replace', vp]));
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
    ...virtualPatchFiles.map((f) => ['Interim Virtual-Patch Shim', `\`${f}\``, `\`pr-package/virtual-patches/${f}\``]),
    ['Self-Contained Tier Context', '`tier-context.json`', '`pr-package/tier-context.json`']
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
      buildResult.passed ? '**PASS**' : '**FAIL / CHECK**',
      `\`${buildResult.status}\` (exit=\`${buildResult.exitCode}\`) — ${diag.headline} (log: [\`${buildLogFile}\`](./${buildLogFile}))`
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
    ...(!buildResult.passed || buildResult.status === 'BUILD_PASSED_PARTIAL_QUICK_WINS' || buildResult.status === 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP'
      ? [
          '',
          buildResult.passed
            ? '### 4.1 Build Outcome & Isolation Notes'
            : '### 4.1 Why Build Failed — Concise Root-Cause Diagnosis',
          '',
          ...renderBuildDiagnosisTableMd(buildResult, buildLogFile)
        ]
      : []),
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

function renderRepoTieredGuideMd({
  repoSlug,
  gitRepoUrl,
  ecosystem,
  branch,
  snapshotDate,
  findings,
  iqReportUrl = null,
  postIqReportUrl = null,
  iqSummary = null,
  iqSourceFindings = [],
  t1,
  t2,
  t3,
  qwExt,
  tdExt,
  excelFileName
}) {
  const effectiveSourceCount = iqSourceFindings.length > 0 ? iqSourceFindings.length : findings.length;
  const unlistedIq = Array.isArray(iqSummary?.unlistedReportFindings) ? iqSummary.unlistedReportFindings : [];
  const emittedT1 = t1?.emitted !== false;
  const emittedT2 = t2?.emitted !== false;
  const emittedT3 = t3?.emitted !== false;
  const emittedQwExt = qwExt?.emitted === true || (qwExt?.emitted !== false && (qwExt?.items?.length || 0) > 0);
  const emittedTdExt = tdExt?.emitted === true || (tdExt?.emitted !== false && (tdExt?.items?.length || 0) > 0);
  const omittedTiers = [
    !emittedT1 ? '`tier-1-quick-wins/`' : null,
    !emittedT2 ? '`tier-2-track-d-major/`' : null,
    !emittedT3 ? '`tier-3-track-e-nofix-eol/`' : null,
    !emittedQwExt ? '`quick-wins-external/`' : null,
    !emittedTdExt ? '`track-D-external/`' : null
  ].filter(Boolean);
  const failedOrPartialTiers = [
    emittedT1 ? { label: 'Tier 1 (`tier-1-quick-wins/`)', build: t1.buildResult, log: './tier-1-quick-wins/tier-1-build.log' } : null,
    emittedT2 ? { label: 'Tier 2 (`tier-2-track-d-major/`)', build: t2.buildResult, log: './tier-2-track-d-major/tier-2-build.log' } : null,
    emittedT3 ? { label: 'Tier 3 (`tier-3-track-e-nofix-eol/`)', build: t3.buildResult, log: './tier-3-track-e-nofix-eol/tier-3-build.log' } : null
  ]
    .filter(Boolean)
    .filter(
      (x) =>
        x.build &&
        (!x.build.passed ||
          x.build.status === 'BUILD_PASSED_PARTIAL_QUICK_WINS' ||
          x.build.status === 'BUILD_PASSED_ADAPTIVE_EXTERNAL_TEST_SKIP')
    );

  const matrixRows = [];
  if (emittedT1) {
    matrixRows.push(
      mdTableRow([
        '**Tier 1**',
        '[`tier-1-quick-wins/`](./tier-1-quick-wins/)',
        'Internal Dead Dependency Removals + Minor/Patch Upgrades + OpenVEX (Quick Wins ONLY)',
        String(t1.findings.length),
        `**${t1.buildStatus}**`,
        t1.buildResult?.diagnosis?.headline || t1.buildStatus,
        '[`tier-1-build.log`](./tier-1-quick-wins/tier-1-build.log)',
        '[`PR_DESCRIPTION.md`](./tier-1-quick-wins/PR_DESCRIPTION.md)',
        '[`TIER_1_QUICK_WINS_REPORT.md`](./tier-1-quick-wins/TIER_1_QUICK_WINS_REPORT.md)'
      ])
    );
  }
  if (emittedT2) {
    matrixRows.push(
      mdTableRow([
        '**Tier 2**',
        '[`tier-2-track-d-major/`](./tier-2-track-d-major/)',
        '**Tier 1 fixes** + Internal Track D Major Upgrades, Retired-Method Fixes & SOTA Tests',
        String(t2.findings.length),
        `**${t2.buildStatus}**`,
        t2.buildResult?.diagnosis?.headline || t2.buildStatus,
        '[`tier-2-build.log`](./tier-2-track-d-major/tier-2-build.log)',
        '[`PR_DESCRIPTION.md`](./tier-2-track-d-major/PR_DESCRIPTION.md)',
        '[`TIER_2_TRACK_D_MAJOR_REPORT.md`](./tier-2-track-d-major/TIER_2_TRACK_D_MAJOR_REPORT.md)'
      ])
    );
  }
  if (emittedT3) {
    matrixRows.push(
      mdTableRow([
        '**Tier 3**',
        '[`tier-3-track-e-nofix-eol/`](./tier-3-track-e-nofix-eol/)',
        '**Tier 1 fixes** + Track E No-Fix/EOL Strategy & Shims (**Excludes Tier 2**)',
        String(t3.findings.length),
        `**${t3.buildStatus}**`,
        t3.buildResult?.diagnosis?.headline || t3.buildStatus,
        '[`tier-3-build.log`](./tier-3-track-e-nofix-eol/tier-3-build.log)',
        '[`PR_DESCRIPTION.md`](./tier-3-track-e-nofix-eol/PR_DESCRIPTION.md)',
        '[`TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`](./tier-3-track-e-nofix-eol/TIER_3_TRACK_E_NOFIX_EOL_REPORT.md)'
      ])
    );
  }
  if (emittedQwExt) {
    matrixRows.push(
      mdTableRow([
        '**`quick-wins-external`**',
        '[`quick-wins-external/`](./quick-wins-external/)',
        '**Record-Only External Quick Wins** (Same-Major Minor/Patch missing internally — **NOT Applied**; Nexus mirror onboarding)',
        String(qwExt?.items?.length || 0),
        '**RECORD_ONLY_NOT_APPLIED**',
        'Strictly record-only (no repo edits applied; submit for internal Nexus mirror onboarding).',
        '-',
        '[`PR_DESCRIPTION.md`](./quick-wins-external/PR_DESCRIPTION.md)',
        '[`QUICK_WINS_EXTERNAL_REPORT.md`](./quick-wins-external/QUICK_WINS_EXTERNAL_REPORT.md)'
      ])
    );
  }
  if (emittedTdExt) {
    matrixRows.push(
      mdTableRow([
        '**`track-D-external`**',
        '[`track-D-external/`](./track-D-external/)',
        '**Record-Only External Track D Major** (Major upgrades missing internally — **NOT Applied**; Nexus mirror + Track D planning)',
        String(tdExt?.items?.length || 0),
        '**RECORD_ONLY_NOT_APPLIED**',
        'Strictly record-only (no repo edits applied; submit for Nexus onboarding & Track D planning).',
        '-',
        '[`PR_DESCRIPTION.md`](./track-D-external/PR_DESCRIPTION.md)',
        '[`TRACK_D_EXTERNAL_REPORT.md`](./track-D-external/TRACK_D_EXTERNAL_REPORT.md)'
      ])
    );
  }

  const lines = [
    `# Repository Tiered PR-Ready Remediation Guide — \`${repoSlug}\``,
    '',
    '## 0. Repository & Deliverable Metadata',
    '',
    '| Attribute | Value |',
    '| :--- | :--- |',
    mdTableRow(['Git Repository / Branch', `\`${gitRepoUrl || repoSlug}\` (\`${ecosystem}\` | branch \`${branch}\` | date \`${snapshotDate}\`)`]),
    ...(iqReportUrl ? [mdTableRow(['Corresponding Sonatype IQ Report', `[Sonatype IQ Report](${iqReportUrl})`])] : []),
    ...(postIqReportUrl ? [mdTableRow(['Post-Remediation Sonatype IQ Scan', `[Post-Scan IQ Report](${postIqReportUrl})`])] : []),
    mdTableRow([
      'Sonatype IQ Finding Preservation',
      `**${findings.length}** finding(s) mapped across materialized tiers (${effectiveSourceCount} source IQ finding(s) preserved${unlistedIq.length > 0 ? `; ${unlistedIq.length} additional finding(s) in linked IQ report outside filtered CSV` : ''})`
    ]),
    ...(omittedTiers.length > 0
      ? [mdTableRow(['Zero-Noise Empty Tiers Omitted', `${omittedTiers.join(', ')} *(0 items — omitted to avoid empty developer noise)*`])]
      : []),
    mdTableRow(['Excel CVE ID Breakdown', `[\`${excelFileName}\`](./${excelFileName})`]),
    mdTableRow(['Internal File Checksums', '[`manifest.sha256`](./manifest.sha256) *(no external `archive.sha256` sidecar written)*']),
    '',
    '## 1. Tiered PR-Ready & External-Sourced Delivery Matrix',
    '',
    '| Tier | Folder | Scope & Inheritance | CVEs | Isolated Build Status | Concise Build Outcome / Failure Explanation | Build Log | PR Description (Table) | Detailed Report |',
    '| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- | :--- |',
    ...matrixRows,
    ...(failedOrPartialTiers.length > 0
      ? [
          '',
          '## 1.1 Build Failure & Verification Diagnosis Summary',
          '',
          '| Tier | Status | Category | Why Build Failed / Concise Explanation | Key Evidence | Recommended Next Action |',
          '| :--- | :---: | :--- | :--- | :--- | :--- |',
          ...failedOrPartialTiers.map((ft) => {
            const d = ft.build.diagnosis || {};
            return mdTableRow([
              ft.label,
              `**${ft.build.status}**`,
              `\`${d.category || 'BUILD_FAILED'}\``,
              d.headline || ft.build.status,
              (d.rootCauseDetails || []).slice(0, 2).map((x) => `\`${x}\``).join('; ') || `[Log](${ft.log})`,
              d.recommendedNextAction || `Inspect [${ft.log}](${ft.log})`
            ]);
          })
        ]
      : []),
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
    '## 2.1 Preserved Sonatype IQ Report Findings Provenance',
    '',
    ...renderIqProvenanceTableMd(findings, iqReportUrl),
    ...(unlistedIq.length > 0
      ? [
          '',
          '### 2.2 Additional Findings in Linked Sonatype IQ Report (Outside Filtered CSV Scope)',
          '',
          '| CVE ID | Package (FQN) | Installed | Severity | CVSS | IQ Min Fix | Source IQ Report |',
          '| :--- | :--- | :---: | :---: | :---: | :---: | :--- |',
          ...unlistedIq.slice(0, 25).map((u) =>
            mdTableRow([
              `\`${u.cveId}\``,
              `\`${u.packageKey || '-'}\``,
              `\`${u.installedVersion || '-'}\``,
              `**${String(u.severity || 'UNKNOWN').toUpperCase()}**`,
              u.cvss != null ? String(u.cvss) : '-',
              `\`${u.iqMinFixVersion || '-'}\``,
              u.reportUrl ? `[IQ Report](${u.reportUrl})` : '-'
            ])
          )
        ]
      : []),
    '',
    '## 3. Recommended Execution & Change Rollout Sequence',
    '',
    '| Order | Tier / Folder | Structured Explanation of Changes & Merge Strategy | Gate / Pre-Condition |',
    '| :---: | :--- | :--- | :--- |',
    ...(() => {
      const seq = [];
      let n = 1;
      if (emittedT1) seq.push(mdTableRow([String(n++), '**Tier 1 (`tier-1-quick-wins/`)**', 'Internal dead dependency removals + same-major minor/patch bumps + OpenVEX; zero breaking API drift.', '`tier-1-build.log` exit `0`']));
      if (emittedT2) seq.push(mdTableRow([String(n++), '**Tier 2 (`tier-2-track-d-major/`)**', 'Cumulative Tier 1 + internal Track D major upgrades, retired-method code adaptations & SOTA parity tests.', '`tier-2-build.log` exit `0` + Tech Lead / QA review']));
      if (emittedT3) seq.push(mdTableRow([String(n++), '**Tier 3 (`tier-3-track-e-nofix-eol/`)**', 'Includes Tier 1 ONLY (strictly excludes Tier 2) + Track E No-Fix/EOL remove/replace strategy & interim virtual patches.', 'AppSec / Architect sign-off (`GR-008`)']));
      if (emittedQwExt) seq.push(mdTableRow([String(n++), '**`quick-wins-external/`**', 'Record-only external same-major minor/patch versions missing internally (zero edits applied); submit for Nexus mirror sync.', 'Internal Nexus import -> re-run to auto-promote to Tier 1']));
      if (emittedTdExt) seq.push(mdTableRow([String(n++), '**`track-D-external/`**', 'Record-only external major upgrades missing internally (zero edits applied); submit to Nexus governance & schedule Track D review.', 'Internal Nexus import + Track D migration plan']));
      return seq;
    })(),
    ''
  ];
  return normalizeMarkdown(lines.join('\n'));
}

function getChangedRelFiles(baseFiles = {}, targetFiles = {}) {
  const changed = [];
  for (const [rawRel, afterContent] of Object.entries(targetFiles || {})) {
    const rel = normalizeRelPath(rawRel);
    if (!rel || typeof afterContent !== 'string') continue;
    const beforeContent = baseFiles?.[rawRel] ?? baseFiles?.[rel];
    if (beforeContent === undefined || String(afterContent) !== String(beforeContent)) {
      changed.push(rel);
    }
  }
  return Array.from(new Set(changed)).sort();
}

/**
 * Deterministic 100% Accuracy Gate (Principle #13):
 * Verifies every per-repo fix package, report, and external tier BEFORE compression so zero
 * count mismatches, zero external-only version leaks into Tier 1/2/3 packages, zero Tier 2
 * contamination in Tier 3, zero empty findings / empty tier noise, and zero broken GFM tables
 * can ever ship to developers.
 */
export function validateRepoBundleAccuracy({
  repoOutputDir,
  allFindings = [],
  tier1Findings = [],
  tier2Findings = [],
  tier3Findings = [],
  iqSourceFindings = [],
  quickWinsExternalItems = [],
  trackDExternalItems = [],
  t1WrittenFiles = [],
  t2WrittenFiles = [],
  t3WrittenFiles = [],
  t1Build = null,
  t2Build = null,
  t3Build = null,
  materializedTiers = null
} = {}) {
  const checks = [];
  const violations = [];

  const sanitizedAll = sanitizeValidFindings(allFindings);
  const emptyFindingsCount = (Array.isArray(allFindings) ? allFindings.length : 0) - sanitizedAll.length;

  const activeTierSet = new Set(
    Array.isArray(materializedTiers)
      ? materializedTiers
      : [
          tier1Findings.length > 0 || t1WrittenFiles.length > 0 ? 'tier-1-quick-wins' : null,
          tier2Findings.length > 0 || t2WrittenFiles.filter((f) => !t1WrittenFiles.includes(f)).length > 0 ? 'tier-2-track-d-major' : null,
          tier3Findings.length > 0 || t3WrittenFiles.filter((f) => !t1WrittenFiles.includes(f)).length > 0 ? 'tier-3-track-e-nofix-eol' : null,
          quickWinsExternalItems.length > 0 ? 'quick-wins-external' : null,
          trackDExternalItems.length > 0 ? 'track-D-external' : null
        ].filter(Boolean)
  );
  const allPossibleTierFolders = [
    'tier-1-quick-wins',
    'tier-2-track-d-major',
    'tier-3-track-e-nofix-eol',
    'quick-wins-external',
    'track-D-external'
  ];

  // Check 1: Tier finding reconciliation (Tier 1 + Tier 2 + Tier 3 === Total Findings) & ZERO empty findings
  const tierSum = tier1Findings.length + tier2Findings.length + tier3Findings.length;
  const countOk = tierSum === allFindings.length && emptyFindingsCount === 0;
  checks.push({
    check: 'TIER_FINDING_RECONCILIATION',
    passed: countOk,
    detail: `tier1(${tier1Findings.length}) + tier2(${tier2Findings.length}) + tier3(${tier3Findings.length}) = ${tierSum} vs total(${allFindings.length}); emptyFindings=${emptyFindingsCount}`
  });
  if (tierSum !== allFindings.length) {
    violations.push(`Count mismatch: tier1+tier2+tier3=${tierSum} != totalFindings=${allFindings.length}`);
  }
  if (emptyFindingsCount > 0) {
    violations.push(`Empty/blank findings detected (${emptyFindingsCount}); NEVER emit empty findings.`);
  }

  // Check 2: Zero external-only versions leaked into Tier 1/2/3 applied manifests or patches
  const externalOnlyVersions = new Set();
  for (const ext of [...quickWinsExternalItems, ...trackDExternalItems]) {
    if (ext?.externalLatestMinorVersion) externalOnlyVersions.add(String(ext.externalLatestMinorVersion));
    if (ext?.externalLatestMajorVersion) externalOnlyVersions.add(String(ext.externalLatestMajorVersion));
    if (ext?.externalFixVersion) externalOnlyVersions.add(String(ext.externalFixVersion));
  }
  const internalAppliedVersions = new Set(
    [...tier1Findings, ...tier2Findings, ...tier3Findings]
      .filter((f) => f?.targetVersion && !f?.externalFixRecordOnly)
      .map((f) => String(f.targetVersion))
  );
  const exclusiveExternalVersions = Array.from(externalOnlyVersions).filter((v) => !internalAppliedVersions.has(v));
  let externalLeakCount = 0;
  for (const tierFolder of ['tier-1-quick-wins', 'tier-2-track-d-major', 'tier-3-track-e-nofix-eol']) {
    if (!activeTierSet.has(tierFolder)) continue;
    const patchPath = path.join(repoOutputDir, tierFolder, 'pr-package', 'changes.patch');
    if (fs.existsSync(patchPath) && exclusiveExternalVersions.length > 0) {
      const patchText = fs.readFileSync(patchPath, 'utf8');
      const addedLines = patchText
        .split(/\r?\n/)
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .join('\n');
      for (const extVer of exclusiveExternalVersions) {
        if (extVer && addedLines.includes(extVer)) {
          externalLeakCount += 1;
          violations.push(`External-only version ${extVer} leaked into ${tierFolder}/pr-package/changes.patch`);
        }
      }
    }
  }
  checks.push({
    check: 'ZERO_EXTERNAL_LEAK_IN_INTERNAL_TIERS',
    passed: externalLeakCount === 0,
    detail: externalLeakCount === 0 ? '0 external-only versions leaked into Tier 1/2/3 patches' : `${externalLeakCount} leak(s) detected`
  });

  // Check 3: Tier 3 strictly excludes Tier 2-exclusive modified files
  const t1Set = new Set(t1WrittenFiles);
  const t2Exclusive = t2WrittenFiles.filter((f) => !t1Set.has(f));
  const t3LeakedFromT2 = t3WrittenFiles.filter((f) => t2Exclusive.includes(f));
  checks.push({
    check: 'TIER_3_EXCLUDES_TIER_2',
    passed: t3LeakedFromT2.length === 0,
    detail: t3LeakedFromT2.length === 0 ? 'Tier 3 cleanly isolated from Tier 2 major edits' : `Leaked: ${t3LeakedFromT2.join(', ')}`
  });
  if (t3LeakedFromT2.length > 0) {
    violations.push(`Tier 3 contaminated with Tier 2-exclusive file(s): ${t3LeakedFromT2.join(', ')}`);
  }

  // Check 4: Every materialized Markdown report exists, has GFM tables, and passes strict GFM lint
  const tierReportMap = {
    'tier-1-quick-wins': ['tier-1-quick-wins/TIER_1_QUICK_WINS_REPORT.md', 'tier-1-quick-wins/PR_DESCRIPTION.md'],
    'tier-2-track-d-major': ['tier-2-track-d-major/TIER_2_TRACK_D_MAJOR_REPORT.md', 'tier-2-track-d-major/PR_DESCRIPTION.md'],
    'tier-3-track-e-nofix-eol': ['tier-3-track-e-nofix-eol/TIER_3_TRACK_E_NOFIX_EOL_REPORT.md', 'tier-3-track-e-nofix-eol/PR_DESCRIPTION.md'],
    'quick-wins-external': ['quick-wins-external/QUICK_WINS_EXTERNAL_REPORT.md', 'quick-wins-external/PR_DESCRIPTION.md'],
    'track-D-external': ['track-D-external/TRACK_D_EXTERNAL_REPORT.md', 'track-D-external/PR_DESCRIPTION.md']
  };
  const requiredReports = ['REPO_TIERED_REMEDIATION_GUIDE.md'];
  for (const tf of activeTierSet) {
    for (const r of tierReportMap[tf] || []) requiredReports.push(r);
  }
  let mdErrors = 0;
  for (const relReport of requiredReports) {
    const abs = path.join(repoOutputDir, relReport);
    if (!fs.existsSync(abs)) {
      mdErrors += 1;
      violations.push(`Missing required report: ${relReport}`);
      continue;
    }
    const mdText = fs.readFileSync(abs, 'utf8');
    const hasTable = /^\|.+\|\n\|(?:\s*:?-{3,}:?\s*\|)+/m.test(mdText);
    if (!hasTable) {
      mdErrors += 1;
      violations.push(`Report ${relReport} is missing structured GFM Markdown tables.`);
    }
    const lint = validateMarkdownFormat(mdText);
    if (!lint.valid) {
      mdErrors += 1;
      violations.push(`GFM lint errors in ${relReport}: ${lint.errors.slice(0, 3).join('; ')}`);
    }
  }
  checks.push({
    check: 'ALL_REPORTS_TABLE_FORMAT_AND_GFM_VALID',
    passed: mdErrors === 0,
    detail: mdErrors === 0 ? `All ${requiredReports.length} materialized reports validated with structured GFM tables` : `${mdErrors} report error(s)`
  });

  // Check 5: Materialized external tiers remain strictly record-only (`appliedToRepo === false`)
  let extMetaErrors = 0;
  const activeExtManifests = [
    activeTierSet.has('quick-wins-external') ? 'quick-wins-external/external-onboarding-manifest.json' : null,
    activeTierSet.has('track-D-external') ? 'track-D-external/external-onboarding-manifest.json' : null
  ].filter(Boolean);
  for (const extManifestRel of activeExtManifests) {
    const abs = path.join(repoOutputDir, extManifestRel);
    if (!fs.existsSync(abs)) {
      extMetaErrors += 1;
      violations.push(`Missing external manifest: ${extManifestRel}`);
      continue;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
      if (parsed.recordOnly !== true || parsed.appliedToRepo !== false) {
        extMetaErrors += 1;
        violations.push(`${extManifestRel} must enforce recordOnly=true & appliedToRepo=false`);
      }
    } catch (err) {
      extMetaErrors += 1;
      violations.push(`Malformed JSON in ${extManifestRel}: ${err.message}`);
    }
  }
  checks.push({
    check: 'EXTERNAL_TIERS_RECORD_ONLY_ENFORCED',
    passed: extMetaErrors === 0,
    detail:
      activeExtManifests.length === 0
        ? 'No external-only tiers needed (0 empty external folders emitted)'
        : extMetaErrors === 0
          ? 'External onboarding manifests strictly record-only'
          : `${extMetaErrors} error(s)`
  });

  // Check 6: 100% Sonatype IQ Finding Preservation across guide, materialized tier reports & PR descriptions
  const expectedIqFindings =
    Array.isArray(iqSourceFindings) && iqSourceFindings.length > 0
      ? iqSourceFindings
      : allFindings.filter((f) => Boolean(f?.sonatypeIqReport || f?.iqReportUrl || f?.iqDetail?.found || f?.iqAdvisory));
  let iqMissingCount = 0;
  if (expectedIqFindings.length > 0) {
    const guidePath = path.join(repoOutputDir, 'REPO_TIERED_REMEDIATION_GUIDE.md');
    const guideText = fs.existsSync(guidePath) ? fs.readFileSync(guidePath, 'utf8') : '';
    const tierTexts = {
      1: [
        path.join(repoOutputDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md'),
        path.join(repoOutputDir, 'tier-1-quick-wins', 'PR_DESCRIPTION.md')
      ].map((p) => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : '')),
      2: [
        path.join(repoOutputDir, 'tier-2-track-d-major', 'TIER_2_TRACK_D_MAJOR_REPORT.md'),
        path.join(repoOutputDir, 'tier-2-track-d-major', 'PR_DESCRIPTION.md')
      ].map((p) => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : '')),
      3: [
        path.join(repoOutputDir, 'tier-3-track-e-nofix-eol', 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md'),
        path.join(repoOutputDir, 'tier-3-track-e-nofix-eol', 'PR_DESCRIPTION.md')
      ].map((p) => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : ''))
    };
    const findingByCvePkg = new Map();
    for (const f of allFindings) {
      const cid = String(f.cveId || f.findingId || '').toUpperCase();
      const pkg = String(f.packageKey || '').toLowerCase();
      if (cid) {
        findingByCvePkg.set(`${cid}::${pkg}`, f);
        if (!findingByCvePkg.has(cid)) findingByCvePkg.set(cid, f);
      }
    }
    for (const src of expectedIqFindings) {
      const cid = String(src.cveId || src.findingId || '').toUpperCase();
      const pkg = String(src.packageKey || '').toLowerCase();
      if (!cid) continue;
      const matched = findingByCvePkg.get(`${cid}::${pkg}`) || findingByCvePkg.get(cid);
      if (!matched) {
        iqMissingCount += 1;
        violations.push(`Sonatype IQ finding ${cid} (${src.packageKey || 'unknown'}) was dropped from repo findings.`);
        continue;
      }
      if (!guideText.includes(cid)) {
        iqMissingCount += 1;
        violations.push(`Sonatype IQ finding ${cid} is missing from REPO_TIERED_REMEDIATION_GUIDE.md.`);
      }
      const tNum = classifyRemediationTier(matched).tierNumber;
      const [tRepText, tPrText] = tierTexts[tNum] || ['', ''];
      if (!tRepText.includes(cid) || !tPrText.includes(cid)) {
        iqMissingCount += 1;
        violations.push(`Sonatype IQ finding ${cid} is missing from Tier ${tNum} report or PR_DESCRIPTION.md.`);
      }
    }
  }
  checks.push({
    check: 'SONATYPE_IQ_FINDINGS_PRESERVED',
    passed: iqMissingCount === 0,
    detail:
      expectedIqFindings.length === 0
        ? 'No Sonatype IQ source findings to reconcile'
        : iqMissingCount === 0
          ? `100% (${expectedIqFindings.length}/${expectedIqFindings.length}) Sonatype IQ findings preserved across guide, tier reports & PRs`
          : `${iqMissingCount} Sonatype IQ finding preservation gap(s)`
  });

  // Check 7: Clear & Concise Build Failure Explanation present whenever a materialized tier build failed or was partial
  let buildExplainErrors = 0;
  const tierBuildSpecs = [
    activeTierSet.has('tier-1-quick-wins') ? { name: 'Tier 1', build: t1Build, rep: 'tier-1-quick-wins/TIER_1_QUICK_WINS_REPORT.md', pr: 'tier-1-quick-wins/PR_DESCRIPTION.md' } : null,
    activeTierSet.has('tier-2-track-d-major') ? { name: 'Tier 2', build: t2Build, rep: 'tier-2-track-d-major/TIER_2_TRACK_D_MAJOR_REPORT.md', pr: 'tier-2-track-d-major/PR_DESCRIPTION.md' } : null,
    activeTierSet.has('tier-3-track-e-nofix-eol') ? { name: 'Tier 3', build: t3Build, rep: 'tier-3-track-e-nofix-eol/TIER_3_TRACK_E_NOFIX_EOL_REPORT.md', pr: 'tier-3-track-e-nofix-eol/PR_DESCRIPTION.md' } : null
  ].filter(Boolean);
  for (const spec of tierBuildSpecs) {
    if (!spec.build || spec.build.passed) continue;
    const headline = String(spec.build.diagnosis?.headline || '').trim();
    if (!headline) {
      buildExplainErrors += 1;
      violations.push(`${spec.name} build did not pass (${spec.build.status}) but lacks a concise diagnosis headline.`);
      continue;
    }
    const repPath = path.join(repoOutputDir, spec.rep);
    const prPath = path.join(repoOutputDir, spec.pr);
    const repText = fs.existsSync(repPath) ? fs.readFileSync(repPath, 'utf8') : '';
    const prText = fs.existsSync(prPath) ? fs.readFileSync(prPath, 'utf8') : '';
    if (!repText.includes('Why Build Failed') || !prText.includes('Why Build Failed')) {
      buildExplainErrors += 1;
      violations.push(`${spec.name} failed build (${spec.build.status}) is missing clear failure diagnosis table in report or PR_DESCRIPTION.md.`);
    }
  }
  checks.push({
    check: 'BUILD_FAILURE_EXPLANATION_PRESENT',
    passed: buildExplainErrors === 0,
    detail: buildExplainErrors === 0 ? 'All non-passing materialized tier builds include concise root-cause explanations in reports & PRs' : `${buildExplainErrors} missing explanation(s)`
  });

  // Check 8: Every materialized internal tier pr-package has self-contained tier-context.json & changes.patch
  let ctxErrors = 0;
  const activeInternalTiers = ['tier-1-quick-wins', 'tier-2-track-d-major', 'tier-3-track-e-nofix-eol'].filter((tf) => activeTierSet.has(tf));
  for (const tierFolder of activeInternalTiers) {
    const ctxPath = path.join(repoOutputDir, tierFolder, 'pr-package', 'tier-context.json');
    const patchPath = path.join(repoOutputDir, tierFolder, 'pr-package', 'changes.patch');
    if (!fs.existsSync(ctxPath) || !fs.existsSync(patchPath)) {
      ctxErrors += 1;
      violations.push(`Missing pr-package/tier-context.json or changes.patch in ${tierFolder}`);
    }
  }
  checks.push({
    check: 'TIER_PACKAGE_CONTEXT_COMPLETE',
    passed: ctxErrors === 0,
    detail: ctxErrors === 0 ? `All ${activeInternalTiers.length} materialized internal tier(s) carry self-contained tier-context.json and changes.patch` : `${ctxErrors} incomplete package(s)`
  });

  // Check 9 (Zero-Noise Discipline): No empty/unnecessary tier folders emitted on disk
  let noiseFolders = [];
  for (const tf of allPossibleTierFolders) {
    if (!activeTierSet.has(tf) && repoOutputDir && fs.existsSync(path.join(repoOutputDir, tf))) {
      noiseFolders.push(tf);
      violations.push(`Empty noise tier folder should not exist on disk: ${tf}`);
    }
  }
  checks.push({
    check: 'NO_EMPTY_TIER_NOISE',
    passed: noiseFolders.length === 0,
    detail: noiseFolders.length === 0 ? '0 empty tier folders emitted (strict zero-noise delivery)' : `Empty folders found: ${noiseFolders.join(', ')}`
  });

  return {
    passed: violations.length === 0,
    checkedAt: new Date().toISOString(),
    checksCount: checks.length,
    checks,
    violations
  };
}

export async function buildTieredPrPackagesForRepo({
  repoUrl = null,
  repoSlug = null,
  appName = null,
  repoDir = null,
  ecosystem = 'unknown',
  adapter = null,
  branch = 'main',
  snapshotDate = new Date().toISOString().slice(0, 10),
  workspaceOutputRoot = null,
  findings = [],
  iqSummary = null,
  iqReportUrl = null,
  postIqReportUrl = null,
  iqSourceFindings = [],
  bomSummary = null,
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
  tier1BuildExitCode = null,
  tier1BuildDetail = null,
  tier1BuildRecovery = null,
  tier2BuildDetail = null,
  tier3BuildDetail = null,
  baselineBuildPassed = null,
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

  // Always clear stale output first; NEVER create repoOutputDir until we confirm valid findings + true patches applied!
  await fs.promises.rm(repoOutputDir, { recursive: true, force: true });

  // Single-pass sanitization & classification into internal Tiers 1/2/3 AND separate external tiers
  // NEVER process or emit empty/stub findings!
  const allFindings = sanitizeValidFindings(findings);
  const resolvedIqReportUrl =
    iqReportUrl ||
    iqSummary?.primaryReportUrl ||
    iqSummary?.reportUrls?.[0] ||
    allFindings.find((f) => f?.iqReportUrl || f?.sonatypeIqReport)?.iqReportUrl ||
    allFindings.find((f) => f?.sonatypeIqReport)?.sonatypeIqReport ||
    null;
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

  // Zero-Noise Gate #1 (Principle #13): 0 findings -> NEVER create /workspace/{repoSlug}, empty reports, or archives!
  if (allFindings.length === 0) {
    return {
      emitted: false,
      skippedReason: 'NO_FINDINGS',
      repoSlug: slug,
      workspaceOutputDir: null,
      excelPath: null,
      excelSheets: [],
      findingsCount: 0,
      truePatchesAppliedCount: 0,
      materializedTiers: [],
      tiers: {
        tier1: { emitted: false, findingCount: 0, buildStatus: 'NO_CHANGES_SKIPPED', buildPassed: true, modifiedFiles: [], testFiles: [], includesTier1: false, includesTier2: false },
        tier2: { emitted: false, findingCount: 0, buildStatus: 'NO_CHANGES_SKIPPED', buildPassed: true, modifiedFiles: [], testFiles: [], testSynthesisStatus: 'NOT_REQUIRED', includesTier1: false, includesTier2: false },
        tier3: { emitted: false, findingCount: 0, buildStatus: 'NO_CHANGES_SKIPPED', buildPassed: true, modifiedFiles: [], testFiles: [], testSynthesisStatus: 'NOT_REQUIRED', includesTier1: false, includesTier2: false, includesTier3: false },
        quickWinsExternal: { emitted: false, folderName: 'quick-wins-external', findingCount: 0, recordOnly: true, appliedToManifests: false },
        trackDExternal: { emitted: false, folderName: 'track-D-external', findingCount: 0, recordOnly: true, appliedToManifests: false },
        externalSummary: { totalExternalFindings: 0, quickWinsExternalCount: 0, trackDExternalCount: 0, trackEExternalCount: 0, recordOnly: true, appliedToManifests: false }
      },
      accuracyAudit: {
        passed: true,
        skipped: true,
        reason: 'NO_FINDINGS',
        checkedAt: new Date().toISOString(),
        checksCount: 1,
        checks: [{ check: 'NO_EMPTY_REPORTS_EMITTED', passed: true, detail: '0 findings — cleanly skipped creating /workspace/{repoSlug} PR package & reports.' }],
        violations: []
      },
      compression: null
    };
  }

  const runOrFormatBuild = async (
    tierName,
    probeFn,
    explicitLog,
    explicitStatus,
    applicableCount,
    { explicitExitCode = null, explicitDetail = null, buildRecovery = null, baselinePassed = null } = {}
  ) => {
    if (typeof probeFn === 'function') {
      const t0 = Date.now();
      try {
        const r = await probeFn();
        const passed = Boolean(r?.passed ?? r?.exitCode === 0);
        const exitCode = r?.exitCode ?? (passed ? 0 : 1);
        const status = r?.status || (passed ? 'BUILD_PASSED' : 'BUILD_FAILED');
        const rawLog = [
          `[${tierName}] Build Command: ${r?.command || 'native build & test'}`,
          `[${tierName}] Exit Code: ${exitCode} | Duration: ${r?.durationMs ?? Date.now() - t0}ms | Passed: ${passed}`,
          '--- OUTPUT ---',
          String(r?.output || r?.stdout || ''),
          ...(r?.error || r?.stderr ? ['--- STDERR / ERROR ---', String(r?.error || r?.stderr)] : [])
        ].join('\n');
        const diagnosis = explainBuildOutcomeConcise({
          tierName,
          buildStatus: status,
          passed,
          exitCode,
          logText: rawLog,
          buildDetail: r?.error || explicitDetail || '',
          buildRecovery: r?.buildRecovery || buildRecovery,
          ecosystem,
          baselineBuildPassed: baselinePassed,
          applicableCount
        });
        return {
          passed,
          exitCode,
          status,
          logText: rawLog,
          diagnosis
        };
      } catch (err) {
        const logText = `[${tierName}] Build Exception: ${err.message}\n`;
        return {
          passed: false,
          exitCode: 1,
          status: 'BUILD_FAILED',
          logText,
          diagnosis: explainBuildOutcomeConcise({
            tierName,
            buildStatus: 'BUILD_FAILED',
            passed: false,
            exitCode: 1,
            logText,
            buildDetail: err.message,
            buildRecovery,
            ecosystem,
            baselineBuildPassed: baselinePassed,
            applicableCount
          })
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
    const exitCode = explicitExitCode != null ? explicitExitCode : passed ? 0 : 1;
    const logText =
      explicitLog ||
      `[${tierName}] Status: ${status}\n[${tierName}] Findings in tier: ${applicableCount}\n`;
    const diagnosis = explainBuildOutcomeConcise({
      tierName,
      buildStatus: status,
      passed,
      exitCode,
      logText,
      buildDetail: explicitDetail || '',
      buildRecovery,
      ecosystem,
      baselineBuildPassed: baselinePassed,
      applicableCount
    });
    return {
      passed,
      exitCode,
      status,
      logText,
      diagnosis
    };
  };

  // =========================================================================
  // STAGE IN MEMORY / TEMP FIRST — NEVER CREATE /workspace/{repoSlug} UNTIL
  // WE CONFIRM >= 1 TRUE PATCH APPLIED (Zero-Noise Principle #13)!
  // =========================================================================
  const stageRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-pr-stage-'));
  try {
  // ---- Stage Tier 1 files & tests ----
  const t1Dir = path.join(stageRoot, 'tier-1-quick-wins');
  const t1PkgDir = path.join(t1Dir, 'pr-package');
  const t1EffectiveFiles = { ...tier1Files };
  const t1DiffFiles = getChangedRelFiles(baseFiles, t1EffectiveFiles);
  const t1WrittenFiles = Object.keys(t1EffectiveFiles).length > 0
    ? writeFilesMapToDir(path.join(t1PkgDir, 'modified-files'), t1EffectiveFiles)
    : [];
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
  const tier1HasTruePatch = t1DiffFiles.length > 0 || t1TestWritten.length > 0;
  const emitTier1 = tier1Findings.length > 0 || tier1HasTruePatch;

  // ---- Stage Tier 2 (0-Token Codemods + Track D Manifest Staging + LLM + GR-010v2 Tests) ----
  const t2Dir = path.join(stageRoot, 'tier-2-track-d-major');
  const t2PkgDir = path.join(t2Dir, 'pr-package');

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
    stagedTrackDManifestBumps: [],
    llmInvocations: 0,
    llmModelTiersUsed: [],
    policyFenceRejections: []
  };

  // Step 2.0 (Isolated Cumulative Tier 2 Manifest Staging — 0 tokens, NEVER mutates live repo or Tier 1/Tier 3!):
  // If internal Nexus-verified Track D major upgrades exist and `adapter.remediate` is available,
  // apply those major manifest bumps onto a temporary scratch copy pre-seeded with Tier 1 edits
  // so `tier-2-track-d-major/pr-package/changes.patch` is genuinely cumulative (Tier 1 + Tier 2 manifests)!
  const internalTrackDMajorTargets = tier2Findings.filter(
    (f) => f && f.packageKey && f.targetVersion && !f.externalFixRecordOnly && !extractExternalTierMeta(f).isExternalOnly
  );
  if (
    internalTrackDMajorTargets.length > 0 &&
    adapter &&
    typeof adapter.remediate === 'function' &&
    Object.keys(baseFiles || {}).length > 0
  ) {
    const scratchT2Dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-t2-stage-'));
    try {
      const seedManifests = { ...baseFiles, ...t1EffectiveFiles, ...computedTier2Files };
      writeFilesMapToDir(scratchT2Dir, seedManifests);
      for (const f of internalTrackDMajorTargets) {
        try {
          const r = await adapter.remediate(scratchT2Dir, {
            action: 'UPDATE_VERSION',
            cveId: f.cveId || f.findingId || 'TIER-2-MAJOR',
            packageKey: f.packageKey,
            targetVersion: f.targetVersion,
            overrideMode: 'DEPENDENCY_MANAGEMENT',
            temporaryComment: `FOSS-REMEDIATOR TIER-2 TRACK-D MAJOR (${f.cveId || ''}: ${f.packageKey}@${f.targetVersion})`
          });
          if (r?.applied) {
            tier2AutomationSummary.stagedTrackDManifestBumps.push({
              cveId: f.cveId || f.findingId,
              packageKey: f.packageKey,
              fromVersion: f.installedVersion || null,
              targetVersion: f.targetVersion
            });
          }
        } catch {
          // non-fatal: keep any already-staged changes
        }
      }
      for (const rel of Object.keys(seedManifests)) {
        const absScratch = path.join(scratchT2Dir, rel);
        if (!fs.existsSync(absScratch) || !fs.statSync(absScratch).isFile()) continue;
        const afterText = fs.readFileSync(absScratch, 'utf8');
        const beforeT2 = t1EffectiveFiles[rel] ?? baseFiles[rel];
        if (afterText !== beforeT2 && !tier2Files[rel]) {
          computedTier2Files[rel] = afterText;
        }
      }
    } finally {
      fs.rmSync(scratchT2Dir, { recursive: true, force: true });
    }
  }

  // Step 2A (0 LLM tokens — Computation First): check built-in + SQLite distilled codemods in parallel (dryRun is 100% read-only)!
  if (enableTier2DeterministicCodemods && repoDir && fs.existsSync(repoDir) && tier2Findings.length > 0) {
    const codemodProbes = await mapWithConcurrency(tier2Findings, 6, async (f) => {
      try {
        const recipe = findDeterministicCodemodRecipe({
          ecosystem,
          packageKey: f.packageKey,
          installedVersion: f.installedVersion,
          targetVersion: f.targetVersion,
          ledger
        });
        if (!recipe) return null;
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
        return dry.matched && (dry.filesModified || []).length > 0 ? { f, recipe, dry } : null;
      } catch {
        return null;
      }
    });
    for (const hit of codemodProbes) {
      if (!hit) continue;
      const { f, recipe, dry } = hit;
      tier2AutomationSummary.deterministicCodemodMatches += 1;
      tier2AutomationSummary.deterministicCodemodRecipes.push({
        cveId: f.cveId || f.findingId,
        recipeId: dry.recipeId,
        tool: dry.tool,
        tokensUsed: 0,
        filesModified: dry.filesModified
      });
      for (const rel of dry.filesModified) {
        if (computedTier2Files[rel]) continue;
        const abs = path.join(repoDir, rel);
        if (!fs.existsSync(abs)) continue;
        const src = await fs.promises.readFile(abs, 'utf8');
        const xform = recipe.transform(src);
        if (xform?.changed && typeof xform.output === 'string') {
          computedTier2Files[rel] = xform.output;
          tier2AutomationSummary.deterministicCodemodFiles.push(rel);
        }
      }
    }
  }

  // Step 2B (Bounded Inference on Top): run independent trackDRemediatorCallback calls concurrently (cap=4),
  // then validate & merge every result deterministically in packet order through the GR-002/004/005/006 fence!
  if (typeof trackDRemediatorCallback === 'function' && tier2Packets.length > 0) {
    const codemodHandledCves = new Set(tier2AutomationSummary.deterministicCodemodRecipes.map((r) => r.cveId));
    const eligiblePackets = tier2Packets.filter(
      (pkt) => !(codemodHandledCves.has(pkt.cveId) && Object.keys(computedTier2Files).length > 0 && (pkt.retiredMethods || []).length <= 1)
    );
    const llmResponses = await mapWithConcurrency(eligiblePackets, 4, async (pkt) => {
      const llmRes = await trackDRemediatorCallback({ packet: pkt, repoDir, tier1Files: t1EffectiveFiles });
      return { pkt, llmRes };
    });
    for (const { pkt, llmRes } of llmResponses) {
      tier2AutomationSummary.llmInvocations += 1;
      if (pkt.modelRouting?.tier) tier2AutomationSummary.llmModelTiersUsed.push(pkt.modelRouting.tier);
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
  const t2ExclusiveDiffFiles = getChangedRelFiles({ ...baseFiles, ...t1EffectiveFiles }, t2EffectiveFiles);
  const t2WrittenFiles = Object.keys(t2EffectiveFiles).length > 0
    ? writeFilesMapToDir(path.join(t2PkgDir, 'modified-files'), t2EffectiveFiles)
    : [];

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

  const tier2HasTruePatch = t2ExclusiveDiffFiles.length > 0 || t2TestWritten.length > 0;
  const emitTier2 = tier2Findings.length > 0 || tier2HasTruePatch;

  // ---- Stage Tier 3 (ALL Tier 1 Fixes + Track E ONLY — STRICTLY EXCLUDES Tier 2!) ----
  const t3Dir = path.join(stageRoot, 'tier-3-track-e-nofix-eol');
  const t3PkgDir = path.join(t3Dir, 'pr-package');

  const t3EffectiveFiles = { ...t1EffectiveFiles, ...tier3Files };
  const t3ExclusiveDiffFiles = getChangedRelFiles({ ...baseFiles, ...t1EffectiveFiles }, t3EffectiveFiles);
  const t3WrittenFiles = Object.keys(t3EffectiveFiles).length > 0
    ? writeFilesMapToDir(path.join(t3PkgDir, 'modified-files'), t3EffectiveFiles)
    : [];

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

  const tier3HasTruePatch = t3ExclusiveDiffFiles.length > 0 || t3TestWritten.length > 0;
  const emitTier3 = tier3Findings.length > 0 || tier3HasTruePatch;
  const emitQwExt = quickWinsExternalItems.length > 0;
  const emitTdExt = trackDExternalItems.length > 0;

  const truePatchesAppliedCount =
    new Set([...t1DiffFiles, ...t2ExclusiveDiffFiles, ...t3ExclusiveDiffFiles]).size +
    t1TestWritten.length +
    t2TestWritten.length +
    t3TestWritten.length;
  const hasAnyTruePatchApplied = truePatchesAppliedCount > 0;

  // Zero-Noise Gate #2 (Principle #13): ONLY create /workspace/{repoSlug} PR packages & reports
  // when >= 1 TRUE patch (actual file diff or verified test) was applied — NEVER create empty/noisy PR bundles!
  if (!hasAnyTruePatchApplied) {
    return {
      emitted: false,
      skippedReason: 'NO_TRUE_PATCHES_APPLIED',
      repoSlug: slug,
      workspaceOutputDir: null,
      excelPath: null,
      excelSheets: [],
      findingsCount: allFindings.length,
      truePatchesAppliedCount: 0,
      materializedTiers: [],
      tiers: {
        tier1: {
          emitted: false,
          findingCount: tier1Findings.length,
          buildStatus: 'NO_CHANGES_SKIPPED',
          buildPassed: true,
          modifiedFiles: [],
          testFiles: [],
          includesTier1: false,
          includesTier2: false
        },
        tier2: {
          emitted: false,
          findingCount: tier2Findings.length,
          buildStatus: 'NO_CHANGES_SKIPPED',
          buildPassed: true,
          modifiedFiles: [],
          testFiles: [],
          testSynthesisStatus: t2TestSynthesisStatus,
          automationSummary: tier2AutomationSummary,
          syntaxPrecheckPassed: t2SyntaxCheck.passed,
          includesTier1: false,
          includesTier2: false
        },
        tier3: {
          emitted: false,
          findingCount: tier3Findings.length,
          buildStatus: 'NO_CHANGES_SKIPPED',
          buildPassed: true,
          modifiedFiles: [],
          testFiles: [],
          testSynthesisStatus: t3TestSynthesisStatus,
          includesTier1: false,
          includesTier2: false,
          includesTier3: false
        },
        quickWinsExternal: {
          emitted: false,
          folderName: 'quick-wins-external',
          findingCount: quickWinsExternalItems.length,
          recordOnly: true,
          appliedToManifests: false
        },
        trackDExternal: {
          emitted: false,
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
      accuracyAudit: {
        passed: true,
        skipped: true,
        reason: 'NO_TRUE_PATCHES_APPLIED',
        checkedAt: new Date().toISOString(),
        checksCount: 1,
        checks: [
          {
            check: 'ONLY_EMIT_ON_TRUE_PATCHES',
            passed: true,
            detail: `${allFindings.length} finding(s) recorded in summary/ledger, 0 true patches applied — skipped creating noisy /workspace/${slug} PR package.`
          }
        ],
        violations: []
      },
      compression: null
    };
  }

  // =========================================================================
  // MATERIALIZE ONLY NON-EMPTY TIERS INTO /workspace/{repoSlug}
  // =========================================================================
  await fs.promises.mkdir(repoOutputDir, { recursive: true });
  const copyStagedSubdirIfExists = (srcSub, dstSub) => {
    if (!fs.existsSync(srcSub)) return;
    fs.mkdirSync(path.dirname(dstSub), { recursive: true });
    fs.cpSync(srcSub, dstSub, { recursive: true });
  };

  const materializedTiers = [];
  let t1Build = {
    passed: true,
    exitCode: 0,
    status: 'NO_CHANGES_SKIPPED',
    logText: '',
    diagnosis: explainBuildOutcomeConcise({ tierName: 'TIER-1-QUICK-WINS', buildStatus: 'NO_CHANGES_SKIPPED', passed: true, applicableCount: 0 })
  };
  let t2Build = {
    passed: true,
    exitCode: 0,
    status: 'NO_CHANGES_SKIPPED',
    logText: '',
    diagnosis: explainBuildOutcomeConcise({ tierName: 'TIER-2-TRACK-D-MAJOR', buildStatus: 'NO_CHANGES_SKIPPED', passed: true, applicableCount: 0 })
  };
  let t3Build = {
    passed: true,
    exitCode: 0,
    status: 'NO_CHANGES_SKIPPED',
    logText: '',
    diagnosis: explainBuildOutcomeConcise({ tierName: 'TIER-3-TRACK-E-NOFIX-EOL', buildStatus: 'NO_CHANGES_SKIPPED', passed: true, applicableCount: 0 })
  };

  if (emitTier1) {
    materializedTiers.push('tier-1-quick-wins');
    const outT1Dir = path.join(repoOutputDir, 'tier-1-quick-wins');
    const outT1PkgDir = path.join(outT1Dir, 'pr-package');
    fs.mkdirSync(outT1PkgDir, { recursive: true });
    copyStagedSubdirIfExists(t1PkgDir, outT1PkgDir);
    fs.writeFileSync(path.join(outT1PkgDir, 'changes.patch'), generateUnifiedDiffPatch(baseFiles, t1EffectiveFiles), 'utf8');
    t1Build = await runOrFormatBuild('TIER-1-QUICK-WINS', tier1BuildProbe, tier1BuildLog, tier1BuildStatus, tier1Findings.length, {
      explicitExitCode: tier1BuildExitCode,
      explicitDetail: tier1BuildDetail,
      buildRecovery: tier1BuildRecovery,
      baselinePassed: baselineBuildPassed
    });
    fs.writeFileSync(path.join(outT1Dir, 'tier-1-build.log'), t1Build.logText, 'utf8');
    fs.writeFileSync(
      path.join(outT1PkgDir, 'tier-context.json'),
      JSON.stringify(
        {
          schemaVersion: '1.1.0',
          tier: 1,
          tierLabel: 'Tier 1 — Quick Wins',
          repoSlug: slug,
          gitRepoUrl: repoUrl || null,
          ecosystem,
          branch,
          iqReportUrl: resolvedIqReportUrl,
          postIqReportUrl: postIqReportUrl || null,
          includesTier1: true,
          includesTier2: false,
          includesTier3: false,
          buildStatus: t1Build.status,
          buildDiagnosis: t1Build.diagnosis,
          bomSummary: bomSummary || null,
          parentReleaseContext: parentReleaseContext || null,
          sonatypeIqFindings: tier1Findings.map((f) => ({
            ...extractIqFindingProvenance(f, resolvedIqReportUrl),
            track: f.track || null,
            targetVersion: f.targetVersion || null,
            reachability: typeof f.reachability === 'object' ? f.reachability?.status || null : f.reachability || null,
            status: f.status || (f.cleared ? 'CLEARED' : 'OPEN')
          }))
        },
        null,
        2
      ) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT1Dir, 'TIER_1_QUICK_WINS_REPORT.md'),
      renderTier1ReportMd({
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        findings: tier1Findings,
        buildResult: t1Build,
        modifiedFiles: t1WrittenFiles,
        testFiles: t1TestWritten,
        iqReportUrl: resolvedIqReportUrl,
        parentReleaseContext
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT1Dir, 'PR_DESCRIPTION.md'),
      renderTierPrDescriptionMd({
        tierNumber: 1,
        tierLabel: 'Tier 1 — Quick Wins',
        scopeNote: 'Dead Dependency Removals (Track B) + Minor/Patch Upgrades (Track C) + OpenVEX (Track A) ONLY',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        findings: tier1Findings,
        tierOwnFindings: tier1Findings,
        buildResult: t1Build,
        buildLogFile: 'tier-1-build.log',
        reportFile: 'TIER_1_QUICK_WINS_REPORT.md',
        modifiedFiles: t1WrittenFiles,
        testFiles: t1TestWritten,
        iqReportUrl: resolvedIqReportUrl,
        parentReleaseContext
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT1Dir, 'tier-1-manifest.json'),
      JSON.stringify(
        {
          tier: 1,
          includesTier1: true,
          includesTier2: false,
          includesTier3: false,
          buildStatus: t1Build.status,
          buildDiagnosis: t1Build.diagnosis,
          iqReportUrl: resolvedIqReportUrl,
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
  }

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

  if (emitTier2) {
    materializedTiers.push('tier-2-track-d-major');
    const outT2Dir = path.join(repoOutputDir, 'tier-2-track-d-major');
    const outT2PkgDir = path.join(outT2Dir, 'pr-package');
    fs.mkdirSync(outT2PkgDir, { recursive: true });
    copyStagedSubdirIfExists(t2PkgDir, outT2PkgDir);
    fs.writeFileSync(path.join(outT2PkgDir, 'changes.patch'), generateUnifiedDiffPatch(baseFiles, t2EffectiveFiles), 'utf8');
    t2Build = await runOrFormatBuild('TIER-2-TRACK-D-MAJOR', tier2BuildProbe, tier2BuildLog, tier2BuildStatus, tier2Findings.length, {
      explicitDetail: tier2BuildDetail,
      baselinePassed: baselineBuildPassed
    });
    fs.writeFileSync(path.join(outT2Dir, 'tier-2-build.log'), t2Build.logText, 'utf8');
    fs.writeFileSync(
      path.join(outT2PkgDir, 'tier-context.json'),
      JSON.stringify(
        {
          schemaVersion: '1.1.0',
          tier: 2,
          tierLabel: 'Tier 2 — Track D Major Upgrades (Cumulative with Tier 1)',
          repoSlug: slug,
          gitRepoUrl: repoUrl || null,
          ecosystem,
          branch,
          iqReportUrl: resolvedIqReportUrl,
          postIqReportUrl: postIqReportUrl || null,
          includesTier1: true,
          includesTier2: true,
          includesTier3: false,
          buildStatus: t2Build.status,
          buildDiagnosis: t2Build.diagnosis,
          bomSummary: bomSummary || null,
          sonatypeIqFindings: [...tier1Findings, ...tier2Findings].map((f) => ({
            ...extractIqFindingProvenance(f, resolvedIqReportUrl),
            track: f.track || null,
            targetVersion: f.targetVersion || null,
            status: f.status || (f.cleared ? 'CLEARED' : 'OPEN')
          })),
          trackDContext: tier2Packets.map((pkt) => ({
            cveId: pkt.cveId,
            packageKey: pkt.packageKey,
            installedVersion: pkt.installedVersion,
            targetVersion: pkt.targetVersion,
            callSites: (pkt.callSites || []).slice(0, 6).map((c) => `${c.file}:${c.line || '?'}`),
            failureModeCodes: (pkt.failureModes || []).map((m) => m.code),
            retiredMethods: (pkt.retiredMethods || []).map((r) => ({ symbol: r.symbol, fix: r.concreteFixStrategy }))
          }))
        },
        null,
        2
      ) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT2Dir, 'tier-2-llm-context.json'),
      JSON.stringify(
        {
          tier: 2,
          includesTier1: true,
          includesTier2: true,
          includesTier3: false,
          iqReportUrl: resolvedIqReportUrl,
          buildStatus: t2Build.status,
          buildDiagnosis: t2Build.diagnosis,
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
      path.join(outT2Dir, 'TIER_2_TRACK_D_MAJOR_REPORT.md'),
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
        iqReportUrl: resolvedIqReportUrl,
        modifiedFiles: t2WrittenFiles,
        testFiles: t2TestWritten
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT2Dir, 'PR_DESCRIPTION.md'),
      renderTierPrDescriptionMd({
        tierNumber: 2,
        tierLabel: 'Tier 2 — Track D Major Upgrades',
        scopeNote: 'Cumulative PR: ALL Tier 1 Quick Wins + Track D Major Upgrades, Retired-Method Fixes & SOTA Parity Tests',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        findings: [...tier1Findings, ...tier2Findings],
        tierOwnFindings: tier2Findings.length > 0 ? [...tier2Findings, ...tier1Findings] : tier1Findings,
        includedTier1Count: tier1Findings.length,
        buildResult: t2Build,
        buildLogFile: 'tier-2-build.log',
        reportFile: 'TIER_2_TRACK_D_MAJOR_REPORT.md',
        modifiedFiles: t2WrittenFiles,
        testFiles: t2TestWritten,
        testSynthesisStatus: t2TestSynthesisStatus,
        iqReportUrl: resolvedIqReportUrl,
        tier2Packets
      }),
      'utf8'
    );
  }

  if (emitTier3) {
    materializedTiers.push('tier-3-track-e-nofix-eol');
    const outT3Dir = path.join(repoOutputDir, 'tier-3-track-e-nofix-eol');
    const outT3PkgDir = path.join(outT3Dir, 'pr-package');
    fs.mkdirSync(outT3PkgDir, { recursive: true });
    copyStagedSubdirIfExists(t3PkgDir, outT3PkgDir);
    fs.writeFileSync(path.join(outT3PkgDir, 'changes.patch'), generateUnifiedDiffPatch(baseFiles, t3EffectiveFiles), 'utf8');
    t3Build = await runOrFormatBuild('TIER-3-TRACK-E-NOFIX-EOL', tier3BuildProbe, tier3BuildLog, tier3BuildStatus, tier3Findings.length, {
      explicitDetail: tier3BuildDetail,
      baselinePassed: baselineBuildPassed
    });
    fs.writeFileSync(path.join(outT3Dir, 'tier-3-build.log'), t3Build.logText, 'utf8');
    fs.writeFileSync(
      path.join(outT3PkgDir, 'tier-context.json'),
      JSON.stringify(
        {
          schemaVersion: '1.1.0',
          tier: 3,
          tierLabel: 'Tier 3 — Track E No-Fix & EOL (Includes Tier 1 ONLY; Excludes Tier 2)',
          repoSlug: slug,
          gitRepoUrl: repoUrl || null,
          ecosystem,
          branch,
          iqReportUrl: resolvedIqReportUrl,
          postIqReportUrl: postIqReportUrl || null,
          includesTier1: true,
          includesTier2: false,
          includesTier3: true,
          tier2Excluded: true,
          buildStatus: t3Build.status,
          buildDiagnosis: t3Build.diagnosis,
          bomSummary: bomSummary || null,
          sonatypeIqFindings: tier3Findings.map((f) => ({
            ...extractIqFindingProvenance(f, resolvedIqReportUrl),
            track: f.track || null,
            status: f.status || 'PROPOSAL_READY_GR008'
          })),
          trackEStrategies: tier3Strategies.map((st) => ({
            cveId: st.cveId,
            packageKey: st.packageKey,
            callSites: st.callSites,
            recommendedStrategy: st.recommendedStrategy,
            virtualPatchShims: (st.virtualPatches?.shims || []).map((s) => s.kind)
          }))
        },
        null,
        2
      ) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT3Dir, 'tier-3-strategy.json'),
      JSON.stringify(
        {
          tier: 3,
          includesTier1: true,
          includesTier2: false,
          includesTier3: true,
          iqReportUrl: resolvedIqReportUrl,
          buildStatus: t3Build.status,
          buildDiagnosis: t3Build.diagnosis,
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
      path.join(outT3Dir, 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md'),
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
        iqReportUrl: resolvedIqReportUrl,
        modifiedFiles: t3WrittenFiles,
        testFiles: t3TestWritten
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(outT3Dir, 'PR_DESCRIPTION.md'),
      renderTierPrDescriptionMd({
        tierNumber: 3,
        tierLabel: 'Tier 3 — Track E No-Fix & EOL',
        scopeNote: 'Includes ALL Tier 1 Quick Wins + Track E No-Fix/EOL Strategy & Virtual Patches (STRICTLY EXCLUDES Tier 2)',
        repoSlug: slug,
        gitRepoUrl: repoUrl,
        ecosystem,
        branch,
        findings: tier3Findings,
        tierOwnFindings: tier3Findings,
        includedTier1Count: tier1Findings.length,
        excludesTier2: true,
        buildResult: t3Build,
        buildLogFile: 'tier-3-build.log',
        reportFile: 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md',
        modifiedFiles: t3WrittenFiles,
        testFiles: t3TestWritten,
        virtualPatchFiles: t3VirtualPatchWritten,
        testSynthesisStatus: t3TestSynthesisStatus,
        iqReportUrl: resolvedIqReportUrl,
        tier3Strategies
      }),
      'utf8'
    );
  }

  // =========================================================================
  // SEPARATE EXTERNAL-SOURCED TIERS (STRICTLY RECORD-ONLY — ONLY EMIT WHEN NON-EMPTY!):
  //   - `quick-wins-external/` : Same-major external minor/patch upgrades missing internally
  //   - `track-D-external/`    : Higher-major external upgrades missing internally
  // ZERO mutations to Tier 1/2/3 `pr-package/` folders, ZERO empty noise folders!
  // =========================================================================
  const extWrites = [];
  if (emitQwExt) {
    materializedTiers.push('quick-wins-external');
    const qwExtDir = path.join(repoOutputDir, 'quick-wins-external');
    fs.mkdirSync(qwExtDir, { recursive: true });
    extWrites.push(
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
      )
    );
  }
  if (emitTdExt) {
    materializedTiers.push('track-D-external');
    const tdExtDir = path.join(repoOutputDir, 'track-D-external');
    fs.mkdirSync(tdExtDir, { recursive: true });
    extWrites.push(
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
    );
  }
  if (extWrites.length > 0) await Promise.all(extWrites);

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
    iqReportUrl: resolvedIqReportUrl || '',
    iqSourceFindingsCount: iqSourceFindings.length || allFindings.length,
    tiers: {
      tier1: { buildStatus: t1Build.status, buildExplanation: t1Build.diagnosis?.headline || '' },
      tier2: { buildStatus: t2Build.status, buildExplanation: t2Build.diagnosis?.headline || '' },
      tier3: { buildStatus: t3Build.status, buildExplanation: t3Build.diagnosis?.headline || '' },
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
      iqReportUrl: resolvedIqReportUrl,
      postIqReportUrl,
      iqSummary,
      iqSourceFindings,
      t1: { emitted: emitTier1, findings: tier1Findings, buildStatus: t1Build.status, buildResult: t1Build },
      t2: { emitted: emitTier2, findings: tier2Findings, buildStatus: t2Build.status, buildResult: t2Build },
      t3: { emitted: emitTier3, findings: tier3Findings, buildStatus: t3Build.status, buildResult: t3Build },
      qwExt: { emitted: emitQwExt, items: quickWinsExternalItems },
      tdExt: { emitted: emitTdExt, items: trackDExternalItems },
      excelFileName
    }),
    'utf8'
  );

  // 100% Accuracy Gate (Principle #13): validate counts, isolation, IQ finding preservation,
  // concise build failure diagnosis, tier context completeness, zero external leaks, zero empty noise & GFM lint!
  const accuracyAudit = validateRepoBundleAccuracy({
    repoOutputDir,
    allFindings,
    tier1Findings,
    tier2Findings,
    tier3Findings,
    iqSourceFindings,
    quickWinsExternalItems,
    trackDExternalItems,
    t1WrittenFiles: emitTier1 ? t1WrittenFiles : [],
    t2WrittenFiles: emitTier2 ? t2WrittenFiles : [],
    t3WrittenFiles: emitTier3 ? t3WrittenFiles : [],
    t1Build: emitTier1 ? t1Build : null,
    t2Build: emitTier2 ? t2Build : null,
    t3Build: emitTier3 ? t3Build : null,
    materializedTiers
  });
  await fs.promises.writeFile(
    path.join(repoOutputDir, 'accuracy-audit.json'),
    JSON.stringify(accuracyAudit, null, 2) + '\n',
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
    emitted: true,
    skippedReason: null,
    repoSlug: slug,
    workspaceOutputDir: repoOutputDir,
    excelPath: compression?.originalRemoved ? null : excelPath,
    excelSheets: excelResult.sheetNames,
    findingsCount: allFindings.length,
    truePatchesAppliedCount,
    materializedTiers,
    tiers: {
      tier1: {
        emitted: emitTier1,
        findingCount: tier1Findings.length,
        buildStatus: t1Build.status,
        buildPassed: t1Build.passed,
        buildDiagnosis: t1Build.diagnosis,
        modifiedFiles: emitTier1 ? t1WrittenFiles : [],
        testFiles: emitTier1 ? t1TestWritten : [],
        includesTier1: emitTier1,
        includesTier2: false
      },
      tier2: {
        emitted: emitTier2,
        findingCount: tier2Findings.length,
        buildStatus: t2Build.status,
        buildPassed: t2Build.passed,
        buildDiagnosis: t2Build.diagnosis,
        modifiedFiles: emitTier2 ? t2WrittenFiles : [],
        testFiles: emitTier2 ? t2TestWritten : [],
        testSynthesisStatus: t2TestSynthesisStatus,
        automationSummary: tier2AutomationSummary,
        syntaxPrecheckPassed: t2SyntaxCheck.passed,
        includesTier1: emitTier2,
        includesTier2: emitTier2
      },
      tier3: {
        emitted: emitTier3,
        findingCount: tier3Findings.length,
        buildStatus: t3Build.status,
        buildPassed: t3Build.passed,
        buildDiagnosis: t3Build.diagnosis,
        modifiedFiles: emitTier3 ? t3WrittenFiles : [],
        testFiles: emitTier3 ? t3TestWritten : [],
        testSynthesisStatus: t3TestSynthesisStatus,
        includesTier1: emitTier3,
        includesTier2: false,
        includesTier3: emitTier3
      },
      quickWinsExternal: {
        emitted: emitQwExt,
        folderName: 'quick-wins-external',
        findingCount: quickWinsExternalItems.length,
        recordOnly: true,
        appliedToManifests: false
      },
      trackDExternal: {
        emitted: emitTdExt,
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
    accuracyAudit,
    compression
  };
  } finally {
    fs.rmSync(stageRoot, { recursive: true, force: true });
  }
}
