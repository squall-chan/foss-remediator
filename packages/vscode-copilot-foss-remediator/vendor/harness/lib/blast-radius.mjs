import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { getStateDir, normalizeRelPath } from './state-machine.mjs';

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'build',
  'dist',
  'bin',
  'obj',
  '.venv',
  'venv',
  '__pycache__',
  '.gradle',
  'coverage',
  '.next',
  '.opencode',
  '.foss-remediator',
  '.superpowers',
  'remediation-reference'
]);

function isTestPath(relPath) {
  const norm = normalizeRelPath(relPath).toLowerCase();
  return (
    /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(norm) ||
    /(test|tests|spec)\.(java|ts|js|mjs|py|cs|go)$/i.test(norm)
  );
}

export function snapshotWorkspaceFiles(repoDir) {
  const absRoot = path.resolve(repoDir);
  const files = {};
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORE_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = normalizeRelPath(path.relative(absRoot, full));
        // Only snapshot text/source/manifest files up to 512KB
        const stat = fs.statSync(full);
        if (stat.size <= 512 * 1024) {
          files[rel] = fs.readFileSync(full, 'utf8');
        }
      }
    }
  };
  walk(absRoot);
  return files;
}

function countLineDelta(beforeText, afterText) {
  const a = (beforeText || '').split(/\r?\n/);
  const b = (afterText || '').split(/\r?\n/);
  const aCounts = new Map();
  for (const line of a) aCounts.set(line, (aCounts.get(line) || 0) + 1);
  let added = 0;
  for (const line of b) {
    const c = aCounts.get(line) || 0;
    if (c > 0) aCounts.set(line, c - 1);
    else added++;
  }
  let removed = 0;
  for (const c of aCounts.values()) removed += c;
  return added + removed;
}

function measureGitBlastRadius(repoDir, { targetSubdir = null, policy, sealedBaselineFiles = [] }) {
  const absRoot = path.resolve(repoDir);
  const args = ['diff', '--numstat', 'HEAD'];
  if (targetSubdir) args.push('--', targetSubdir);
  const out = execFileSync('git', args, { cwd: absRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  const sealedSet = new Set(sealedBaselineFiles.map(normalizeRelPath));

  const changedFiles = [];
  const nonTestFiles = [];
  const testFiles = [];
  const sealedViolations = [];
  let netChangedLines = 0;

  for (const line of out.split(/\r?\n/)) {
    const parts = line.trim().split(/\t/);
    if (parts.length < 3) continue;
    const added = parts[0] === '-' ? 0 : Number.parseInt(parts[0], 10) || 0;
    const deleted = parts[1] === '-' ? 0 : Number.parseInt(parts[1], 10) || 0;
    const rel = normalizeRelPath(parts[2]);
    if (rel.startsWith('.foss-remediator/')) continue;

    const delta = added + deleted;
    changedFiles.push({ file: rel, deltaLines: delta, isTest: isTestPath(rel) });
    if (sealedSet.has(rel)) {
      sealedViolations.push({ file: rel, reason: 'Sealed baseline characterization file was modified or deleted' });
    }
    if (isTestPath(rel)) testFiles.push(rel);
    else {
      nonTestFiles.push(rel);
      netChangedLines += delta;
    }
  }

  // Also include untracked newly generated test files from git status --porcelain
  try {
    const statusOut = execFileSync('git', ['status', '--porcelain'], {
      cwd: absRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const seen = new Set(changedFiles.map((c) => c.file));
    for (const line of statusOut.split(/\r?\n/)) {
      if (!line.startsWith('?? ')) continue;
      const rel = normalizeRelPath(line.slice(3).trim().replace(/^"|"$/g, ''));
      if (
        !rel ||
        seen.has(rel) ||
        rel.startsWith('.foss-remediator/') ||
        rel.startsWith('target/') ||
        rel.startsWith('build/') ||
        rel.startsWith('node_modules/')
      ) {
        continue;
      }
      if (isTestPath(rel)) {
        seen.add(rel);
        testFiles.push(rel);
        changedFiles.push({ file: rel, deltaLines: 0, isTest: true });
      }
    }
  } catch {
    // Non-fatal if porcelain check fails
  }

  const violations = [];
  if (sealedViolations.length > 0) violations.push(`GR-002 violation: ${sealedViolations.length} sealed baseline file(s) tampered`);
  if (nonTestFiles.length > policy.maxNonTestFiles) violations.push(`GR-005 violation: modified ${nonTestFiles.length} non-test files (max allowed: ${policy.maxNonTestFiles})`);
  if (netChangedLines > policy.maxNetLines) violations.push(`GR-005 violation: ${netChangedLines} net non-test changed lines (max allowed: ${policy.maxNetLines})`);

  return {
    source: 'git-diff',
    passed: violations.length === 0,
    changedFiles,
    nonTestFiles,
    testFiles,
    netChangedLines,
    sealedViolations,
    violations
  };
}

/**
 * Measures blast radius deterministically across both git repositories and non-git temp copies.
 */
export function measureBlastRadius(
  repoDir,
  {
    baselineSnapshot = null,
    targetSubdir = null,
    policy = { maxNonTestFiles: 5, maxNetLines: 150 },
    sealedBaselineFiles = []
  } = {}
) {
  if (!baselineSnapshot && fs.existsSync(path.join(path.resolve(repoDir), '.git'))) {
    return measureGitBlastRadius(repoDir, { targetSubdir, policy, sealedBaselineFiles });
  }
  const current = snapshotWorkspaceFiles(repoDir);
  const allPaths = new Set([...Object.keys(baselineSnapshot || {}), ...Object.keys(current)]);
  const sealedSet = new Set(sealedBaselineFiles.map(normalizeRelPath));

  const changedFiles = [];
  const nonTestFiles = [];
  const testFiles = [];
  const sealedViolations = [];
  let netChangedLines = 0;

  for (const rel of Array.from(allPaths).sort()) {
    const before = baselineSnapshot?.[rel];
    const after = current[rel];
    if (before === after) continue;

    const delta = countLineDelta(before, after);
    changedFiles.push({ file: rel, deltaLines: delta, isTest: isTestPath(rel) });
    if (sealedSet.has(rel)) {
      sealedViolations.push({ file: rel, reason: 'Sealed baseline characterization file was modified or deleted' });
    }
    if (isTestPath(rel)) {
      testFiles.push(rel);
    } else {
      nonTestFiles.push(rel);
      netChangedLines += delta;
    }
  }

  const violations = [];
  if (sealedViolations.length > 0) {
    violations.push(`GR-002 violation: ${sealedViolations.length} sealed baseline file(s) tampered`);
  }
  if (nonTestFiles.length > policy.maxNonTestFiles) {
    violations.push(
      `GR-005 violation: modified ${nonTestFiles.length} non-test files (max allowed: ${policy.maxNonTestFiles})`
    );
  }
  if (netChangedLines > policy.maxNetLines) {
    violations.push(
      `GR-005 violation: ${netChangedLines} net non-test changed lines (max allowed: ${policy.maxNetLines})`
    );
  }

  return {
    passed: violations.length === 0,
    changedFiles,
    nonTestFiles,
    testFiles,
    netChangedLines,
    sealedViolations,
    violations
  };
}

/**
 * Creates a clean rollback checkpoint before Phase 3 edits (DepUpgrade pattern).
 */
export function createCheckpoint(repoDir, cveId) {
  const snapshot = snapshotWorkspaceFiles(repoDir);
  const cpDir = path.join(getStateDir(repoDir), 'checkpoints');
  fs.mkdirSync(cpDir, { recursive: true });
  const cpPath = path.join(cpDir, `baseline-${cveId}.json`);
  const checkpoint = {
    cveId,
    createdAt: new Date().toISOString(),
    files: snapshot
  };
  fs.writeFileSync(cpPath, JSON.stringify(checkpoint), 'utf8');
  return { cpPath, checkpoint };
}

/**
 * Restores all modified/created non-sealed files back to the baseline checkpoint cleanly.
 */
export function rollbackCheckpoint(repoDir, checkpointOrWrapper, sealedBaselineFiles = []) {
  const absRoot = path.resolve(repoDir);
  const cp = checkpointOrWrapper.checkpoint || checkpointOrWrapper;
  const sealedSet = new Set(sealedBaselineFiles.map(normalizeRelPath));
  const current = snapshotWorkspaceFiles(absRoot);
  const restoredFiles = [];

  for (const [rel, content] of Object.entries(cp.files)) {
    if (sealedSet.has(rel)) continue;
    if (current[rel] !== content) {
      const abs = path.resolve(absRoot, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, 'utf8');
      restoredFiles.push(rel);
    }
  }

  for (const rel of Object.keys(current)) {
    if (sealedSet.has(rel)) continue;
    if (!(rel in cp.files)) {
      const abs = path.resolve(absRoot, rel);
      if (fs.existsSync(abs)) {
        fs.unlinkSync(abs);
        restoredFiles.push(rel);
      }
    }
  }

  return { restoredFiles };
}
