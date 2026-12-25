import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import {
  buildSanitizedSubprocessEnv,
  createAsyncSemaphore,
  createKeyedMutex,
  execFileAsync
} from './exec-async.mjs';
import { computeJitterBackoffMs, defaultSleep, TRANSIENT_SUBPROCESS_RE } from './resilience.mjs';
import { isFicloneSupportedForPair, markFicloneUnsupportedForPair } from './runtime-context.mjs';

const GIT_ALLOW_ENV_KEYS = ['GITHUB_TOKEN', 'GH_TOKEN', 'GITLAB_TOKEN', 'BITBUCKET_TOKEN', 'GIT_ASKPASS', 'SSH_AUTH_SOCK'];
function getGitSubprocessEnv(extraEnv = null) {
  return buildSanitizedSubprocessEnv(process.env, {
    allowEnvKeys: GIT_ALLOW_ENV_KEYS,
    extraEnv: { GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never', ...(extraEnv || {}) }
  });
}
const copyConcurrencySem = createAsyncSemaphore(24);
const mirrorLastFetched = new Map();
const MIRROR_FETCH_TTL_MS = 5 * 60 * 1000;

async function execGitWithTransientRetry(args, options = {}, { maxRetries = 2, baseDelayMs = 400 } = {}) {
  const attempts = Math.max(1, maxRetries + 1);
  let lastErr = null;
  const gitOpts = { ...options, env: getGitSubprocessEnv(options.env) };
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await execFileAsync('git', args, gitOpts);
    } catch (err) {
      lastErr = err;
      if (options?.signal?.aborted || err?.name === 'AbortError') throw err;
      const combined = `${err.stderr || ''} ${err.stdout || ''} ${err.message || ''}`;
      if (attempt < attempts && TRANSIENT_SUBPROCESS_RE.test(combined)) {
        const delayMs = computeJitterBackoffMs(attempt, { baseDelayMs, maxDelayMs: 3000 });
        await defaultSleep(delayMs, options?.signal || null);
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

const IGNORE_COPY_NAMES = new Set([
  '.git',
  'target',
  'build',
  'dist',
  'node_modules',
  '.foss-remediator',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.gradle',
  '.next',
  '.nuxt',
  'vendor',
  'bin',
  'obj',
  'coverage',
  '.opencode',
  '.tox',
  '.cache'
]);
const mirrorInFlight = new Map();
const mirrorMutex = createKeyedMutex();

export function slugifyRepoUrl(repoUrl) {
  return String(repoUrl || 'repo')
    .replace(/^https?:\/\//i, '')
    .replace(/^git@/i, '')
    .replace(/\.git$/i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function copyDirRecursive(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.name === '.foss-remediator') {
      const ecoSrc = path.join(src, '.foss-remediator', 'ecosystem.json');
      if (fs.existsSync(ecoSrc)) {
        fs.mkdirSync(path.join(dst, '.foss-remediator'), { recursive: true });
        fs.copyFileSync(ecoSrc, path.join(dst, '.foss-remediator', 'ecosystem.json'));
      }
      continue;
    }
    if (IGNORE_COPY_NAMES.has(entry.name)) {
      continue;
    }
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath, fs.constants.COPYFILE_FICLONE);
    }
  }
}

async function copyDirRecursiveAsync(src, dst, mountPair = null) {
  const pair = mountPair || { srcRoot: path.parse(path.resolve(src)).root, dstRoot: path.parse(path.resolve(dst)).root };
  await fsp.mkdir(dst, { recursive: true });
  const entries = await fsp.readdir(src, { withFileTypes: true });
  const subDirs = [];
  const fileOps = [];
  for (const entry of entries) {
    if (entry.name === '.foss-remediator') {
      const ecoSrc = path.join(src, '.foss-remediator', 'ecosystem.json');
      fileOps.push(async () => {
        try {
          await fsp.access(ecoSrc);
          await fsp.mkdir(path.join(dst, '.foss-remediator'), { recursive: true });
          await copyConcurrencySem.run(() => fsp.copyFile(ecoSrc, path.join(dst, '.foss-remediator', 'ecosystem.json')));
        } catch {
          // no custom ecosystem.json
        }
      });
      continue;
    }
    if (IGNORE_COPY_NAMES.has(entry.name)) continue;
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      subDirs.push({ srcPath, dstPath });
    } else if (entry.isFile()) {
      fileOps.push(() =>
        copyConcurrencySem.run(async () => {
          if (isFicloneSupportedForPair(pair.srcRoot, pair.dstRoot)) {
            try {
              await fsp.copyFile(srcPath, dstPath, fs.constants.COPYFILE_FICLONE);
              return;
            } catch (err) {
              if (err?.code === 'EOPNOTSUPP' || err?.code === 'ENOTSUP' || err?.code === 'EXDEV' || err?.code === 'EINVAL') {
                markFicloneUnsupportedForPair(pair.srcRoot, pair.dstRoot);
              }
            }
          }
          await fsp.copyFile(srcPath, dstPath);
        })
      );
    }
  }
  if (fileOps.length > 0) await Promise.all(fileOps.map((fn) => fn()));
  // Traverse subdirectories in bounded batches of 4 to avoid EMFILE fd spikes across 32 concurrent clones!
  for (let i = 0; i < subDirs.length; i += 4) {
    await Promise.all(subDirs.slice(i, i + 4).map(({ srcPath, dstPath }) => copyDirRecursiveAsync(srcPath, dstPath, pair)));
  }
}

function resolveGitBaseRef(repoDir, preferredBranch = 'main') {
  const candidates = Array.from(
    new Set([preferredBranch, `origin/${preferredBranch}`, 'main', 'origin/main', 'master', 'origin/master', 'HEAD'].filter(Boolean))
  );
  for (const ref of candidates) {
    try {
      execFileSync('git', ['rev-parse', '--verify', '--quiet', ref], {
        cwd: repoDir,
        stdio: 'pipe',
        env: getGitSubprocessEnv()
      });
      return ref;
    } catch {
      // Try next candidate
    }
  }
  return 'HEAD';
}

async function resolveGitBaseRefAsync(repoDir, preferredBranch = 'main') {
  const candidates = Array.from(
    new Set([preferredBranch, `origin/${preferredBranch}`, 'main', 'origin/main', 'master', 'origin/master'].filter(Boolean))
  );
  // Single git process (`for-each-ref`) instead of up to 7 sequential `rev-parse` spawns!
  try {
    const { stdout } = await execFileAsync(
      'git',
      ['for-each-ref', '--format=%(refname:short)', 'refs/heads', 'refs/remotes/origin'],
      { cwd: repoDir, env: getGitSubprocessEnv() }
    );
    const available = new Set(
      String(stdout || '')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
    );
    for (const ref of candidates) {
      if (available.has(ref)) return ref;
    }
  } catch {
    // Fall back to direct rev-parse
    for (const ref of [...candidates, 'HEAD']) {
      try {
        await execFileAsync('git', ['rev-parse', '--verify', '--quiet', ref], { cwd: repoDir, env: getGitSubprocessEnv() });
        return ref;
      } catch {
        // Try next candidate
      }
    }
  }
  return 'HEAD';
}

async function ensureBareMirrorAsync(repoUrl, mirrorRoot, { signal = null } = {}) {
  const slug = slugifyRepoUrl(repoUrl);
  const mirrorPath = path.join(path.resolve(mirrorRoot), `${slug}.git`);
  const key = `${mirrorPath}::${repoUrl}`;
  if (mirrorInFlight.has(key)) {
    return mirrorInFlight.get(key);
  }
  const p = mirrorMutex.withLock(mirrorPath, async () => {
    await fsp.mkdir(path.dirname(mirrorPath), { recursive: true });
    if (fs.existsSync(mirrorPath)) {
      const lastFetch = mirrorLastFetched.get(mirrorPath) || 0;
      if (Date.now() - lastFetch >= MIRROR_FETCH_TTL_MS) {
        try {
          await execGitWithTransientRetry(['fetch', '--prune', 'origin'], { cwd: mirrorPath, signal });
          mirrorLastFetched.set(mirrorPath, Date.now());
        } catch (err) {
          if (signal?.aborted || err?.name === 'AbortError') throw err;
          // Offline or unreachable remote: reuse existing mirror snapshot cleanly
        }
      }
    } else {
      try {
        await execGitWithTransientRetry(['clone', '--bare', '--filter=blob:none', repoUrl, mirrorPath], { signal });
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err;
        // Fallback if server doesn't support partial clone filter
        await fsp.rm(mirrorPath, { recursive: true, force: true }).catch(() => {});
        await execGitWithTransientRetry(['clone', '--mirror', repoUrl, mirrorPath], { signal });
      }
      mirrorLastFetched.set(mirrorPath, Date.now());
    }
    return mirrorPath;
  });
  mirrorInFlight.set(key, p);
  try {
    return await p;
  } finally {
    mirrorInFlight.delete(key);
  }
}

/**
 * Zero-checkout manifest reader for org-wide remote DAG pre-scanning:
 * Reads a file (e.g. `pom.xml`, `package.json`, `Agent.md`) directly from a bare Git mirror
 * using `git show <ref>:<relPath>` without checking out a working tree.
 */
export async function readFileFromBareMirrorAsync(mirrorPath, preferredBranch = 'main', relPath = 'pom.xml') {
  if (!mirrorPath || !fs.existsSync(mirrorPath)) return null;
  const baseRef = await resolveGitBaseRefAsync(mirrorPath, preferredBranch);
  const cleanRel = String(relPath || '').replace(/\\/g, '/').replace(/^\/+/, '');
  try {
    const { stdout } = await execFileAsync('git', ['show', `${baseRef}:${cleanRel}`], {
      cwd: mirrorPath,
      env: getGitSubprocessEnv()
    });
    return stdout;
  } catch {
    return null;
  }
}

/**
 * Immediately prunes a temporary worker workspace (and detaches git worktree metadata
 * under per-mirror mutex) after artifacts/logs are exported, preventing disk exhaustion
 * during 500+ repo daily org runs.
 */
export async function cleanupWorkspaceAsync(repoDir, { mirrorPath = null } = {}) {
  if (!repoDir) return false;
  const absDir = path.resolve(repoDir);
  // Delete workspace directory tree OUTSIDE mirrorMutex so heavy disk rm never blocks sibling worktree checkouts!
  try {
    await fsp.rm(absDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  } catch {
    // ignore
  }
  if (mirrorPath && fs.existsSync(mirrorPath)) {
    await mirrorMutex.withLock(mirrorPath, async () => {
      try {
        await execFileAsync('git', ['worktree', 'prune'], { cwd: mirrorPath, env: getGitSubprocessEnv() });
      } catch {
        // ignore cleanup errors
      }
    });
    return true;
  }
  return true;
}

/**
 * Safely acquires a repository into an isolated workspace directory using `main` as the
 * default base branch for checkout and build, then creates a dedicated remediation branch.
 * Supports --repo-map (offline/air-gapped/local fixtures), local directory paths, and Git URLs.
 */
export function acquireRepo(
  repoUrl,
  {
    workRoot,
    repoMap = {},
    runId = new Date().toISOString().slice(0, 10),
    baseBranch = 'main',
    branchPrefix = 'foss-remediate',
    initGitForCopy = false,
    useWorktree = false
  }
) {
  const slug = slugifyRepoUrl(repoUrl);
  const effectiveBaseBranch = String(baseBranch || 'main').trim() || 'main';
  const branch = `${branchPrefix}/${runId}`;
  const repoDir = path.join(path.resolve(workRoot), `${slug}-${runId}`);

  const mappedLocal = repoMap[repoUrl] || (fs.existsSync(repoUrl) ? repoUrl : null);
  if (mappedLocal) {
    const absMapped = path.resolve(mappedLocal);
    fs.rmSync(repoDir, { recursive: true, force: true });

    // Optional fast Git worktree isolation for large monorepos — defaults to checking out from `main`
    if (useWorktree && fs.existsSync(path.join(absMapped, '.git'))) {
      try {
        fs.mkdirSync(path.dirname(repoDir), { recursive: true });
        const baseRef = resolveGitBaseRef(absMapped, effectiveBaseBranch);
        const wtBranch = `${branch}-${Math.random().toString(36).slice(2, 6)}`;
        const gitEnv = getGitSubprocessEnv();
        execFileSync('git', ['worktree', 'add', '-b', wtBranch, repoDir, baseRef], {
          cwd: absMapped,
          stdio: 'pipe',
          env: gitEnv
        });
        return {
          repoUrl,
          repoDir,
          baseBranch: baseRef,
          branch: wtBranch,
          sourceMode: 'git-worktree'
        };
      } catch {
        // Fault-tolerant fallback to isolated directory copy if worktree fails (e.g., locked or non-bare edge case)
        fs.rmSync(repoDir, { recursive: true, force: true });
      }
    }

    copyDirRecursive(absMapped, repoDir);
    if (initGitForCopy) {
      const gitEnv = getGitSubprocessEnv();
      execFileSync('git', ['init', '-b', effectiveBaseBranch], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
      execFileSync('git', ['config', 'user.name', 'FOSS Remediator'], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
      execFileSync('git', ['config', 'user.email', 'foss-remediator@hkbank.internal'], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
      execFileSync('git', ['add', '.'], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
      execFileSync('git', ['commit', '-m', 'chore: baseline snapshot'], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
      execFileSync('git', ['checkout', '-b', branch], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
    }
    return {
      repoUrl,
      repoDir,
      baseBranch: effectiveBaseBranch,
      branch,
      sourceMode: repoMap[repoUrl] ? 'repo-map-copy' : 'local-copy'
    };
  }

  fs.mkdirSync(path.dirname(repoDir), { recursive: true });
  let clonedBaseBranch = effectiveBaseBranch;
  const gitEnv = getGitSubprocessEnv();
  try {
    // Principle: Always prefer `main` (or explicit baseBranch) as the default checkout & build branch
    execFileSync('git', ['clone', '--depth', '1', '--branch', effectiveBaseBranch, '--single-branch', repoUrl, repoDir], {
      stdio: 'pipe',
      env: gitEnv
    });
  } catch {
    // Fallback cleanly if legacy remote uses a different default branch (e.g. `master`)
    fs.rmSync(repoDir, { recursive: true, force: true });
    execFileSync('git', ['clone', '--depth', '1', repoUrl, repoDir], { stdio: 'pipe', env: gitEnv });
    try {
      clonedBaseBranch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
        cwd: repoDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        env: gitEnv
      }).trim() || 'HEAD';
    } catch {
      clonedBaseBranch = 'HEAD';
    }
  }
  execFileSync('git', ['checkout', '-b', branch], { cwd: repoDir, stdio: 'pipe', env: gitEnv });
  return {
    repoUrl,
    repoDir,
    baseBranch: clonedBaseBranch,
    branch,
    sourceMode: 'git-clone'
  };
}

/**
 * Non-blocking async repository acquisition for parallel portfolio execution.
 * Uses non-blocking git processes, copy-on-write reflinks, and an optional local bare Git
 * mirror pool (`mirrorDir` / `FOSS_GIT_MIRROR_DIR`) + `git worktree add` from `main`
 * so concurrent workers never stall the Node.js event loop.
 */
export async function acquireRepoAsync(
  repoUrl,
  {
    workRoot,
    repoMap = {},
    runId = new Date().toISOString().slice(0, 10),
    baseBranch = 'main',
    branchPrefix = 'foss-remediate',
    initGitForCopy = false,
    useWorktree = false,
    mirrorDir = process.env.FOSS_GIT_MIRROR_DIR || null,
    signal = null
  }
) {
  const slug = slugifyRepoUrl(repoUrl);
  const effectiveBaseBranch = String(baseBranch || 'main').trim() || 'main';
  const branch = `${branchPrefix}/${runId}`;
  const repoDir = path.join(path.resolve(workRoot), `${slug}-${runId}`);

  const mappedLocal = repoMap[repoUrl] || (fs.existsSync(repoUrl) ? repoUrl : null);
  if (mappedLocal) {
    const absMapped = path.resolve(mappedLocal);
    await fsp.rm(repoDir, { recursive: true, force: true });

    if (useWorktree && fs.existsSync(path.join(absMapped, '.git'))) {
      try {
        await fsp.mkdir(path.dirname(repoDir), { recursive: true });
        const baseRef = await resolveGitBaseRefAsync(absMapped, effectiveBaseBranch);
        const wtBranch = `${branch}-${Math.random().toString(36).slice(2, 6)}`;
        await execFileAsync('git', ['worktree', 'add', '-b', wtBranch, repoDir, baseRef], { cwd: absMapped, env: getGitSubprocessEnv() });
        return {
          repoUrl,
          repoDir,
          baseBranch: baseRef,
          branch: wtBranch,
          sourceMode: 'git-worktree'
        };
      } catch {
        await fsp.rm(repoDir, { recursive: true, force: true });
      }
    }

    await copyDirRecursiveAsync(absMapped, repoDir);
    if (initGitForCopy) {
      const gitEnv = getGitSubprocessEnv();
      await execFileAsync('git', ['init', '-b', effectiveBaseBranch], { cwd: repoDir, env: gitEnv });
      await execFileAsync('git', ['config', 'user.name', 'FOSS Remediator'], { cwd: repoDir, env: gitEnv });
      await execFileAsync('git', ['config', 'user.email', 'foss-remediator@hkbank.internal'], { cwd: repoDir, env: gitEnv });
      await execFileAsync('git', ['add', '.'], { cwd: repoDir, env: gitEnv });
      await execFileAsync('git', ['commit', '-m', 'chore: baseline snapshot'], { cwd: repoDir, env: gitEnv });
      await execFileAsync('git', ['checkout', '-b', branch], { cwd: repoDir, env: gitEnv });
    }
    return {
      repoUrl,
      repoDir,
      baseBranch: effectiveBaseBranch,
      branch,
      sourceMode: repoMap[repoUrl] ? 'repo-map-copy' : 'local-copy'
    };
  }

  await fsp.mkdir(path.dirname(repoDir), { recursive: true });
  await fsp.rm(repoDir, { recursive: true, force: true });

  // SOTA bare-mirror worktree pool when FOSS_GIT_MIRROR_DIR / mirrorDir is configured
  // Serializes `git worktree add` per bare mirror via mutex to eliminate `.git/config.lock` collisions!
  if (mirrorDir) {
    try {
      const mirrorPath = await ensureBareMirrorAsync(repoUrl, mirrorDir, { signal });
      const { baseRef, wtBranch } = await mirrorMutex.withLock(mirrorPath, async () => {
        const ref = await resolveGitBaseRefAsync(mirrorPath, effectiveBaseBranch);
        const wtb = `${branch}-${Math.random().toString(36).slice(2, 6)}`;
        await execFileAsync('git', ['worktree', 'add', '-b', wtb, repoDir, ref], { cwd: mirrorPath, env: getGitSubprocessEnv(), signal });
        return { baseRef: ref, wtBranch: wtb };
      });
      return {
        repoUrl,
        repoDir,
        mirrorPath,
        baseBranch: baseRef,
        branch: wtBranch,
        sourceMode: 'git-mirror-worktree'
      };
    } catch {
      await fsp.rm(repoDir, { recursive: true, force: true });
    }
  }

  let clonedBaseBranch = effectiveBaseBranch;
  try {
    await execGitWithTransientRetry(
      [
        'clone',
        '--depth',
        '1',
        '--branch',
        effectiveBaseBranch,
        '--single-branch',
        repoUrl,
        repoDir
      ],
      { signal }
    );
  } catch (cloneErr) {
    if (signal?.aborted) throw cloneErr;
    await fsp.rm(repoDir, { recursive: true, force: true });
    await execGitWithTransientRetry(['clone', '--depth', '1', repoUrl, repoDir], { signal });
    try {
      const { stdout } = await execFileAsync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: repoDir, env: getGitSubprocessEnv(), signal });
      clonedBaseBranch = stdout.trim() || 'HEAD';
    } catch {
      clonedBaseBranch = 'HEAD';
    }
  }
  await execFileAsync('git', ['checkout', '-b', branch], { cwd: repoDir, env: getGitSubprocessEnv(), signal });
  return {
    repoUrl,
    repoDir,
    baseBranch: clonedBaseBranch,
    branch,
    sourceMode: 'git-clone'
  };
}
