import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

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
    if (entry.name === '.git' || entry.name === 'target' || entry.name === 'node_modules' || entry.name === '.foss-remediator') {
      continue;
    }
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

/**
 * Safely acquires a repository into an isolated workspace directory and creates a
 * dedicated remediation branch. Supports --repo-map (offline/air-gapped/local fixtures),
 * local directory paths, and standard Git URLs.
 */
export function acquireRepo(
  repoUrl,
  {
    workRoot,
    repoMap = {},
    runId = new Date().toISOString().slice(0, 10),
    branchPrefix = 'foss-remediate',
    initGitForCopy = false,
    useWorktree = false
  }
) {
  const slug = slugifyRepoUrl(repoUrl);
  const branch = `${branchPrefix}/${runId}`;
  const repoDir = path.join(path.resolve(workRoot), `${slug}-${runId}`);

  const mappedLocal = repoMap[repoUrl] || (fs.existsSync(repoUrl) ? repoUrl : null);
  if (mappedLocal) {
    const absMapped = path.resolve(mappedLocal);
    fs.rmSync(repoDir, { recursive: true, force: true });

    // Optional fast Git worktree isolation for large monorepos (with fault-tolerant fallback to clean copy)
    if (useWorktree && fs.existsSync(path.join(absMapped, '.git'))) {
      try {
        fs.mkdirSync(path.dirname(repoDir), { recursive: true });
        const wtBranch = `${branch}-${Math.random().toString(36).slice(2, 6)}`;
        execFileSync('git', ['worktree', 'add', '-b', wtBranch, repoDir], {
          cwd: absMapped,
          stdio: 'pipe'
        });
        return {
          repoUrl,
          repoDir,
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
      execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.name', 'FOSS Remediator'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.email', 'foss-remediator@hkbank.internal'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['add', '.'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'chore: baseline snapshot'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['checkout', '-b', branch], { cwd: repoDir, stdio: 'pipe' });
    }
    return {
      repoUrl,
      repoDir,
      branch,
      sourceMode: repoMap[repoUrl] ? 'repo-map-copy' : 'local-copy'
    };
  }

  fs.mkdirSync(path.dirname(repoDir), { recursive: true });
  execFileSync('git', ['clone', '--depth', '1', repoUrl, repoDir], { stdio: 'pipe' });
  execFileSync('git', ['checkout', '-b', branch], { cwd: repoDir, stdio: 'pipe' });
  return {
    repoUrl,
    repoDir,
    branch,
    sourceMode: 'git-clone'
  };
}
