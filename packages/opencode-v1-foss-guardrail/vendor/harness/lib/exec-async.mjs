import { execFile, spawn } from 'node:child_process';

// Wave v6.0-A P0 Supply-Chain Security (Shai-Hulud / Axios postinstall defense):
// Strip all control-plane, VCS, cloud, and LLM secrets from untrusted child repo builds
// (mvn, npm, pip, pytest, dotnet, go, cargo) unless explicitly allowlisted for an internal tool!
const SENSITIVE_SUBPROCESS_ENV_RE =
  /^(?:SONATYPE_IQ_|CONFLUENCE_|GITHUB_|GH_TOKEN|GITLAB_|BITBUCKET_|OPENAI_|ANTHROPIC_|GEMINI_|GOOGLE_API_KEY|AWS_SECRET|AWS_SESSION|AZURE_CLIENT_SECRET|GCP_|FOSS_NOTIFY_|OPENCODE_API|NPM_TOKEN|PYPI_TOKEN|NUGET_API_KEY|CARGO_REGISTRY_TOKEN)|(?:_SECRET|_PASSWORD|_PASSWD|_API_KEY|_PRIVATE_KEY|_ACCESS_TOKEN|_AUTH_TOKEN|_PAT)$/i;

export function buildSanitizedSubprocessEnv(
  sourceEnv = process.env,
  { allowEnvKeys = [], extraEnv = null } = {}
) {
  const allowSet = new Set((allowEnvKeys || []).map((k) => String(k).toUpperCase()));
  const clean = {};
  for (const [k, v] of Object.entries(sourceEnv || {})) {
    if (v === undefined) continue;
    if (allowSet.has(k.toUpperCase())) {
      clean[k] = v;
      continue;
    }
    if (SENSITIVE_SUBPROCESS_ENV_RE.test(k)) continue;
    clean[k] = v;
  }
  if (extraEnv && typeof extraEnv === 'object') {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (v !== undefined) clean[k] = v;
    }
  }
  return clean;
}

/**
 * Terminates a subprocess AND its entire descendant process tree so timed-out
 * Maven/Gradle/npm/pytest wrappers (`cmd.exe /c`, `/bin/sh -c`) never leak orphaned JVMs.
 */
export function killProcessTree(child) {
  if (!child || !child.pid) return;
  const pid = child.pid;
  try {
    if (process.platform === 'win32') {
      try {
        const killer = spawn('taskkill', ['/PID', String(pid), '/T', '/F'], {
          windowsHide: true,
          stdio: 'ignore'
        });
        killer.on('error', () => {});
        killer.unref?.();
      } catch {
        // ignore taskkill spawn failure in restricted sandboxes
      }
      // Also terminate the direct child immediately via Win32 TerminateProcess
      try {
        child.kill('SIGKILL');
      } catch {
        try {
          child.kill();
        } catch {
          // ignore
        }
      }
    } else {
      try {
        process.kill(-pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }
  } catch {
    try {
      child.kill('SIGTERM');
    } catch {
      // ignore
    }
  }
  try {
    child.stdout?.destroy?.();
    child.stderr?.destroy?.();
    child.unref?.();
  } catch {
    // ignore
  }
}

/**
 * Non-blocking async process runner replacing spawnSync/execFileSync on hot parallel paths.
 * Streams stdout/stderr with bounded memory caps and full process-tree timeout cleanup so
 * concurrent portfolio workers execute in true parallel without freezing the Node.js event loop
 * or leaking orphaned child processes.
 */
export function spawnAsync(
  command,
  args = [],
  {
    cwd = process.cwd(),
    env = process.env,
    sanitizeEnv = true,
    allowEnvKeys = [],
    timeoutMs = 0,
    maxBuffer = 15 * 1024 * 1024,
    windowsHide = true,
    signal = null,
    abortOnOutputPattern = null,
    onChunk = null
  } = {}
) {
  const effectiveEnv = sanitizeEnv ? buildSanitizedSubprocessEnv(env, { allowEnvKeys }) : env;
  return new Promise((resolve) => {
    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutLen = 0;
    let stderrLen = 0;
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let earlyAborted = false;
    let earlyAbortMatch = null;
    let tailWindow = '';

    if (signal?.aborted) {
      const err = new Error(`Process aborted before start: ${command}`);
      err.name = 'AbortError';
      resolve({ status: 130, stdout: '', stderr: '', timedOut: false, aborted: true, earlyAborted: false, earlyAbortMatch: null, error: err });
      return;
    }

    let child = null;
    let timer = null;

    const onAbort = () => {
      aborted = true;
      if (child) killProcessTree(child);
      const err = new Error(`Process aborted by deadline/signal: ${command}`);
      err.name = 'AbortError';
      finish(130, err);
    };

    const finish = (status, error = null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener?.('abort', onAbort);
      resolve({
        status: status ?? (error ? 1 : 0),
        stdout: stdoutChunks.join(''),
        stderr: stderrChunks.join(''),
        timedOut,
        aborted,
        earlyAborted,
        earlyAbortMatch,
        error
      });
    };

    const checkEarlyAbort = (chunk, streamName) => {
      if (typeof onChunk === 'function') {
        try {
          onChunk(chunk, streamName);
        } catch {
          // non-fatal
        }
      }
      if (!abortOnOutputPattern || settled || earlyAborted) return;
      tailWindow = (tailWindow + chunk).slice(-4096);
      let matched = null;
      if (typeof abortOnOutputPattern === 'function') {
        matched = abortOnOutputPattern(tailWindow, chunk, streamName);
      } else if (abortOnOutputPattern instanceof RegExp) {
        const m = tailWindow.match(abortOnOutputPattern);
        if (m) matched = m[0];
      }
      if (matched) {
        earlyAborted = true;
        earlyAbortMatch = typeof matched === 'string' ? matched : String(matched);
        if (child) killProcessTree(child);
        const err = new Error(`Process early-aborted on fatal output (${earlyAbortMatch.slice(0, 120)}): ${command}`);
        err.code = 'EARLY_ABORT';
        finish(1, err);
      }
    };

    try {
      child = spawn(command, args, {
        cwd,
        env: effectiveEnv,
        windowsHide,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe']
      });
    } catch (err) {
      finish(1, err);
      return;
    }

    if (signal) {
      signal.addEventListener?.('abort', onAbort, { once: true });
    }

    timer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            killProcessTree(child);
            finish(124, new Error(`Process timed out after ${timeoutMs}ms: ${command}`));
          }, timeoutMs)
        : null;

    if (child.stdout) {
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => {
        if (stdoutLen < maxBuffer) {
          const piece = chunk.slice(0, Math.max(0, maxBuffer - stdoutLen));
          stdoutChunks.push(piece);
          stdoutLen += piece.length;
        }
        checkEarlyAbort(chunk, 'stdout');
      });
    }

    if (child.stderr) {
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk) => {
        if (stderrLen < maxBuffer) {
          const piece = chunk.slice(0, Math.max(0, maxBuffer - stderrLen));
          stderrChunks.push(piece);
          stderrLen += piece.length;
        }
        checkEarlyAbort(chunk, 'stderr');
      });
    }

    child.on('error', (err) => finish(1, err));
    child.on('close', (code) => finish(code ?? 1, null));
  });
}

/**
 * Non-blocking async execFile wrapper built on detached `spawnAsync` so process-group kills
 * cleanly terminate descendant subprocess trees on Linux/Hyper-V VMs and Windows alike.
 */
export async function execFileAsync(command, args = [], options = {}) {
  const {
    signal = null,
    timeout = 0,
    timeoutMs = 0,
    cwd = process.cwd(),
    env = process.env,
    sanitizeEnv = true,
    allowEnvKeys = [],
    maxBuffer = 15 * 1024 * 1024,
    windowsHide = true
  } = options || {};
  const res = await spawnAsync(command, args, {
    cwd,
    env,
    sanitizeEnv,
    allowEnvKeys,
    timeoutMs: Number(timeoutMs || timeout || 0),
    maxBuffer,
    windowsHide,
    signal
  });
  if (res.status !== 0 || res.error) {
    const err = res.error || new Error(`Command failed (${res.status}): ${command} ${args.join(' ')}`);
    err.code = err.code ?? res.status;
    err.stdout = res.stdout;
    err.stderr = res.stderr;
    err.timedOut = res.timedOut;
    err.aborted = res.aborted;
    throw err;
  }
  return { stdout: res.stdout || '', stderr: res.stderr || '' };
}

/**
 * Bounded async concurrency semaphore (used for Sonatype IQ server lane & external scanner limits).
 */
export function createAsyncSemaphore(maxConcurrent = 12) {
  const limit = Math.max(1, Number(maxConcurrent) || 12);
  let active = 0;
  let peakActive = 0;
  const waiters = [];

  const acquire = () => {
    if (active < limit) {
      active += 1;
      peakActive = Math.max(peakActive, active);
      return Promise.resolve();
    }
    return new Promise((resolve) => waiters.push(resolve));
  };

  const release = () => {
    if (waiters.length > 0) {
      const next = waiters.shift();
      next();
    } else {
      active = Math.max(0, active - 1);
    }
  };

  return {
    limit,
    getStats() {
      return { limit, active, peakActive, queued: waiters.length };
    },
    async run(fn) {
      await acquire();
      try {
        return await fn();
      } finally {
        release();
      }
    }
  };
}

/**
 * Per-key async mutex queue (prevents concurrent git worktree lock collisions on the same
 * bare mirror and per-application_id evaluation locks on Sonatype IQ Server).
 */
export function createKeyedMutex() {
  const tails = new Map();
  return {
    async withLock(key, fn) {
      const k = String(key || '__default__');
      const prev = tails.get(k) || Promise.resolve();
      let releaseCurrent;
      const current = new Promise((resolve) => {
        releaseCurrent = resolve;
      });
      const tail = prev.then(() => current);
      tails.set(k, tail);
      await prev;
      try {
        return await fn();
      } finally {
        releaseCurrent();
        if (tails.get(k) === tail) {
          tails.delete(k);
        }
      }
    }
  };
}
