import { execFile, spawn } from 'node:child_process';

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
    timeoutMs = 0,
    maxBuffer = 15 * 1024 * 1024,
    windowsHide = true,
    signal = null
  } = {}
) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    let aborted = false;

    if (signal?.aborted) {
      const err = new Error(`Process aborted before start: ${command}`);
      err.name = 'AbortError';
      resolve({ status: 130, stdout: '', stderr: '', timedOut: false, aborted: true, error: err });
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
        stdout,
        stderr,
        timedOut,
        aborted,
        error
      });
    };

    try {
      child = spawn(command, args, {
        cwd,
        env,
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
        if (stdout.length < maxBuffer) {
          stdout += chunk.slice(0, Math.max(0, maxBuffer - stdout.length));
        }
      });
    }

    if (child.stderr) {
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk) => {
        if (stderr.length < maxBuffer) {
          stderr += chunk.slice(0, Math.max(0, maxBuffer - stderr.length));
        }
      });
    }

    child.on('error', (err) => finish(1, err));
    child.on('close', (code) => finish(code ?? 1, null));
  });
}

/**
 * Non-blocking async execFile wrapper that rejects on non-zero exit (matching execFileSync ergonomics).
 * Supports `signal` (AbortSignal) with full process-tree termination on abort.
 */
export function execFileAsync(command, args = [], options = {}) {
  const { signal, ...rest } = options || {};
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error(`Command aborted before start: ${command}`);
      err.name = 'AbortError';
      reject(err);
      return;
    }
    let settled = false;
    const child = execFile(
      command,
      args,
      {
        encoding: 'utf8',
        windowsHide: true,
        maxBuffer: 15 * 1024 * 1024,
        ...rest
      },
      (err, stdout, stderr) => {
        if (settled) return;
        settled = true;
        if (signal) signal.removeEventListener?.('abort', onAbort);
        if (err) {
          err.stdout = stdout;
          err.stderr = stderr;
          reject(err);
          return;
        }
        resolve({ stdout: stdout || '', stderr: stderr || '' });
      }
    );
    const onAbort = () => {
      if (settled) return;
      settled = true;
      killProcessTree(child);
      const err = new Error(`Command aborted by signal: ${command}`);
      err.name = 'AbortError';
      reject(err);
    };
    if (signal) {
      signal.addEventListener?.('abort', onAbort, { once: true });
    }
  });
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
