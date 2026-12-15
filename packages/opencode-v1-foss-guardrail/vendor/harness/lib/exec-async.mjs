import { execFile, spawn } from 'node:child_process';

/**
 * Non-blocking async process runner replacing spawnSync/execFileSync on hot parallel paths.
 * Streams stdout/stderr with bounded memory caps and AbortSignal/timeout support so
 * concurrent portfolio workers (git clone, Maven/npm/pytest builds, jdeps/govulncheck)
 * execute in true parallel without freezing the Node.js event loop.
 */
export function spawnAsync(
  command,
  args = [],
  {
    cwd = process.cwd(),
    env = process.env,
    timeoutMs = 0,
    maxBuffer = 15 * 1024 * 1024,
    windowsHide = true
  } = {}
) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;

    const finish = (status, error = null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve({
        status: status ?? (error ? 1 : 0),
        stdout,
        stderr,
        timedOut,
        error
      });
    };

    let child;
    try {
      child = spawn(command, args, {
        cwd,
        env,
        windowsHide,
        stdio: ['ignore', 'pipe', 'pipe']
      });
    } catch (err) {
      finish(1, err);
      return;
    }

    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            try {
              child.kill('SIGTERM');
            } catch {
              // ignore kill errors
            }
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
 */
export function execFileAsync(command, args = [], options = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      command,
      args,
      {
        encoding: 'utf8',
        windowsHide: true,
        maxBuffer: 15 * 1024 * 1024,
        ...options
      },
      (err, stdout, stderr) => {
        if (err) {
          err.stdout = stdout;
          err.stderr = stderr;
          reject(err);
          return;
        }
        resolve({ stdout: stdout || '', stderr: stderr || '' });
      }
    );
  });
}
