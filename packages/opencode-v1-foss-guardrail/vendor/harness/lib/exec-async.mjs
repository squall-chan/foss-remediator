import { execFile, spawn } from 'node:child_process';

/**
 * Live Active Subprocess Registry: tracks every in-flight child process spawned via `spawnAsync`
 * so the Watchdog can detect individual hung/livelocked processes (even while sibling workers keep
 * completing!), cleanly terminate their process trees, and emit runtime incident telemetry into RSI memory.
 */
const _activeSubprocesses = new Map(); // pid -> entry

export function listActiveSubprocesses({ nowMs = Date.now() } = {}) {
  const out = [];
  for (const entry of _activeSubprocesses.values()) {
    out.push({
      pid: entry.pid,
      command: entry.command,
      argsSummary: entry.argsSummary,
      cwd: entry.cwd,
      appName: entry.appName,
      repoUrl: entry.repoUrl,
      ecosystem: entry.ecosystem,
      phase: entry.phase,
      startedAtMs: entry.startedAtMs,
      lastOutputAtMs: entry.lastOutputAtMs,
      elapsedMs: Math.max(0, nowMs - entry.startedAtMs),
      silentForMs: Math.max(0, nowMs - entry.lastOutputAtMs),
      outputBytes: entry.outputBytes,
      hungIdleThresholdMs: entry.hungIdleThresholdMs,
      maxDurationMs: entry.maxDurationMs,
      repeatLineCount: entry.repeatLineCount,
      livelockDetected: entry.livelockDetected
    });
  }
  return out;
}

export function inspectHungSubprocesses({
  nowMs = Date.now(),
  defaultHungIdleMs = 300_000,
  livelockRepeatThreshold = 40
} = {}) {
  const hung = [];
  const fallbackIdle = Math.max(10_000, Number(defaultHungIdleMs) || 300_000);
  for (const entry of _activeSubprocesses.values()) {
    const silentForMs = Math.max(0, nowMs - entry.lastOutputAtMs);
    const elapsedMs = Math.max(0, nowMs - entry.startedAtMs);
    const effectiveIdle = entry.hungIdleThresholdMs > 0 ? Math.min(entry.hungIdleThresholdMs, fallbackIdle) : fallbackIdle;
    let hangKind = null;
    if (entry.livelockDetected || (livelockRepeatThreshold > 0 && entry.repeatLineCount >= livelockRepeatThreshold)) {
      hangKind = 'OUTPUT_LIVELOCK';
    } else if (silentForMs >= effectiveIdle) {
      hangKind = 'SILENT_HANG';
    } else if (entry.maxDurationMs > 0 && elapsedMs >= entry.maxDurationMs) {
      hangKind = 'DEADLINE_OVERRUN';
    }
    if (hangKind) {
      hung.push({
        pid: entry.pid,
        command: entry.command,
        argsSummary: entry.argsSummary,
        appName: entry.appName,
        repoUrl: entry.repoUrl,
        ecosystem: entry.ecosystem,
        phase: entry.phase,
        hangKind,
        silentForMs,
        elapsedMs,
        outputBytes: entry.outputBytes,
        repeatLineCount: entry.repeatLineCount,
        thresholdMs: hangKind === 'DEADLINE_OVERRUN' ? entry.maxDurationMs : effectiveIdle
      });
    }
  }
  return hung;
}

export function terminateActiveSubprocess(pid, { reason = 'Watchdog hung process termination', hangKind = 'WATCHDOG_KILLED' } = {}) {
  const entry = _activeSubprocesses.get(Number(pid));
  if (!entry || typeof entry.terminate !== 'function') return { killed: false, pid };
  entry.terminate(reason, hangKind);
  return {
    killed: true,
    pid: entry.pid,
    command: entry.command,
    appName: entry.appName,
    ecosystem: entry.ecosystem,
    hangKind
  };
}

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

export const DEFAULT_BUILD_TIMEOUTS_MS = Object.freeze({
  'java-maven': 1_200_000,   // 20 min baseline for multi-module Maven + tests
  'java-gradle': 1_200_000,  // 20 min baseline for Gradle daemons + tests
  'node-npm': 900_000,       // 15 min baseline for npm/tsc/vitest/webpack builds
  'python-pip': 900_000,     // 15 min baseline for pytest + integration suites
  'dotnet-nuget': 900_000,   // 15 min baseline for dotnet restore + test
  'go-mod': 900_000,
  'rust-cargo': 1_200_000,   // Rust release/test compilation can legitimately run long
  default: 900_000,
  app: 1_800_000,            // 30 min default portfolio app budget
  hardMax: 3_600_000         // 60 min absolute safety ceiling with activity extension
});

/**
 * Resolves generous, ecosystem- and repo-size-aware build timeouts aligned with the dynamic
 * remediation plan so large/slow repositories are NEVER falsely failed by a short default timeout.
 * Explicit caller `requestedTimeoutMs` always wins (preserving unit-test overrides).
 */
export function resolveAdaptiveBuildTimeoutMs({
  ecosystem = 'default',
  phase = 'build',
  moduleCount = 1,
  repoFileCount = 0,
  historicalDurationMs = 0,
  repoProfile = null,
  requestedTimeoutMs = null,
  env = process.env
} = {}) {
  const hardMax = Math.max(
    DEFAULT_BUILD_TIMEOUTS_MS.hardMax,
    Number(env?.FOSS_MAX_BUILD_TIMEOUT_MS || DEFAULT_BUILD_TIMEOUTS_MS.hardMax)
  );
  if (requestedTimeoutMs != null && Number.isFinite(Number(requestedTimeoutMs)) && Number(requestedTimeoutMs) > 0) {
    const req = Number(requestedTimeoutMs);
    return {
      timeoutMs: req,
      idleTimeoutMs: Math.min(req, 600_000),
      maxTimeoutMs: Math.max(req, Math.min(hardMax, req * 2))
    };
  }
  const envKey = phase === 'app' ? env?.FOSS_APP_TIMEOUT_MS : env?.FOSS_BUILD_TIMEOUT_MS;
  const envOverride = envKey != null && Number.isFinite(Number(envKey)) && Number(envKey) > 0 ? Number(envKey) : null;
  const ecoKey = String(ecosystem || 'default').toLowerCase();
  const base =
    envOverride ??
    (phase === 'app'
      ? DEFAULT_BUILD_TIMEOUTS_MS.app
      : phase === 'inventory' || phase === 'resolve'
        ? 300_000
        : DEFAULT_BUILD_TIMEOUTS_MS[ecoKey] || DEFAULT_BUILD_TIMEOUTS_MS.default);

  const extraModulesBonus = Math.max(0, Number(moduleCount || 1) - 1) * 120_000;
  const largeRepoBonus = Number(repoFileCount || 0) > 250 ? 300_000 : 0;
  const historicalFloor =
    Number(historicalDurationMs || 0) > 0 ? Math.round(Number(historicalDurationMs) * 2.5) : 0;
  // Repo DNA empirical p95 build duration floor (eliminates Day 2+ false timeouts on slow legacy repos!)
  const repoDnaFloor =
    Number(repoProfile?.buildDurationP95Ms || 0) > 0
      ? Math.round(Number(repoProfile.buildDurationP95Ms) * 1.6)
      : 0;

  const timeoutMs = Math.min(hardMax, Math.max(base + extraModulesBonus + largeRepoBonus, historicalFloor, repoDnaFloor));
  const idleTimeoutMs = Math.min(timeoutMs, Math.max(300_000, Math.round(timeoutMs * 0.5)));
  const maxTimeoutMs = Math.min(hardMax, Math.max(timeoutMs * 2, DEFAULT_BUILD_TIMEOUTS_MS.hardMax));
  return { timeoutMs, idleTimeoutMs, maxTimeoutMs, repoDnaFloorMs: repoDnaFloor };
}

/**
 * Non-blocking async process runner replacing spawnSync/execFileSync on hot parallel paths.
 * Streams stdout/stderr with bounded memory caps, optional activity-aware rolling timeout extension
 * (so actively compiling/testing slow repos are never prematurely killed), and full process-tree
 * timeout cleanup so concurrent portfolio workers execute in true parallel without freezing the
 * Node.js event loop or leaking orphaned child processes.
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
    idleTimeoutMs = 0,
    maxTimeoutMs = 0,
    livelockRepeatThreshold = 40,
    maxBuffer = 15 * 1024 * 1024,
    windowsHide = true,
    signal = null,
    abortOnOutputPattern = null,
    onChunk = null,
    processMeta = null
  } = {}
) {
  const effectiveEnv = sanitizeEnv ? buildSanitizedSubprocessEnv(env, { allowEnvKeys }) : env;
  const startedAt = Date.now();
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
    let extendedByActivity = false;
    let hungProcessDetected = false;
    let hangKind = null;
    let lastOutputAtMs = startedAt;
    let totalOutputBytes = 0;
    let lastNormalizedLine = '';
    let repeatLineCount = 0;
    let tailWindow = '';

    if (signal?.aborted) {
      const err = new Error(`Process aborted before start: ${command}`);
      err.name = 'AbortError';
      resolve({
        status: 130,
        stdout: '',
        stderr: '',
        timedOut: false,
        aborted: true,
        earlyAborted: false,
        earlyAbortMatch: null,
        extendedByActivity: false,
        hungProcessDetected: false,
        hangKind: null,
        silentForMs: 0,
        elapsedMs: 0,
        error: err
      });
      return;
    }

    let child = null;
    let registeredPid = null;
    let timer = null;
    let hardTimer = null;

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
      if (registeredPid != null) {
        _activeSubprocesses.delete(registeredPid);
        registeredPid = null;
      }
      if (timer) clearTimeout(timer);
      if (hardTimer) clearTimeout(hardTimer);
      if (signal) signal.removeEventListener?.('abort', onAbort);
      const now = Date.now();
      resolve({
        status: status ?? (error ? 1 : 0),
        stdout: stdoutChunks.join(''),
        stderr: stderrChunks.join(''),
        timedOut,
        aborted,
        earlyAborted,
        earlyAbortMatch,
        extendedByActivity,
        hungProcessDetected,
        hangKind,
        silentForMs: Math.max(0, now - lastOutputAtMs),
        elapsedMs: Math.max(0, now - startedAt),
        error
      });
    };

    const effectiveIdleMs = Number(idleTimeoutMs || 0);
    const effectiveHardMs =
      effectiveIdleMs > 0
        ? Math.max(Number(maxTimeoutMs || 0), Number(timeoutMs || 0), effectiveIdleMs * 2)
        : Number(timeoutMs || 0);

    const terminateAsHung = (reason, kind = 'SILENT_HANG') => {
      if (settled) return;
      timedOut = true;
      hungProcessDetected = true;
      hangKind = kind;
      if (child) killProcessTree(child);
      const err = new Error(reason);
      err.code = kind;
      finish(124, err);
    };

    const armInactivityTimer = () => {
      if (settled || effectiveIdleMs <= 0) return;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        terminateAsHung(
          `Process stalled with no output for ${effectiveIdleMs}ms (elapsed ${Date.now() - startedAt}ms): ${command}`,
          'SILENT_HANG'
        );
      }, effectiveIdleMs);
    };

    const checkEarlyAbort = (chunk, streamName) => {
      const now = Date.now();
      lastOutputAtMs = now;
      totalOutputBytes += chunk.length;
      if (registeredPid != null) {
        const reg = _activeSubprocesses.get(registeredPid);
        if (reg) {
          reg.lastOutputAtMs = now;
          reg.outputBytes = totalOutputBytes;
        }
      }
      // Output livelock detection: catch processes spinning in an infinite identical-line loop
      // that would otherwise defeat pure silence-based idle timers!
      if (livelockRepeatThreshold > 0 && !settled) {
        const lines = String(chunk).split(/\r?\n/);
        for (const rawLine of lines) {
          const norm = rawLine.trim().replace(/\d{2}:\d{2}:\d{2}(?:\.\d+)?/g, '<ts>').slice(0, 140);
          if (norm.length < 8) continue;
          if (norm === lastNormalizedLine) {
            repeatLineCount += 1;
          } else {
            lastNormalizedLine = norm;
            repeatLineCount = 1;
          }
          if (registeredPid != null) {
            const reg = _activeSubprocesses.get(registeredPid);
            if (reg) {
              reg.repeatLineCount = repeatLineCount;
              if (repeatLineCount >= livelockRepeatThreshold) reg.livelockDetected = true;
            }
          }
          if (repeatLineCount >= livelockRepeatThreshold) {
            terminateAsHung(
              `Process output livelock detected (${repeatLineCount} identical repeated lines "${norm.slice(0, 80)}"): ${command}`,
              'OUTPUT_LIVELOCK'
            );
            return;
          }
        }
      }
      if (effectiveIdleMs > 0 && !settled) {
        if (timeoutMs > 0 && now - startedAt > timeoutMs * 0.5) {
          extendedByActivity = true;
        }
        armInactivityTimer();
      }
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

    if (child.pid) {
      registeredPid = child.pid;
      _activeSubprocesses.set(child.pid, {
        pid: child.pid,
        command: String(command),
        argsSummary: (args || []).slice(0, 8).join(' ').slice(0, 160),
        cwd,
        appName: processMeta?.appName || null,
        repoUrl: processMeta?.repoUrl || null,
        ecosystem: processMeta?.ecosystem || null,
        phase: processMeta?.phase || null,
        startedAtMs: startedAt,
        lastOutputAtMs: startedAt,
        outputBytes: 0,
        hungIdleThresholdMs: effectiveIdleMs,
        maxDurationMs: effectiveHardMs,
        repeatLineCount: 0,
        livelockDetected: false,
        terminate: (reason, kind) => terminateAsHung(reason, kind)
      });
    }

    if (signal) {
      signal.addEventListener?.('abort', onAbort, { once: true });
    }

    if (effectiveIdleMs > 0) {
      armInactivityTimer();
      if (effectiveHardMs > 0) {
        hardTimer = setTimeout(() => {
          terminateAsHung(`Process exceeded hard ceiling of ${effectiveHardMs}ms: ${command}`, 'DEADLINE_OVERRUN');
        }, effectiveHardMs);
      }
    } else if (timeoutMs > 0) {
      timer = setTimeout(() => {
        terminateAsHung(`Process timed out after ${timeoutMs}ms: ${command}`, 'DEADLINE_OVERRUN');
      }, timeoutMs);
    }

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
 * Runtime-Adaptive Bounded Async Concurrency Semaphore (AIMD + EWMA Latency-Guided):
 * Supports dynamic `setLimit(next)` and `recordOutcome({ ok, latencyMs, rateLimited })` so
 * high-volume enterprise IQ/Nexus/packaging queues automatically scale UP when fast & healthy
 * and throttle DOWN immediately under 429/503 or tail-latency spikes without dropping callers.
 */
export function createAsyncSemaphore(
  maxConcurrent = 12,
  { minLimit = 1, maxLimit = null, targetLatencyMs = 2500 } = {}
) {
  const initialLimit = Math.max(1, Number(maxConcurrent) || 12);
  const floorLimit = Math.max(1, Math.min(initialLimit, Number(minLimit) || 1));
  const ceilLimit = Math.max(initialLimit, Number(maxLimit) || initialLimit);
  let currentLimit = initialLimit;
  let active = 0;
  let peakActive = 0;
  let ewmaLatencyMs = null;
  let consecutiveFastHealthy = 0;
  let adjustments = 0;
  const waiters = [];

  const pumpWaiters = () => {
    while (active < currentLimit && waiters.length > 0) {
      active += 1;
      peakActive = Math.max(peakActive, active);
      const next = waiters.shift();
      if (next) next();
    }
  };

  const acquire = () => {
    if (active < currentLimit) {
      active += 1;
      peakActive = Math.max(peakActive, active);
      return Promise.resolve();
    }
    return new Promise((resolve) => waiters.push(resolve));
  };

  const release = () => {
    active = Math.max(0, active - 1);
    pumpWaiters();
  };

  const setLimit = (nextLimit) => {
    const n = Number(nextLimit);
    if (!Number.isFinite(n)) return currentLimit;
    const clamped = Math.max(floorLimit, Math.min(ceilLimit, Math.floor(n)));
    if (clamped !== currentLimit) {
      currentLimit = clamped;
      adjustments += 1;
      pumpWaiters();
    }
    return currentLimit;
  };

  const recordOutcome = ({ ok = true, latencyMs = null, rateLimited = false } = {}) => {
    if (Number.isFinite(Number(latencyMs)) && Number(latencyMs) >= 0) {
      const lat = Number(latencyMs);
      ewmaLatencyMs = ewmaLatencyMs == null ? lat : ewmaLatencyMs * 0.7 + lat * 0.3;
    }
    if (rateLimited || !ok) {
      consecutiveFastHealthy = 0;
      const factor = rateLimited ? 0.6 : 0.75;
      const next = Math.max(floorLimit, Math.min(currentLimit - 1, Math.floor(currentLimit * factor)));
      setLimit(next);
      return currentLimit;
    }
    if (ewmaLatencyMs != null && ewmaLatencyMs > targetLatencyMs * 3 && currentLimit > floorLimit) {
      consecutiveFastHealthy = 0;
      setLimit(Math.max(floorLimit, currentLimit - 1));
      return currentLimit;
    }
    if (ewmaLatencyMs == null || ewmaLatencyMs <= targetLatencyMs) {
      consecutiveFastHealthy += 1;
      if (consecutiveFastHealthy >= 3 && currentLimit < ceilLimit) {
        consecutiveFastHealthy = 0;
        setLimit(currentLimit + 1);
      }
    }
    return currentLimit;
  };

  return {
    get limit() {
      return currentLimit;
    },
    getLimit() {
      return currentLimit;
    },
    setLimit,
    recordOutcome,
    getStats() {
      return {
        limit: currentLimit,
        initialLimit,
        minLimit: floorLimit,
        maxLimit: ceilLimit,
        active,
        peakActive,
        queued: waiters.length,
        ewmaLatencyMs: ewmaLatencyMs != null ? Math.round(ewmaLatencyMs) : null,
        adjustments
      };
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
