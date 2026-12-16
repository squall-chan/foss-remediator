import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function formatClock(ts = Date.now()) {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function formatDuration(ms) {
  const n = Math.max(0, Number(ms) || 0);
  if (n < 1000) return `${Math.round(n)}ms`;
  if (n < 60000) return `${(n / 1000).toFixed(1)}s`;
  const m = Math.floor(n / 60000);
  const s = ((n % 60000) / 1000).toFixed(0);
  return `${m}m${s}s`;
}

/**
 * Real-time parallel progress logger & liveness heartbeat for multi-repo portfolio runs.
 * - Streams live status lines to `stderr` (never corrupting machine-readable JSON on `stdout`)
 * - Persists a complete timestamped run log to `<outDir>/portfolio-run.log`
 * - Runs a periodic `.unref()` liveness heartbeat (default 5s) listing active workers,
 *   current stage (e.g., BASELINE_BUILD / POST_REMEDIATION_BUILD), per-worker elapsed time,
 *   queued count, and live free RAM so users always know the parallel run is alive.
 */
export function createPortfolioProgressTracker({
  runId = 'run',
  totalApps = 0,
  outDir = null,
  enabled = true,
  stream = process.stderr,
  heartbeatIntervalMs = 5000,
  onProgress = null
} = {}) {
  const startedAt = Date.now();
  const activeWorkers = new Map(); // appName -> { stage, startedAt, stageStartedAt, waveIndex, ecosystem }
  const events = [];
  let completedApps = 0;
  let failedApps = 0;
  let buildPassedApps = 0;
  let casHitApps = 0;
  let currentMaxConcurrency = 1;
  let heartbeatTimer = null;

  let logPath = null;
  if (outDir) {
    try {
      fs.mkdirSync(path.resolve(outDir), { recursive: true });
      logPath = path.join(path.resolve(outDir), 'portfolio-run.log');
      fs.writeFileSync(
        logPath,
        `# FOSS Remediator Portfolio Run Log — ${runId} (${new Date(startedAt).toISOString()})\n`,
        'utf8'
      );
    } catch {
      logPath = null;
    }
  }

  const writeLine = (line, eventObj = null) => {
    const stamped = `[${formatClock()}] ${line}`;
    if (eventObj) {
      events.push({ at: new Date().toISOString(), ...eventObj });
      if (typeof onProgress === 'function') {
        try {
          onProgress({ ...eventObj, formatted: stamped });
        } catch {
          // Never fail orchestration due to observer error
        }
      }
    }
    if (enabled && stream && typeof stream.write === 'function') {
      try {
        stream.write(`${stamped}\n`);
      } catch {
        // Ignore broken pipe
      }
    }
    if (logPath) {
      try {
        fs.appendFileSync(logPath, `${stamped}\n`, 'utf8');
      } catch {
        // Ignore read-only FS
      }
    }
  };

  const progressBadge = () => {
    const done = completedApps + failedApps;
    const pct = totalApps > 0 ? Math.round((done / totalApps) * 100) : 100;
    return `[${done}/${totalApps} ${pct}%]`;
  };

  const emitHeartbeat = () => {
    if (activeWorkers.size === 0) return;
    const now = Date.now();
    const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
    const queued = Math.max(0, totalApps - (completedApps + failedApps) - activeWorkers.size);
    const activeDesc = Array.from(activeWorkers.entries())
      .slice(0, 6)
      .map(([name, info]) => `${name}:${info.stage}(${formatDuration(now - info.stageStartedAt)})`)
      .join(', ');
    const more = activeWorkers.size > 6 ? `, +${activeWorkers.size - 6} more` : '';
    writeLine(
      `[ALIVE] ${progressBadge()} elapsed=${formatDuration(now - startedAt)} | active=${activeWorkers.size}/${currentMaxConcurrency} [${activeDesc}${more}] | queued=${queued} | freeRAM=${freeMemMb}MB`,
      {
        type: 'HEARTBEAT',
        elapsedMs: now - startedAt,
        completedApps,
        failedApps,
        totalApps,
        activeCount: activeWorkers.size,
        queuedCount: queued,
        freeMemMb,
        activeWorkers: Array.from(activeWorkers.entries()).map(([appName, info]) => ({
          appName,
          stage: info.stage,
          stageElapsedMs: now - info.stageStartedAt
        }))
      }
    );
  };

  return {
    logPath,
    events,

    start({
      totalCves = 0,
      baseBranch = 'main',
      verifyBuild = true,
      schedulingStrategy = 'PARALLEL_SINGLE_WAVE',
      totalWaves = 1,
      dependencyEdges = 0,
      headroom = null,
      maxConcurrency = 1
    } = {}) {
      currentMaxConcurrency = maxConcurrency;
      const hwStr = headroom
        ? `CPU=${headroom.cpuCount}c freeRAM=${headroom.freeMemMb}/${headroom.totalMemMb}MB mode=${headroom.mode}`
        : `max=${maxConcurrency}`;
      writeLine(
        `[FOSS-PORTFOLIO] START run=${runId} | apps=${totalApps} | cves=${totalCves} | branch=${baseBranch} | buildVerify=${verifyBuild ? 'MANDATORY_BEST_EFFORT' : 'SKIPPED_UNSAFE'} | scheduler=EVENT_DRIVEN_DAG (${schedulingStrategy}, waves=${totalWaves}, bomEdges=${dependencyEdges}) | concurrency=${maxConcurrency} (${hwStr})`,
        {
          type: 'RUN_START',
          runId,
          totalApps,
          totalCves,
          baseBranch,
          verifyBuild,
          schedulingStrategy,
          totalWaves,
          dependencyEdges,
          maxConcurrency
        }
      );

      if (heartbeatIntervalMs > 0) {
        heartbeatTimer = setInterval(emitHeartbeat, heartbeatIntervalMs);
        if (typeof heartbeatTimer.unref === 'function') {
          heartbeatTimer.unref();
        }
      }
    },

    prefetchStart(uniqueCveCount) {
      if (uniqueCveCount > 0) {
        writeLine(
          `[PREFETCH] Querying external reliable CVE intel + batch EPSS in parallel for ${uniqueCveCount} unique CVE(s)...`,
          { type: 'PREFETCH_START', uniqueCveCount }
        );
      }
    },

    appStart({ appName, ecosystem = 'unknown', waveIndex = 0, baseBranch = 'main', cveCount = 0 } = {}) {
      const now = Date.now();
      activeWorkers.set(appName, {
        stage: 'ACQUIRE_REPO',
        startedAt: now,
        stageStartedAt: now,
        waveIndex,
        ecosystem
      });
      writeLine(
        `${progressBadge()} [active=${activeWorkers.size}/${currentMaxConcurrency}] START ${appName} (${ecosystem}, wave=${waveIndex}, branch=${baseBranch}, cves=${cveCount})`,
        { type: 'APP_START', appName, ecosystem, waveIndex, baseBranch, cveCount }
      );
    },

    appStage({ appName, stage, detail = '' } = {}) {
      const now = Date.now();
      const entry = activeWorkers.get(appName);
      if (entry) {
        entry.stage = stage;
        entry.stageStartedAt = now;
      }
      // Log key slow stages (builds, triage, post-remediation scan) immediately so users see live progress
      if (['BASELINE_BUILD', 'POST_REMEDIATION_BUILD', 'POST_REMEDIATION_SCAN', 'BUILD_RESULT', 'INTEL_TRIAGE'].includes(stage)) {
        writeLine(
          `${progressBadge()} [STAGE] ${appName} -> ${stage}${detail ? ` (${detail})` : ''}`,
          { type: 'APP_STAGE', appName, stage, detail }
        );
      }
    },

    appDeferredRetry({ appName, attempt = 1, maxRetries = 2, delayMs = 0, reason = '' } = {}) {
      activeWorkers.delete(appName);
      writeLine(
        `${progressBadge()} [RETRY_QUEUED] ${appName} attempt=${attempt}/${maxRetries} backoff=${formatDuration(delayMs)} (${String(reason || 'transient infra error').slice(0, 140)})`,
        { type: 'APP_DEFERRED_RETRY', appName, attempt, maxRetries, delayMs, reason }
      );
    },

    appCasHit({ appName, durationMs = 0 } = {}) {
      activeWorkers.delete(appName);
      completedApps += 1;
      casHitApps += 1;
      writeLine(
        `${progressBadge()} [CAS_HIT] ${appName} skipped unchanged (${formatDuration(durationMs)})`,
        { type: 'APP_CAS_HIT', appName, durationMs }
      );
    },

    appDone({ appName, status = 'COMPLETED', clearedCount = 0, totalCves = 0, buildStatus = null, buildVerified = false, durationMs = 0, error = null } = {}) {
      activeWorkers.delete(appName);
      if (status === 'COMPLETED') {
        completedApps += 1;
        if (buildVerified) buildPassedApps += 1;
        const badge = buildVerified ? 'OK+BUILT' : buildStatus === 'BUILD_FAILED' || buildStatus === 'BUILD_BLOCKED_QUARANTINE' ? 'OK(BUILD_ERR)' : 'OK';
        writeLine(
          `${progressBadge()} [active=${activeWorkers.size}/${currentMaxConcurrency}] DONE [${badge}] ${appName} | cleared=${clearedCount}/${totalCves} | build=${buildStatus || 'UNKNOWN'} | ${formatDuration(durationMs)}`,
          {
            type: 'APP_DONE',
            appName,
            status,
            clearedCount,
            totalCves,
            buildStatus,
            buildVerified,
            durationMs
          }
        );
      } else {
        failedApps += 1;
        writeLine(
          `${progressBadge()} [active=${activeWorkers.size}/${currentMaxConcurrency}] FAIL ${appName} | ${formatDuration(durationMs)} | ${String(error || 'worker failed').slice(0, 180)}`,
          { type: 'APP_FAIL', appName, status, durationMs, error }
        );
      }
    },

    dagUnblocked({ upstreamAppName, artifactKey, status, plannedReleaseVersion = null, unblockedApps = [] } = {}) {
      if (unblockedApps.length === 0) return;
      writeLine(
        `[DAG_UNBLOCK] ${upstreamAppName} (${artifactKey}:${status}${plannedReleaseVersion ? `->${plannedReleaseVersion}` : ''}) immediately unblocked ${unblockedApps.join(', ')}`,
        { type: 'DAG_UNBLOCK', upstreamAppName, artifactKey, status, plannedReleaseVersion, unblockedApps }
      );
    },

    concurrencyAdjusted({ type, from, to, reason } = {}) {
      currentMaxConcurrency = to || currentMaxConcurrency;
      writeLine(
        `[CONCURRENCY] ${type} ${from} -> ${to} (${reason || 'adaptive adjustment'})`,
        { type: 'CONCURRENCY_CHANGE', adjustmentType: type, from, to, reason }
      );
    },

    emitHeartbeatNow() {
      emitHeartbeat();
    },

    finish({ clearedTotal = 0, totalCves = 0, executiveSummaryPath = null, playbooksCreated = 0, playbooksReused = 0 } = {}) {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      const elapsedMs = Date.now() - startedAt;
      writeLine(
        `[FOSS-PORTFOLIO] COMPLETE run=${runId} | apps=${completedApps}/${totalApps} ok (${failedApps} failed, ${buildPassedApps} build-verified, ${casHitApps} CAS hits) | cves=${clearedTotal}/${totalCves} cleared | playbooks=${playbooksCreated} created/${playbooksReused} reused | elapsed=${formatDuration(elapsedMs)}${executiveSummaryPath ? ` | summary=${executiveSummaryPath}` : ''}${logPath ? ` | log=${logPath}` : ''}`,
        {
          type: 'RUN_COMPLETE',
          runId,
          elapsedMs,
          completedApps,
          failedApps,
          buildPassedApps,
          casHitApps,
          clearedTotal,
          totalCves,
          playbooksCreated,
          playbooksReused,
          executiveSummaryPath,
          logPath
        }
      );
    },

    stop() {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    }
  };
}
