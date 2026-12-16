import fs from 'node:fs';
import path from 'node:path';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { fetchWithResilience } from './resilience.mjs';

export const DEFAULT_NOTIFY_EVENTS = Object.freeze([
  'RUN_START',
  'MILESTONE_25',
  'MILESTONE_50',
  'MILESTONE_75',
  'APP_FAILED',
  'RUN_COMPLETE'
]);

export function detectWebhookFormat(webhookUrl, requestedFormat = 'auto') {
  const fmt = String(requestedFormat || 'auto').trim().toLowerCase();
  if (fmt && fmt !== 'auto') return fmt;
  const u = String(webhookUrl || '').toLowerCase();
  if (u.includes('hooks.slack.com') || u.includes('slack.com/api')) return 'slack';
  if (u.includes('webhook.office.com') || u.includes('logic.azure.com') || u.includes('powerplatform.com')) return 'teams';
  if (u.includes('open.feishu.cn') || u.includes('open.larksuite.com')) return 'feishu';
  return 'json';
}

/**
 * Formats a lifecycle notification event into Slack, Microsoft Teams, Feishu/Lark, or generic JSON payload.
 */
export function formatNotificationPayload(event, format = 'json') {
  const title = event.title || `FOSS Remediator — ${event.eventType}`;
  const summaryText = event.message || title;

  if (format === 'slack') {
    return {
      text: `${title}\n${summaryText}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: title.slice(0, 150) } },
        { type: 'section', text: { type: 'mrkdwn', text: summaryText.slice(0, 2900) } }
      ]
    };
  }

  if (format === 'teams') {
    return {
      '@type': 'MessageCard',
      '@context': 'https://schema.org/extensions',
      summary: title,
      themeColor: event.eventType === 'APP_FAILED' || event.status === 'FAILED' ? 'D13438' : event.eventType === 'RUN_COMPLETE' ? '107C10' : '0078D4',
      title,
      text: summaryText
    };
  }

  if (format === 'feishu') {
    return {
      msg_type: 'interactive',
      card: {
        header: {
          title: { tag: 'plain_text', content: title.slice(0, 120) },
          template: event.eventType === 'APP_FAILED' || event.status === 'FAILED' ? 'red' : event.eventType === 'RUN_COMPLETE' ? 'green' : 'blue'
        },
        elements: [
          {
            tag: 'markdown',
            content: summaryText.slice(0, 3000)
          }
        ]
      }
    };
  }

  return {
    schemaVersion: '1.0.0',
    source: 'foss-remediator',
    ...event
  };
}

/**
 * Zero-Polling Push Notification & Atomic Run-Status / Completion-Sentinel Manager:
 * - Eliminates mid-run polling loops by pushing webhook notifications (Slack, Teams, Feishu, or generic JSON)
 *   only on meaningful milestones (`RUN_START`, `25%`, `50%`, `75%`, `APP_FAILED`, `RUN_COMPLETE`).
 * - Atomically maintains `<outDir>/run-status.json`, appends `<outDir>/events.ndjson`, and writes
 *   `<outDir>/RUN_COMPLETE.json` once the entire run (including post-scans, evidence exports, and cleanup) finishes.
 * - Never blocks or fails a remediation run if a webhook endpoint is unreachable.
 */
export function createRunNotifier({
  runId = 'run',
  taskType = 'foss-remediation',
  totalApps = 0,
  outDir = null,
  latestDir = null,
  webhookUrl = process.env.FOSS_NOTIFY_WEBHOOK_URL || null,
  notifyFormat = process.env.FOSS_NOTIFY_FORMAT || 'auto',
  notifyEvents = null,
  fetchImpl = globalThis.fetch,
  onEvent = null
} = {}) {
  const startedAt = Date.now();
  const startedAtIso = new Date(startedAt).toISOString();
  const resolvedOutDir = outDir ? path.resolve(outDir) : null;
  const resolvedLatestDir = latestDir ? path.resolve(latestDir) : null;

  const statusJsonPath = resolvedOutDir ? path.join(resolvedOutDir, 'run-status.json') : null;
  const eventsNdjsonPath = resolvedOutDir ? path.join(resolvedOutDir, 'events.ndjson') : null;
  const completionSentinelPath = resolvedOutDir ? path.join(resolvedOutDir, 'RUN_COMPLETE.json') : null;

  if (resolvedOutDir) {
    try {
      fs.mkdirSync(resolvedOutDir, { recursive: true });
    } catch {
      // ignore
    }
  }

  const parsedEvents = (() => {
    const raw = notifyEvents || process.env.FOSS_NOTIFY_EVENTS || null;
    if (!raw) return new Set(DEFAULT_NOTIFY_EVENTS);
    const list = Array.isArray(raw) ? raw : String(raw).split(/[,\s]+/);
    const clean = list.map((s) => String(s).trim().toUpperCase()).filter(Boolean);
    return new Set(clean.length > 0 ? clean : DEFAULT_NOTIFY_EVENTS);
  })();

  const effectiveFormat = detectWebhookFormat(webhookUrl, notifyFormat);
  const milestonesFired = new Set();
  const pendingPushes = [];
  const deliveryLog = [];
  const deliveryErrors = [];

  let state = {
    schemaVersion: '1.0.0',
    runId,
    taskType,
    state: 'RUNNING',
    startedAt: startedAtIso,
    updatedAt: startedAtIso,
    finishedAt: null,
    elapsedMs: 0,
    estimatedRemainingMs: null,
    totalApps: Math.max(0, Number(totalApps) || 0),
    completedApps: 0,
    failedApps: 0,
    buildVerifiedApps: 0,
    percentComplete: totalApps === 0 ? 100 : 0,
    activeApps: [],
    lastEvent: null,
    summary: null,
    paths: null
  };

  const persistStatus = () => {
    state.updatedAt = new Date().toISOString();
    state.elapsedMs = Date.now() - startedAt;
    const done = state.completedApps + state.failedApps;
    state.percentComplete = state.totalApps > 0 ? Math.min(100, Math.round((done / state.totalApps) * 100)) : 100;
    if (done > 0 && done < state.totalApps && state.elapsedMs > 0) {
      const avgPerApp = state.elapsedMs / done;
      state.estimatedRemainingMs = Math.round(avgPerApp * (state.totalApps - done));
    } else if (done >= state.totalApps) {
      state.estimatedRemainingMs = 0;
    }

    if (statusJsonPath) {
      try {
        atomicWriteFileSync(statusJsonPath, JSON.stringify(state, null, 2) + '\n');
      } catch {
        // ignore read-only FS
      }
    }
    if (resolvedLatestDir) {
      try {
        fs.mkdirSync(resolvedLatestDir, { recursive: true });
        atomicWriteFileSync(path.join(resolvedLatestDir, 'run-status.json'), JSON.stringify(state, null, 2) + '\n');
      } catch {
        // ignore
      }
    }
  };

  const appendEventLine = (ev) => {
    if (!eventsNdjsonPath) return;
    try {
      fs.appendFileSync(eventsNdjsonPath, JSON.stringify(ev) + '\n', 'utf8');
    } catch {
      // ignore
    }
  };

  const pushWebhookIfSubscribed = (ev) => {
    if (!webhookUrl || typeof fetchImpl !== 'function') return;
    if (!parsedEvents.has(ev.eventType) && !parsedEvents.has('ALL')) return;
    const payload = formatNotificationPayload(ev, effectiveFormat);
    const p = fetchWithResilience(
      webhookUrl,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(payload)
      },
      {
        fetchImpl,
        timeoutMs: 5000,
        totalBudgetMs: 8000,
        maxAttempts: 2,
        baseDelayMs: 200,
        maxDelayMs: 1000
      }
    )
      .then((resp) => {
        deliveryLog.push({
          eventType: ev.eventType,
          format: effectiveFormat,
          status: resp.status,
          ok: Boolean(resp.ok),
          at: new Date().toISOString()
        });
        if (!resp.ok) {
          deliveryErrors.push(`Webhook ${ev.eventType} returned HTTP ${resp.status}`);
        }
      })
      .catch((err) => {
        deliveryLog.push({
          eventType: ev.eventType,
          format: effectiveFormat,
          status: null,
          ok: false,
          error: err.message,
          at: new Date().toISOString()
        });
        deliveryErrors.push(`Webhook ${ev.eventType} failed: ${err.message}`);
      });
    pendingPushes.push(p);
  };

  const emitLifecycleEvent = (eventType, details = {}) => {
    const ev = {
      at: new Date().toISOString(),
      runId,
      taskType,
      eventType,
      percentComplete: state.percentComplete,
      completedApps: state.completedApps,
      failedApps: state.failedApps,
      totalApps: state.totalApps,
      ...details
    };
    state.lastEvent = { eventType, at: ev.at, message: ev.message || null };
    appendEventLine(ev);
    if (typeof onEvent === 'function') {
      try {
        onEvent(ev);
      } catch {
        // ignore observer errors
      }
    }
    pushWebhookIfSubscribed(ev);
    return ev;
  };

  const checkMilestones = () => {
    if (state.totalApps < 2) return;
    const done = state.completedApps + state.failedApps;
    const pct = Math.round((done / state.totalApps) * 100);
    for (const threshold of [25, 50, 75]) {
      const key = `MILESTONE_${threshold}`;
      if (pct >= threshold && pct < 100 && !milestonesFired.has(key)) {
        milestonesFired.add(key);
        emitLifecycleEvent(key, {
          title: `FOSS Remediator Progress: ${threshold}% (${done}/${state.totalApps} apps)`,
          message: `Run \`${runId}\` reached **${pct}%** (${state.completedApps} completed, ${state.failedApps} failed, ${state.buildVerifiedApps} build-verified). No polling needed — you will be notified automatically upon completion.`
        });
      }
    }
  };

  return {
    paths: {
      statusJsonPath,
      eventsNdjsonPath,
      completionSentinelPath
    },

    notifyStart({ maxConcurrency = 1, schedulingStrategy = 'EVENT_DRIVEN_DAG' } = {}) {
      state.state = 'RUNNING';
      persistStatus();
      emitLifecycleEvent('RUN_START', {
        title: `FOSS Remediator Started (${state.totalApps} apps)`,
        message: `Started run \`${runId}\` for **${state.totalApps} app(s)** (task: \`${taskType}\`, concurrency: ${maxConcurrency}, scheduler: \`${schedulingStrategy}\`). Automatic push updates enabled — no polling required.`
      });
    },

    updateActiveApps(activeList = []) {
      state.activeApps = activeList.slice(0, 12);
      persistStatus();
    },

    notifyAppResult({ appName, status = 'COMPLETED', buildStatus = null, buildVerified = false, clearedCount = 0, totalCves = 0, error = null } = {}) {
      if (status === 'COMPLETED') {
        state.completedApps += 1;
        if (buildVerified) state.buildVerifiedApps += 1;
      } else {
        state.failedApps += 1;
      }
      state.activeApps = state.activeApps.filter((a) => a !== appName);
      persistStatus();

      if (status !== 'COMPLETED') {
        emitLifecycleEvent('APP_FAILED', {
          appName,
          status,
          buildStatus,
          error,
          title: `FOSS Remediator Alert: ${appName} Failed`,
          message: `Application \`${appName}\` finished with status **${status}** (${buildStatus || 'ERROR'}): ${String(error || 'see report').slice(0, 200)}`
        });
      } else {
        appendEventLine({
          at: new Date().toISOString(),
          runId,
          eventType: 'APP_DONE',
          appName,
          status,
          buildStatus,
          buildVerified,
          clearedCount,
          totalCves
        });
      }
      checkMilestones();
    },

    async notifyComplete({
      status = 'COMPLETED',
      summary = null,
      paths = null,
      perRepoEvidenceBundles = []
    } = {}) {
      const finishedAt = new Date().toISOString();
      state.state = status;
      state.finishedAt = finishedAt;
      state.activeApps = [];
      state.summary = summary;
      state.paths = paths;
      persistStatus();

      const bundleCount = Array.isArray(perRepoEvidenceBundles) ? perRepoEvidenceBundles.length : 0;
      const summaryLine = summary
        ? `Apps: **${state.completedApps}/${state.totalApps}** ok (${state.failedApps} failed, ${state.buildVerifiedApps} build-verified) | Findings cleared: **${summary.clearedFindings ?? summary.clearedTotal ?? 0}/${summary.totalFindings ?? summary.totalCves ?? 0}** | Per-repo evidence bundles: **${bundleCount}**`
        : `Completed **${state.completedApps}/${state.totalApps}** apps (${state.failedApps} failed).`;

      emitLifecycleEvent('RUN_COMPLETE', {
        status,
        summary,
        paths,
        perRepoBundleCount: bundleCount,
        title: `FOSS Remediator Complete — ${runId}`,
        message: `${summaryLine}\nElapsed: **${Math.round(state.elapsedMs / 1000)}s**${paths?.dailyDiffMdPath ? `\nDaily Diff: \`${paths.dailyDiffMdPath}\`` : ''}${paths?.executiveSummaryPath ? `\nExecutive Summary: \`${paths.executiveSummaryPath}\`` : ''}`
      });

      // Wait for all outbound push webhooks so RUN_COMPLETE is never dropped on CLI exit
      if (pendingPushes.length > 0) {
        await Promise.allSettled(pendingPushes);
      }

      // Write atomic completion sentinel file LAST (guarantees all reports, SQLite writes, bundles, & webhooks are done!)
      const sentinelDoc = {
        schemaVersion: '1.0.0',
        runId,
        taskType,
        status,
        startedAt: startedAtIso,
        finishedAt,
        elapsedMs: state.elapsedMs,
        totalApps: state.totalApps,
        completedApps: state.completedApps,
        failedApps: state.failedApps,
        buildVerifiedApps: state.buildVerifiedApps,
        summary,
        paths,
        perRepoEvidenceBundles,
        webhookDeliveries: deliveryLog,
        webhookErrors: deliveryErrors
      };

      if (completionSentinelPath) {
        try {
          atomicWriteFileSync(completionSentinelPath, JSON.stringify(sentinelDoc, null, 2) + '\n');
        } catch {
          // ignore
        }
      }
      if (resolvedLatestDir) {
        try {
          fs.mkdirSync(resolvedLatestDir, { recursive: true });
          atomicWriteFileSync(path.join(resolvedLatestDir, 'RUN_COMPLETE.json'), JSON.stringify(sentinelDoc, null, 2) + '\n');
        } catch {
          // ignore
        }
      }

      return sentinelDoc;
    },

    getStats() {
      return {
        webhookConfigured: Boolean(webhookUrl),
        webhookFormat: webhookUrl ? effectiveFormat : null,
        deliveries: deliveryLog,
        deliveryErrors,
        paths: { statusJsonPath, eventsNdjsonPath, completionSentinelPath }
      };
    }
  };
}
