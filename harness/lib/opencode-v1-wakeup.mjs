import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { fetchWithResilience } from './resilience.mjs';

const PRIORITY_RANK = { CRITICAL: 0, HIGH: 1, NORMAL: 2, LOW: 3 };

function nowIso() {
  return new Date().toISOString();
}

function sha12(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex').slice(0, 12);
}

/**
 * Resolves the shared wake-up event bus directory used between background CLI/CI runners
 * (`daily-run`, `portfolio-run`, DLQ router) and the OpenCode v1.19.x guardrail/wake-up plugin.
 */
export function resolveWakeBusDir({ wakeDir = null, workspaceDir = null, env = process.env } = {}) {
  const explicit = wakeDir || env?.FOSS_WAKE_DIR || env?.OPENCODE_WAKE_DIR || null;
  if (explicit) return path.resolve(String(explicit));
  if (workspaceDir) return path.join(path.resolve(String(workspaceDir)), '.foss-remediator', 'wake-bus');
  return path.join(os.homedir(), '.config', 'opencode', 'foss-wake-bus');
}

function getWakeFiles(wakeDir) {
  const dir = path.resolve(wakeDir);
  return {
    dir,
    queuePath: path.join(dir, 'wake-queue.ndjson'),
    doorbellPath: path.join(dir, 'wake-doorbell.json'),
    cursorPath: path.join(dir, 'wake-cursor.json')
  };
}

export function loadWakeCursor(wakeDir) {
  const { cursorPath } = getWakeFiles(wakeDir);
  if (!fs.existsSync(cursorPath)) {
    return { ackedEventIds: [], ackedDedupKeys: [], wakeTimestamps: [], updatedAt: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(cursorPath, 'utf8'));
    return {
      ackedEventIds: Array.isArray(parsed.ackedEventIds) ? parsed.ackedEventIds : [],
      ackedDedupKeys: Array.isArray(parsed.ackedDedupKeys) ? parsed.ackedDedupKeys : [],
      wakeTimestamps: Array.isArray(parsed.wakeTimestamps) ? parsed.wakeTimestamps : [],
      updatedAt: parsed.updatedAt || null
    };
  } catch {
    return { ackedEventIds: [], ackedDedupKeys: [], wakeTimestamps: [], updatedAt: null };
  }
}

export function saveWakeCursor(wakeDir, cursor) {
  const { dir, cursorPath } = getWakeFiles(wakeDir);
  fs.mkdirSync(dir, { recursive: true });
  const trimmed = {
    ackedEventIds: (cursor.ackedEventIds || []).slice(-500),
    ackedDedupKeys: (cursor.ackedDedupKeys || []).slice(-500),
    wakeTimestamps: (cursor.wakeTimestamps || []).slice(-200),
    updatedAt: nowIso()
  };
  atomicWriteFileSync(cursorPath, JSON.stringify(trimmed, null, 2) + '\n');
  return trimmed;
}

export function readPendingWakeQueue(wakeDir, { targetSessionId = null, nowMs = Date.now() } = {}) {
  const { queuePath } = getWakeFiles(wakeDir);
  if (!fs.existsSync(queuePath)) return [];
  const cursor = loadWakeCursor(wakeDir);
  const ackedIds = new Set(cursor.ackedEventIds);
  const ackedDedup = new Set(cursor.ackedDedupKeys);
  const seenLocal = new Set();
  const pending = [];

  const lines = fs.readFileSync(queuePath, 'utf8').split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      continue;
    }
    if (!ev?.eventId) continue;
    if (ackedIds.has(ev.eventId) || (ev.dedupKey && ackedDedup.has(ev.dedupKey))) continue;
    if (seenLocal.has(ev.eventId) || (ev.dedupKey && seenLocal.has(ev.dedupKey))) continue;
    if (ev.expiresAt && Date.parse(ev.expiresAt) <= nowMs) continue;
    if (targetSessionId && ev.targetSessionId && ev.targetSessionId !== targetSessionId) continue;
    seenLocal.add(ev.eventId);
    if (ev.dedupKey) seenLocal.add(ev.dedupKey);
    pending.push(ev);
  }

  pending.sort(
    (a, b) =>
      (PRIORITY_RANK[String(a.priority || 'NORMAL').toUpperCase()] ?? 2) -
        (PRIORITY_RANK[String(b.priority || 'NORMAL').toUpperCase()] ?? 2) ||
      String(a.createdAt || '').localeCompare(String(b.createdAt || ''))
  );
  return pending;
}

export function ackWakeQueueEvents(wakeDir, events = [], { ledger = null, ackedBy = 'opencode-v1-wakeup' } = {}) {
  if (!Array.isArray(events) || events.length === 0) return loadWakeCursor(wakeDir);
  const cursor = loadWakeCursor(wakeDir);
  const idSet = new Set(cursor.ackedEventIds);
  const dedupSet = new Set(cursor.ackedDedupKeys);
  const ids = [];
  for (const ev of events) {
    const id = typeof ev === 'string' ? ev : ev?.eventId;
    const dk = typeof ev === 'object' ? ev?.dedupKey : null;
    if (id) {
      idSet.add(id);
      ids.push(id);
    }
    if (dk) dedupSet.add(dk);
  }
  cursor.ackedEventIds = Array.from(idSet);
  cursor.ackedDedupKeys = Array.from(dedupSet);
  const saved = saveWakeCursor(wakeDir, cursor);
  if (ledger?.durable && ids.length > 0) {
    try {
      ledger.durable.ackWakeEvents(ids, { ackedBy });
    } catch {
      // non-fatal
    }
  }
  return saved;
}

/**
 * Formats 1..N prioritized wake-up events into a compact, zero-noise, immediately actionable
 * prompt for an OpenCode v1.19.x agent session.
 */
export function formatCoalescedWakePrompt(events = []) {
  const list = Array.isArray(events) ? events : [events];
  if (list.length === 0) return '';
  const topPriority = list[0]?.priority || 'NORMAL';
  const header = `[FOSS-REMEDIATOR AUTOMATIC WAKE-UP | priority=${topPriority} | events=${list.length}]`;
  const lines = [
    header,
    'Background orchestration emitted actionable work ready for immediate pick-up (no polling needed):',
    ''
  ];
  for (let i = 0; i < list.length; i++) {
    const ev = list[i];
    const tag = `[${ev.priority || 'NORMAL'} · ${ev.eventType || 'WAKE'}]`;
    const target = ev.applicationId || ev.appName ? ` (${ev.applicationId || ev.appName})` : '';
    const pattern = ev.failurePattern ? ` [pattern=${ev.failurePattern}]` : '';
    lines.push(`${i + 1}. ${tag}${target}${pattern}: ${ev.summary}`);
    if (ev.suggestedAction) lines.push(`   - Suggested Action: ${ev.suggestedAction}`);
    if (ev.actionPrompt) lines.push(`   - Direct Instruction: ${ev.actionPrompt}`);
    if (Array.isArray(ev.evidencePaths) && ev.evidencePaths.length > 0) {
      lines.push(`   - Evidence / Reports: ${ev.evidencePaths.slice(0, 4).join(', ')}`);
    }
    const digest = ev.compactPromptDigest || ev.escalationPacket?.compactPromptDigest || null;
    if (digest) {
      lines.push('   - Pre-Assembled Escalation Packet (Turn-1 Context):');
      for (const dl of String(digest).split(/\r?\n/).slice(0, 22)) {
        lines.push(`     ${dl}`);
      }
    }
  }
  lines.push(
    '',
    'Pick up the highest-priority item immediately. Do NOT poll in a loop — future milestones or DLQ items will wake this session automatically.'
  );
  return lines.join('\n');
}

/**
 * Tier 2 Out-of-Process OpenCode v1.19.x HTTP Wake-Up Bridge:
 * Calls OpenCode's native HTTP server endpoint (`POST /session/:id/prompt_async`) so background CLI
 * processes (`daily-run`, `portfolio-run`, cron, or `cli.mjs wakeup push`) can immediately wake an
 * idle OpenCode v1.19.x session even from a separate OS process.
 */
export async function pushWakeUpViaOpenCodeHttp({
  serverUrl = process.env.OPENCODE_SERVER_URL || null,
  sessionId = process.env.OPENCODE_SESSION_ID || null,
  prompt,
  noReply = false,
  authHeader = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
  env = process.env
} = {}) {
  if (!serverUrl || !prompt || typeof fetchImpl !== 'function') {
    return { delivered: false, reason: 'missing-server-url-or-fetch' };
  }
  const cleanBase = String(serverUrl).trim().replace(/\/+$/, '');
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  if (authHeader) {
    headers.Authorization = authHeader;
  } else if (env?.OPENCODE_SERVER_PASSWORD) {
    const user = env.OPENCODE_SERVER_USERNAME || 'opencode';
    headers.Authorization = `Basic ${Buffer.from(`${user}:${env.OPENCODE_SERVER_PASSWORD}`).toString('base64')}`;
  } else if (env?.OPENCODE_SERVER_TOKEN) {
    headers.Authorization = `Bearer ${env.OPENCODE_SERVER_TOKEN}`;
  }

  let resolvedSessionId = sessionId || null;
  if (!resolvedSessionId) {
    try {
      const listRes = await fetchWithResilience(`${cleanBase}/session`, { method: 'GET', headers }, {
        fetchImpl,
        timeoutMs: Math.min(timeoutMs, 4000),
        maxAttempts: 2,
        baseDelayMs: 150
      });
      if (listRes.ok) {
        const listJson = JSON.parse(await listRes.text());
        const sessions = Array.isArray(listJson) ? listJson : listJson?.sessions || listJson?.data || [];
        // Prefer most recently updated non-archived root session
        const sorted = [...sessions].sort((a, b) =>
          String(b?.time?.updated || b?.updatedAt || '').localeCompare(String(a?.time?.updated || a?.updatedAt || ''))
        );
        resolvedSessionId = sorted[0]?.id || sorted[0]?.sessionID || null;
      }
    } catch {
      // fall through
    }
  }
  if (!resolvedSessionId) {
    return { delivered: false, reason: 'no-active-session-discovered' };
  }

  const body = JSON.stringify({
    parts: [{ type: 'text', text: String(prompt) }],
    ...(noReply ? { noReply: true } : {})
  });

  // Try OpenCode v1.19.x `/session/:id/prompt_async` first (returns 204 No Content non-blocking),
  // falling back to `/session/:id/message` on older builds.
  const endpoints = [
    `${cleanBase}/session/${encodeURIComponent(resolvedSessionId)}/prompt_async`,
    `${cleanBase}/session/${encodeURIComponent(resolvedSessionId)}/message`
  ];
  let lastError = null;
  for (const url of endpoints) {
    try {
      const resp = await fetchWithResilience(url, { method: 'POST', headers, body }, {
        fetchImpl,
        timeoutMs,
        maxAttempts: 2,
        baseDelayMs: 200
      });
      if (resp.ok || resp.status === 204) {
        return {
          delivered: true,
          transport: url.endsWith('/prompt_async') ? 'opencode-http-prompt-async' : 'opencode-http-message',
          sessionId: resolvedSessionId,
          status: resp.status
        };
      }
      lastError = `HTTP ${resp.status}`;
    } catch (err) {
      lastError = err.message;
    }
  }
  return { delivered: false, sessionId: resolvedSessionId, reason: lastError || 'http-delivery-failed' };
}

/**
 * Publishes an idempotent Wake-Up Event into the durable Wake Bus (`wake-queue.ndjson` + atomic
 * `wake-doorbell.json` for instant OS `fs.watch` notification + optional SQLite `wake_events` outbox
 * + optional immediate Tier-2 OpenCode HTTP `prompt_async` push).
 */
export async function emitWakeUpEvent({
  wakeDir = null,
  workspaceDir = null,
  ledger = null,
  eventType = 'AGENT_PICKUP_READY',
  priority = 'HIGH',
  targetSessionId = process.env.OPENCODE_SESSION_ID || null,
  workflowId = null,
  applicationId = null,
  appName = null,
  failurePattern = null,
  summary,
  suggestedAction = null,
  actionPrompt = null,
  evidencePaths = [],
  escalationPacket = null,
  compactPromptDigest = null,
  dedupKey = null,
  ttlMs = 24 * 60 * 60 * 1000,
  opencodeServerUrl = process.env.OPENCODE_SERVER_URL || null,
  fetchImpl = globalThis.fetch,
  env = process.env
} = {}) {
  const dir = resolveWakeBusDir({ wakeDir, workspaceDir, env });
  const { queuePath, doorbellPath } = getWakeFiles(dir);
  fs.mkdirSync(dir, { recursive: true });

  const ts = nowIso();
  const dKey = dedupKey || `${eventType}:${workflowId || ''}:${applicationId || ''}:${sha12(summary || '')}`;
  const eventId = `wake-${Date.now()}-${sha12(`${dKey}:${Math.random()}`)}`;
  const resolvedDigest = compactPromptDigest || escalationPacket?.compactPromptDigest || null;
  const resolvedEvidence = [
    ...(Array.isArray(evidencePaths) ? evidencePaths : []),
    ...(escalationPacket?.packetPath ? [escalationPacket.packetPath] : [])
  ].filter(Boolean);
  const event = {
    eventId,
    dedupKey: dKey,
    eventType: String(eventType),
    priority: String(priority || 'HIGH').toUpperCase(),
    targetSessionId: targetSessionId || null,
    workflowId: workflowId || null,
    applicationId: applicationId || null,
    appName: appName || null,
    failurePattern: failurePattern || null,
    summary: String(summary || 'Actionable FOSS remediation event ready'),
    suggestedAction: suggestedAction || null,
    actionPrompt: actionPrompt || null,
    evidencePaths: Array.from(new Set(resolvedEvidence)),
    compactPromptDigest: resolvedDigest ? String(resolvedDigest).slice(0, 2800) : null,
    escalationPacketPath: escalationPacket?.packetPath || null,
    createdAt: ts,
    expiresAt: ttlMs > 0 ? new Date(Date.now() + ttlMs).toISOString() : null
  };

  // Deduplicate against already-pending or already-acked events with the same dedupKey
  const cursor = loadWakeCursor(dir);
  const existingPending = readPendingWakeQueue(dir);
  if (
    cursor.ackedDedupKeys.includes(dKey) ||
    existingPending.some((e) => e.dedupKey === dKey)
  ) {
    return { emitted: false, deduplicated: true, event, wakeDir: dir };
  }

  fs.appendFileSync(queuePath, JSON.stringify(event) + '\n', 'utf8');

  let prevSeq = 0;
  if (fs.existsSync(doorbellPath)) {
    try {
      prevSeq = Number(JSON.parse(fs.readFileSync(doorbellPath, 'utf8'))?.seq || 0);
    } catch {
      prevSeq = 0;
    }
  }
  atomicWriteFileSync(
    doorbellPath,
    JSON.stringify({ seq: prevSeq + 1, lastEventId: eventId, eventType: event.eventType, updatedAt: ts }, null, 2) + '\n'
  );

  if (ledger?.durable) {
    try {
      ledger.durable.enqueueWakeEvent({
        eventId,
        dedupKey: dKey,
        eventType: event.eventType,
        priority: event.priority,
        targetSessionId: event.targetSessionId,
        workflowId: event.workflowId,
        applicationId: event.applicationId,
        summary: event.summary,
        actionPrompt: event.actionPrompt,
        payload: { suggestedAction: event.suggestedAction, evidencePaths: event.evidencePaths, failurePattern: event.failurePattern },
        ttlMs
      });
    } catch {
      // non-fatal
    }
  }

  // Optional Tier-2 immediate out-of-process HTTP push when OPENCODE_SERVER_URL is configured
  let httpPush = null;
  if (opencodeServerUrl) {
    const prompt = formatCoalescedWakePrompt([event]);
    httpPush = await pushWakeUpViaOpenCodeHttp({
      serverUrl: opencodeServerUrl,
      sessionId: targetSessionId,
      prompt,
      fetchImpl,
      env
    });
    if (httpPush.delivered) {
      ackWakeQueueEvents(dir, [event], { ledger, ackedBy: httpPush.transport });
    }
  }

  return { emitted: true, deduplicated: false, event, wakeDir: dir, httpPush };
}

/**
 * Robust In-Plugin Automatic Wake-Up Controller for OpenCode v1.19.x (`@opencode-ai/plugin`):
 *
 * Solves OpenCode v1.19.x's lack of native background automatic wake-up cleanly and safely:
 * - Tracks live per-session state (`IDLE` vs `BUSY`) via `session.created`, `session.status`,
 *   `session.idle`, `session.error`, `session.deleted`, `tool.execute.before`, and `tool.execute.after`.
 * - Watches the Wake Bus doorbell (`fs.watch`) for `< 50ms` instant wake when session is already `IDLE`,
 *   plus a lightweight unref'd sweep fallback (`sweepIntervalMs`) for NFS/Docker mounted folders.
 * - Buffers events arriving while the session is `BUSY` and flushes them in a single prioritized
 *   coalesced batch the instant `session.idle` fires (NEVER drops or races active tool calls!).
 * - Uses 3-Tier delivery: `client.session.promptAsync` -> `client.session.prompt` -> HTTP `prompt_async`,
 *   plus optional `client.tui.showToast` visual alert.
 * - Hard anti-loop guardrails: persisted `wake-cursor.json` at-most-once ack, `coalesceMs` batching,
 *   `minWakeIntervalMs` cooldown, `maxWakesPerHour` rate cap, and zero self-triggering!
 */
export function createOpenCodeV1WakeController({
  client = null,
  workspaceDir = process.cwd(),
  wakeDir = null,
  opencodeServerUrl = process.env.OPENCODE_SERVER_URL || null,
  fetchImpl = globalThis.fetch,
  coalesceMs = 150,
  sweepIntervalMs = 2000,
  minWakeIntervalMs = 1000,
  maxWakesPerHour = 60,
  enableWatcher = true,
  onWakeDelivered = null,
  nowFn = () => Date.now(),
  env = process.env
} = {}) {
  const resolvedWakeDir = resolveWakeBusDir({ wakeDir, workspaceDir, env });
  fs.mkdirSync(resolvedWakeDir, { recursive: true });

  const sessions = new Map(); // sessionId -> { state: 'IDLE' | 'BUSY', lastSeenAt: number }
  let activeSessionId = env?.OPENCODE_SESSION_ID || null;
  if (activeSessionId) {
    sessions.set(activeSessionId, { state: 'IDLE', lastSeenAt: nowFn() });
  }

  let flushTimer = null;
  let sweepTimer = null;
  let fsWatcher = null;
  let flushing = false;
  let lastWakeAt = 0;
  let disposed = false;
  const stats = {
    wakesDelivered: 0,
    eventsDelivered: 0,
    bufferedWhileBusy: 0,
    rateLimitedSkips: 0,
    deliveryErrors: 0
  };

  const getTargetIdleSessionId = () => {
    if (activeSessionId && sessions.get(activeSessionId)?.state === 'IDLE') {
      return activeSessionId;
    }
    let bestId = null;
    let bestTs = -1;
    for (const [sid, info] of sessions.entries()) {
      if (info.state === 'IDLE' && info.lastSeenAt > bestTs) {
        bestId = sid;
        bestTs = info.lastSeenAt;
      }
    }
    return bestId;
  };

  const deliverPromptToSession = async (sessionId, prompt, events) => {
    // Visual TUI toast (best-effort, non-blocking)
    if (typeof client?.tui?.showToast === 'function') {
      try {
        await client.tui.showToast({
          body: {
            title: 'FOSS Remediator Wake-Up',
            message: `${events.length} item(s): ${events[0]?.summary || 'Ready for pick-up'}`.slice(0, 140),
            variant: events.some((e) => e.priority === 'CRITICAL' || e.priority === 'HIGH') ? 'warning' : 'info'
          }
        });
      } catch {
        // toast optional
      }
    }

    // Tier 1A: OpenCode v1.19.x SDK `client.session.promptAsync` (non-blocking 204)
    if (typeof client?.session?.promptAsync === 'function') {
      await client.session.promptAsync({
        path: { id: sessionId },
        body: { parts: [{ type: 'text', text: prompt }] }
      });
      return { delivered: true, transport: 'opencode-v1-sdk-prompt-async', sessionId };
    }

    // Tier 1B: Fallback to synchronous SDK `client.session.prompt`
    if (typeof client?.session?.prompt === 'function') {
      await client.session.prompt({
        path: { id: sessionId },
        body: { parts: [{ type: 'text', text: prompt }] }
      });
      return { delivered: true, transport: 'opencode-v1-sdk-prompt', sessionId };
    }

    // Tier 2: Local HTTP server bridge (`POST /session/:id/prompt_async`)
    if (opencodeServerUrl) {
      return pushWakeUpViaOpenCodeHttp({
        serverUrl: opencodeServerUrl,
        sessionId,
        prompt,
        fetchImpl,
        env
      });
    }

    return { delivered: false, reason: 'no-opencode-client-or-server-url' };
  };

  const flushNow = async () => {
    if (disposed || flushing) return { delivered: false, reason: 'disposed-or-flushing' };
    const sessionId = getTargetIdleSessionId();
    const pending = readPendingWakeQueue(resolvedWakeDir, { targetSessionId: sessionId, nowMs: nowFn() });
    if (pending.length === 0) return { delivered: false, reason: 'no-pending-events' };

    if (!sessionId) {
      stats.bufferedWhileBusy += pending.length;
      return { delivered: false, reason: 'session-busy-or-unknown', pendingCount: pending.length };
    }

    const now = nowFn();
    // Anti-loop cooldown guard
    if (lastWakeAt > 0 && now - lastWakeAt < minWakeIntervalMs) {
      stats.rateLimitedSkips += 1;
      scheduleFlush(Math.max(50, minWakeIntervalMs - (now - lastWakeAt)));
      return { delivered: false, reason: 'cooldown-active' };
    }

    // Per-hour storm cap guard
    const cursor = loadWakeCursor(resolvedWakeDir);
    const hourAgo = now - 3600_000;
    const recentWakes = (cursor.wakeTimestamps || []).filter((ts) => ts >= hourAgo);
    if (recentWakes.length >= maxWakesPerHour) {
      stats.rateLimitedSkips += 1;
      return { delivered: false, reason: 'hourly-rate-cap-reached' };
    }

    flushing = true;
    try {
      // Re-read after lock to coalesce any events that arrived during debounce
      const batch = readPendingWakeQueue(resolvedWakeDir, { targetSessionId: sessionId, nowMs: nowFn() });
      if (batch.length === 0) return { delivered: false, reason: 'already-acked' };
      const prompt = formatCoalescedWakePrompt(batch);

      // Mark session BUSY optimistically before firing promptAsync so concurrent triggers don't double-fire!
      sessions.set(sessionId, { state: 'BUSY', lastSeenAt: nowFn() });
      const delivery = await deliverPromptToSession(sessionId, prompt, batch);
      if (delivery.delivered) {
        lastWakeAt = nowFn();
        const updatedCursor = ackWakeQueueEvents(resolvedWakeDir, batch, { ackedBy: delivery.transport });
        updatedCursor.wakeTimestamps = [...recentWakes, lastWakeAt];
        saveWakeCursor(resolvedWakeDir, updatedCursor);
        stats.wakesDelivered += 1;
        stats.eventsDelivered += batch.length;
        if (typeof onWakeDelivered === 'function') {
          try {
            onWakeDelivered({ sessionId, transport: delivery.transport, events: batch, prompt });
          } catch {
            // non-fatal
          }
        }
        return { delivered: true, transport: delivery.transport, sessionId, eventCount: batch.length, events: batch };
      }
      // Delivery failed -> restore session state to IDLE so next sweep retries cleanly
      sessions.set(sessionId, { state: 'IDLE', lastSeenAt: nowFn() });
      stats.deliveryErrors += 1;
      return delivery;
    } catch (err) {
      sessions.set(sessionId, { state: 'IDLE', lastSeenAt: nowFn() });
      stats.deliveryErrors += 1;
      return { delivered: false, reason: err.message };
    } finally {
      flushing = false;
    }
  };

  const scheduleFlush = (delayMs = coalesceMs) => {
    if (disposed) return;
    if (flushTimer) clearTimeout(flushTimer);
    flushTimer = setTimeout(() => {
      flushTimer = null;
      void flushNow();
    }, Math.max(0, delayMs));
    if (typeof flushTimer.unref === 'function') flushTimer.unref();
  };

  if (enableWatcher) {
    try {
      fsWatcher = fs.watch(resolvedWakeDir, (_eventType, filename) => {
        if (!filename || /wake-doorbell\.json|wake-queue\.ndjson/i.test(String(filename))) {
          scheduleFlush(coalesceMs);
        }
      });
      if (typeof fsWatcher.unref === 'function') fsWatcher.unref();
    } catch {
      // Fallback sweep timer still guarantees delivery even if fs.watch is unavailable
    }
    if (sweepIntervalMs > 0) {
      let lastQueueMtimeMs = -1;
      let lastQueueSize = -1;
      const queueFilePath = path.join(resolvedWakeDir, 'wake-queue.ndjson');
      sweepTimer = setInterval(() => {
        // Stat-gate periodic sweep: skip reading/parsing wake-queue.ndjson when file hasn't changed!
        try {
          const st = fs.statSync(queueFilePath);
          if (st.mtimeMs === lastQueueMtimeMs && st.size === lastQueueSize) return;
          lastQueueMtimeMs = st.mtimeMs;
          lastQueueSize = st.size;
        } catch {
          return;
        }
        void flushNow();
      }, sweepIntervalMs);
      if (typeof sweepTimer.unref === 'function') sweepTimer.unref();
    }
  }

  return {
    wakeDir: resolvedWakeDir,

    registerSession(sessionId, state = 'IDLE') {
      if (!sessionId) return;
      const sid = String(sessionId);
      activeSessionId = sid;
      sessions.set(sid, { state, lastSeenAt: nowFn() });
      if (state === 'IDLE') scheduleFlush(0);
    },

    onToolStart(sessionId) {
      if (!sessionId) return;
      const sid = String(sessionId);
      activeSessionId = sid;
      sessions.set(sid, { state: 'BUSY', lastSeenAt: nowFn() });
    },

    onToolEnd(sessionId) {
      if (!sessionId) return;
      const sid = String(sessionId);
      activeSessionId = sid;
      const cur = sessions.get(sid);
      if (cur) cur.lastSeenAt = nowFn();
    },

    /**
     * Native OpenCode v1.19.x `@opencode-ai/plugin` `event` hook handler.
     */
    async onPluginEvent(event) {
      if (!event || typeof event !== 'object') return;
      const type = String(event.type || '');
      const props = event.properties || {};
      const sid = String(props.sessionID || props.sessionId || props.info?.id || event.sessionID || '').trim();

      if (type === 'session.created' || type === 'session.updated') {
        if (sid) {
          activeSessionId = sid;
          if (!sessions.has(sid)) {
            sessions.set(sid, { state: 'IDLE', lastSeenAt: nowFn() });
          } else {
            sessions.get(sid).lastSeenAt = nowFn();
          }
        }
        return;
      }

      if (type === 'session.deleted') {
        if (sid) {
          sessions.delete(sid);
          if (activeSessionId === sid) activeSessionId = null;
        }
        return;
      }

      if (type === 'session.status') {
        const statusType = String(props.status?.type || props.status || '').toLowerCase();
        if (sid) {
          activeSessionId = sid;
          if (statusType === 'busy' || statusType === 'running' || statusType === 'retry') {
            sessions.set(sid, { state: 'BUSY', lastSeenAt: nowFn() });
          } else if (statusType === 'idle') {
            sessions.set(sid, { state: 'IDLE', lastSeenAt: nowFn() });
            scheduleFlush(coalesceMs);
          }
        }
        return;
      }

      if (type === 'session.idle' || type === 'session.error') {
        if (sid) {
          activeSessionId = sid;
          sessions.set(sid, { state: 'IDLE', lastSeenAt: nowFn() });
          scheduleFlush(coalesceMs);
        }
      }
    },

    flushNow,

    getState() {
      return {
        wakeDir: resolvedWakeDir,
        activeSessionId,
        sessions: Object.fromEntries(sessions.entries()),
        pendingCount: readPendingWakeQueue(resolvedWakeDir, { nowMs: nowFn() }).length,
        stats: { ...stats }
      };
    },

    dispose() {
      disposed = true;
      if (flushTimer) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
      if (sweepTimer) {
        clearInterval(sweepTimer);
        sweepTimer = null;
      }
      if (fsWatcher) {
        try {
          fsWatcher.close();
        } catch {
          // ignore
        }
        fsWatcher = null;
      }
    }
  };
}
