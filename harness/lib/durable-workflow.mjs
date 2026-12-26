import crypto from 'node:crypto';
import os from 'node:os';

function nowIso() {
  return new Date().toISOString();
}

function safeJsonParse(raw, fallback = null) {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function sha12(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex').slice(0, 12);
}

/**
 * Initializes zero-dependency embedded Durable Workflow (DBOS/Restate-style SQLite WAL checkpointing),
 * Dead Letter Queue (`dead_letter_queue`), and Transactional Wake-Up Outbox (`wake_events`) tables.
 */
export function initDurableWorkflowSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS durable_workflows (
      workflow_id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL,
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      status TEXT NOT NULL DEFAULT 'RUNNING',
      total_apps INTEGER NOT NULL DEFAULT 0,
      completed_apps INTEGER NOT NULL DEFAULT 0,
      dead_lettered_apps INTEGER NOT NULL DEFAULT 0,
      started_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      finished_at TEXT,
      metadata_json TEXT
    );

    CREATE TABLE IF NOT EXISTS durable_steps (
      idempotency_key TEXT PRIMARY KEY,
      workflow_id TEXT NOT NULL,
      application_id TEXT NOT NULL,
      step_name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      attempt INTEGER NOT NULL DEFAULT 0,
      lease_owner TEXT,
      lease_expires_at TEXT,
      failure_pattern TEXT,
      last_error TEXT,
      next_retry_at TEXT,
      output_json TEXT,
      started_at TEXT,
      updated_at TEXT NOT NULL,
      completed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS dead_letter_queue (
      dlq_id TEXT PRIMARY KEY,
      workflow_id TEXT,
      run_id TEXT,
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      app_name TEXT,
      git_repo_url TEXT NOT NULL,
      subpath TEXT,
      step_name TEXT,
      failure_pattern TEXT NOT NULL,
      failure_category TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 1,
      budget_exhausted INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'PENDING_TRIAGE',
      reason TEXT,
      decision_reason TEXT,
      suggested_action TEXT,
      retry_history_json TEXT,
      payload_json TEXT,
      redrive_count INTEGER NOT NULL DEFAULT 0,
      last_redrive_at TEXT,
      resolved_at TEXT,
      resolution_note TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wake_events (
      event_id TEXT PRIMARY KEY,
      dedup_key TEXT UNIQUE,
      event_type TEXT NOT NULL,
      priority TEXT NOT NULL DEFAULT 'NORMAL',
      target_session_id TEXT,
      workflow_id TEXT,
      application_id TEXT,
      summary TEXT NOT NULL,
      action_prompt TEXT,
      payload_json TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT,
      acked_at TEXT,
      acked_by TEXT
    );

    CREATE TABLE IF NOT EXISTS dynamic_work_queue (
      workflow_id TEXT NOT NULL,
      work_key TEXT NOT NULL,
      priority_score REAL NOT NULL DEFAULT 0,
      lane TEXT NOT NULL DEFAULT 'JVM_HEAVY',
      depends_on_json TEXT,
      payload_json TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      claimed_by TEXT,
      lease_expires_at TEXT,
      attempts INTEGER NOT NULL DEFAULT 0,
      stolen_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      completed_at TEXT,
      PRIMARY KEY (workflow_id, work_key)
    );

    CREATE INDEX IF NOT EXISTS idx_durable_steps_wf_app ON durable_steps (workflow_id, application_id);
    DROP INDEX IF EXISTS idx_durable_steps_lease;
    CREATE INDEX IF NOT EXISTS idx_durable_steps_lease ON durable_steps (status, lease_expires_at) WHERE status = 'RUNNING';
    CREATE INDEX IF NOT EXISTS idx_durable_wf_started ON durable_workflows (task_type, started_at DESC);
    CREATE INDEX IF NOT EXISTS idx_dlq_status_date ON dead_letter_queue (status, snapshot_date, task_type);
    CREATE INDEX IF NOT EXISTS idx_dlq_pending
      ON dead_letter_queue (snapshot_date DESC, task_type, failure_pattern)
      WHERE status = 'PENDING_TRIAGE';
    CREATE INDEX IF NOT EXISTS idx_dlq_app ON dead_letter_queue (application_id, task_type);
    CREATE INDEX IF NOT EXISTS idx_wake_events_pending ON wake_events (acked_at, created_at);
    CREATE INDEX IF NOT EXISTS idx_wake_events_unacked
      ON wake_events (created_at ASC, priority)
      WHERE acked_at IS NULL;
    CREATE INDEX IF NOT EXISTS idx_dyn_wq_claim
      ON dynamic_work_queue (workflow_id, status, priority_score DESC, work_key ASC)
      WHERE status IN ('PENDING', 'CLAIMED');
  `);
}

export function buildStepIdempotencyKey(workflowId, applicationId, stepName) {
  return `${String(workflowId)}::${String(applicationId)}::${String(stepName).toUpperCase()}`;
}

export function buildDlqId(snapshotDate, taskType, applicationId) {
  return `dlq:${String(snapshotDate)}:${String(taskType)}:${String(applicationId)}`;
}

/**
 * Creates a SQLite WAL-backed Durable Workflow + Dead Letter Queue + Transactional Wake-Up store.
 */
export function createDurableWorkflowStore(db, { workerId = `${os.hostname()}:${process.pid}` } = {}) {
  const tableExistsCache = new Map();
  const safeTableExists = (tableName) => {
    if (tableExistsCache.has(tableName)) return tableExistsCache.get(tableName);
    try {
      const row = db
        .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`)
        .get(tableName);
      const exists = Boolean(row?.name);
      if (exists) tableExistsCache.set(tableName, true);
      return exists;
    } catch {
      return false;
    }
  };

  const mapDlqRow = (r) => ({
    dlqId: r.dlq_id,
    workflowId: r.workflow_id,
    runId: r.run_id,
    snapshotDate: r.snapshot_date,
    taskType: r.task_type,
    applicationId: r.application_id,
    appName: r.app_name,
    gitRepoUrl: r.git_repo_url,
    subpath: r.subpath,
    stepName: r.step_name,
    failurePattern: r.failure_pattern,
    failureCategory: r.failure_category,
    attempts: r.attempts,
    budgetExhausted: Boolean(r.budget_exhausted),
    status: r.status,
    reason: r.reason,
    decisionReason: r.decision_reason,
    suggestedAction: r.suggested_action,
    retryHistory: safeJsonParse(r.retry_history_json, []),
    payload: safeJsonParse(r.payload_json, null),
    redriveCount: r.redrive_count,
    lastRedriveAt: r.last_redrive_at,
    resolvedAt: r.resolved_at,
    resolutionNote: r.resolution_note,
    createdAt: r.created_at,
    updatedAt: r.updated_at
  });

  return {
    workerId,

    // =========================================================================
    // Durable Workflow & Step Checkpointing (Idempotent Replay + Crash Leases)
    // =========================================================================

    startWorkflow({
      workflowId,
      runId,
      snapshotDate,
      taskType = 'foss-remediation',
      totalApps = 0,
      metadata = null
    }) {
      const ts = nowIso();
      db.prepare(
        `INSERT INTO durable_workflows (
           workflow_id, run_id, snapshot_date, task_type, status,
           total_apps, completed_apps, dead_lettered_apps, started_at, updated_at, metadata_json
         ) VALUES (?, ?, ?, ?, 'RUNNING', ?, 0, 0, ?, ?, ?)
         ON CONFLICT(workflow_id) DO UPDATE SET
           run_id = excluded.run_id,
           status = 'RUNNING',
           total_apps = CASE WHEN excluded.total_apps > 0 THEN excluded.total_apps ELSE durable_workflows.total_apps END,
           updated_at = excluded.updated_at,
           metadata_json = COALESCE(excluded.metadata_json, durable_workflows.metadata_json)`
      ).run(
        String(workflowId),
        String(runId || workflowId),
        String(snapshotDate),
        String(taskType),
        Number(totalApps) || 0,
        ts,
        ts,
        metadata ? JSON.stringify(metadata) : null
      );
      return { workflowId: String(workflowId), status: 'RUNNING', startedAt: ts };
    },

    completeWorkflow({
      workflowId,
      status = 'COMPLETED',
      completedApps = null,
      deadLetteredApps = null,
      metadata = null
    }) {
      const ts = nowIso();
      const existing = db.prepare(`SELECT * FROM durable_workflows WHERE workflow_id = ?`).get(String(workflowId));
      if (!existing) return null;
      const finalDlq = deadLetteredApps != null ? Number(deadLetteredApps) : existing.dead_lettered_apps;
      const finalCompleted = completedApps != null ? Number(completedApps) : existing.completed_apps;
      const finalStatus = status === 'COMPLETED' && finalDlq > 0 ? 'PARTIAL_WITH_DLQ' : status;
      const mergedMeta = metadata
        ? { ...(safeJsonParse(existing.metadata_json, {}) || {}), ...metadata }
        : safeJsonParse(existing.metadata_json, null);
      db.prepare(
        `UPDATE durable_workflows
         SET status = ?, completed_apps = ?, dead_lettered_apps = ?, updated_at = ?, finished_at = ?, metadata_json = ?
         WHERE workflow_id = ?`
      ).run(
        finalStatus,
        finalCompleted,
        finalDlq,
        ts,
        ts,
        mergedMeta ? JSON.stringify(mergedMeta) : null,
        String(workflowId)
      );
      return { workflowId: String(workflowId), status: finalStatus, completedApps: finalCompleted, deadLetteredApps: finalDlq };
    },

    getStep(workflowId, applicationId, stepName) {
      if (!safeTableExists('durable_steps')) return null;
      const key = buildStepIdempotencyKey(workflowId, applicationId, stepName);
      const row = db.prepare(`SELECT * FROM durable_steps WHERE idempotency_key = ?`).get(key);
      if (!row) return null;
      return {
        idempotencyKey: row.idempotency_key,
        workflowId: row.workflow_id,
        applicationId: row.application_id,
        stepName: row.step_name,
        status: row.status,
        attempt: row.attempt,
        leaseOwner: row.lease_owner,
        leaseExpiresAt: row.lease_expires_at,
        failurePattern: row.failure_pattern,
        lastError: row.last_error,
        nextRetryAt: row.next_retry_at,
        output: safeJsonParse(row.output_json, null),
        startedAt: row.started_at,
        updatedAt: row.updated_at,
        completedAt: row.completed_at
      };
    },

    /**
     * Executes a workflow step durably with SQLite checkpointing:
     * - If already `COMPLETED` for `(workflowId, applicationId, stepName)`, immediately returns the
     *   persisted checkpointed output (`{ replayed: true, output }`) without re-executing!
     * - Acquires a crash-recoverable lease (`leaseMs`), executes `fn()`, and atomically persists
     *   either `COMPLETED` + serialized output or `RETRY_SCHEDULED` / `DEAD_LETTERED` error state.
     */
    async executeDurableStep({
      workflowId,
      applicationId,
      stepName,
      leaseMs = 300_000,
      forceRecompute = false,
      serializeOutput = (val) => val,
      fn
    }) {
      const key = buildStepIdempotencyKey(workflowId, applicationId, stepName);
      const existing = this.getStep(workflowId, applicationId, stepName);
      if (!forceRecompute && existing && existing.status === 'COMPLETED') {
        return { replayed: true, output: existing.output, step: existing };
      }

      const ts = nowIso();
      const leaseExpires = new Date(Date.now() + Math.max(5000, Number(leaseMs) || 300_000)).toISOString();
      const nextAttempt = (existing?.attempt || 0) + 1;

      db.prepare(
        `INSERT INTO durable_steps (
           idempotency_key, workflow_id, application_id, step_name, status, attempt,
           lease_owner, lease_expires_at, started_at, updated_at
         ) VALUES (?, ?, ?, ?, 'RUNNING', ?, ?, ?, ?, ?)
         ON CONFLICT(idempotency_key) DO UPDATE SET
           status = 'RUNNING',
           attempt = excluded.attempt,
           lease_owner = excluded.lease_owner,
           lease_expires_at = excluded.lease_expires_at,
           updated_at = excluded.updated_at`
      ).run(key, String(workflowId), String(applicationId), String(stepName).toUpperCase(), nextAttempt, workerId, leaseExpires, ts, ts);

      try {
        const result = await fn({ attempt: nextAttempt, previousStep: existing });
        const serialized = serializeOutput ? serializeOutput(result) : result;
        const doneTs = nowIso();
        db.prepare(
          `UPDATE durable_steps
           SET status = 'COMPLETED', output_json = ?, last_error = NULL, failure_pattern = NULL,
               next_retry_at = NULL, lease_expires_at = NULL, updated_at = ?, completed_at = ?
           WHERE idempotency_key = ?`
        ).run(serialized !== undefined ? JSON.stringify(serialized) : null, doneTs, doneTs, key);
        return { replayed: false, output: result, step: this.getStep(workflowId, applicationId, stepName) };
      } catch (err) {
        const failTs = nowIso();
        const isDead = Boolean(err?.deadLettered);
        db.prepare(
          `UPDATE durable_steps
           SET status = ?, failure_pattern = ?, last_error = ?, lease_expires_at = NULL, updated_at = ?
           WHERE idempotency_key = ?`
        ).run(
          isDead ? 'DEAD_LETTERED' : 'RETRY_SCHEDULED',
          err?.failurePattern || null,
          String(err?.message || err).slice(0, 500),
          failTs,
          key
        );
        throw err;
      }
    },

    recordStepCheckpoint({
      workflowId,
      applicationId,
      stepName,
      status = 'COMPLETED',
      attempt = 1,
      failurePattern = null,
      lastError = null,
      nextRetryAt = null,
      output = null
    }) {
      const key = buildStepIdempotencyKey(workflowId, applicationId, stepName);
      const ts = nowIso();
      db.prepare(
        `INSERT INTO durable_steps (
           idempotency_key, workflow_id, application_id, step_name, status, attempt,
           lease_owner, failure_pattern, last_error, next_retry_at, output_json,
           started_at, updated_at, completed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(idempotency_key) DO UPDATE SET
           status = excluded.status,
           attempt = excluded.attempt,
           failure_pattern = excluded.failure_pattern,
           last_error = excluded.last_error,
           next_retry_at = excluded.next_retry_at,
           output_json = COALESCE(excluded.output_json, durable_steps.output_json),
           updated_at = excluded.updated_at,
           completed_at = COALESCE(excluded.completed_at, durable_steps.completed_at)`
      ).run(
        key,
        String(workflowId),
        String(applicationId),
        String(stepName).toUpperCase(),
        status,
        Number(attempt) || 1,
        workerId,
        failurePattern,
        lastError ? String(lastError).slice(0, 500) : null,
        nextRetryAt,
        output != null ? JSON.stringify(output) : null,
        ts,
        ts,
        status === 'COMPLETED' ? ts : null
      );
      return key;
    },

    /**
     * Reclaims crashed-worker leases whose `lease_expires_at` has passed (`status = 'RUNNING'`).
     */
    reclaimExpiredLeases({ workflowId = null, now = new Date() } = {}) {
      if (!safeTableExists('durable_steps')) return 0;
      const iso = now.toISOString();
      const stmt = workflowId
        ? db.prepare(
            `UPDATE durable_steps
             SET status = 'RETRY_SCHEDULED', lease_owner = NULL, lease_expires_at = NULL,
                 last_error = COALESCE(last_error, 'Worker lease expired; reclaimed for durable resume'), updated_at = ?
             WHERE workflow_id = ? AND status = 'RUNNING' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?`
          )
        : db.prepare(
            `UPDATE durable_steps
             SET status = 'RETRY_SCHEDULED', lease_owner = NULL, lease_expires_at = NULL,
                 last_error = COALESCE(last_error, 'Worker lease expired; reclaimed for durable resume'), updated_at = ?
             WHERE status = 'RUNNING' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?`
          );
      const info = workflowId ? stmt.run(iso, String(workflowId), iso) : stmt.run(iso, iso);
      return Number(info?.changes || 0);
    },

    listWorkflows({ taskType = null, status = null, limit = 20 } = {}) {
      if (!safeTableExists('durable_workflows')) return [];
      let sql = `SELECT * FROM durable_workflows WHERE 1 = 1`;
      const params = [];
      if (taskType) {
        sql += ` AND task_type = ?`;
        params.push(String(taskType));
      }
      if (status) {
        sql += ` AND status = ?`;
        params.push(String(status));
      }
      sql += ` ORDER BY started_at DESC LIMIT ?`;
      params.push(Math.max(1, Number(limit) || 20));
      return db.prepare(sql).all(...params).map((r) => ({
        workflowId: r.workflow_id,
        runId: r.run_id,
        snapshotDate: r.snapshot_date,
        taskType: r.task_type,
        status: r.status,
        totalApps: r.total_apps,
        completedApps: r.completed_apps,
        deadLetteredApps: r.dead_lettered_apps,
        startedAt: r.started_at,
        updatedAt: r.updated_at,
        finishedAt: r.finished_at,
        metadata: safeJsonParse(r.metadata_json, null)
      }));
    },

    getWorkflowStatus(workflowId = null) {
      if (!safeTableExists('durable_workflows')) return null;
      const wf = workflowId
        ? db.prepare(`SELECT * FROM durable_workflows WHERE workflow_id = ?`).get(String(workflowId))
        : db.prepare(`SELECT * FROM durable_workflows ORDER BY started_at DESC LIMIT 1`).get();
      if (!wf) return null;
      const steps = safeTableExists('durable_steps')
        ? db
            .prepare(`SELECT * FROM durable_steps WHERE workflow_id = ? ORDER BY application_id, step_name`)
            .all(wf.workflow_id)
            .map((s) => ({
              idempotencyKey: s.idempotency_key,
              applicationId: s.application_id,
              stepName: s.step_name,
              status: s.status,
              attempt: s.attempt,
              failurePattern: s.failure_pattern,
              lastError: s.last_error,
              updatedAt: s.updated_at,
              completedAt: s.completed_at
            }))
        : [];
      return {
        workflowId: wf.workflow_id,
        runId: wf.run_id,
        snapshotDate: wf.snapshot_date,
        taskType: wf.task_type,
        status: wf.status,
        totalApps: wf.total_apps,
        completedApps: wf.completed_apps,
        deadLetteredApps: wf.dead_lettered_apps,
        startedAt: wf.started_at,
        updatedAt: wf.updated_at,
        finishedAt: wf.finished_at,
        metadata: safeJsonParse(wf.metadata_json, null),
        steps
      };
    },

    // =========================================================================
    // Dead Letter Queue (DLQ) — Quarantine, Inspection, Stats & Redrive
    // =========================================================================

    enqueueDeadLetter({
      workflowId = null,
      runId = null,
      snapshotDate = new Date().toISOString().slice(0, 10),
      taskType = 'foss-remediation',
      applicationId,
      appName = null,
      gitRepoUrl = '',
      subpath = null,
      stepName = 'BUILD_PATCH',
      failurePattern = 'POISON_PILL_DETERMINISTIC',
      failureCategory = 'APP_DETERMINISTIC',
      attempts = 1,
      budgetExhausted = false,
      reason = '',
      decisionReason = '',
      suggestedAction = '',
      retryHistory = [],
      payload = null
    }) {
      const dlqId = buildDlqId(snapshotDate, taskType, applicationId);
      const ts = nowIso();
      db.prepare(
        `INSERT INTO dead_letter_queue (
           dlq_id, workflow_id, run_id, snapshot_date, task_type, application_id, app_name,
           git_repo_url, subpath, step_name, failure_pattern, failure_category,
           attempts, budget_exhausted, status, reason, decision_reason, suggested_action,
           retry_history_json, payload_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_TRIAGE', ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(dlq_id) DO UPDATE SET
           workflow_id = excluded.workflow_id,
           run_id = excluded.run_id,
           step_name = excluded.step_name,
           failure_pattern = excluded.failure_pattern,
           failure_category = excluded.failure_category,
           attempts = excluded.attempts,
           budget_exhausted = excluded.budget_exhausted,
           status = 'PENDING_TRIAGE',
           reason = excluded.reason,
           decision_reason = excluded.decision_reason,
           suggested_action = excluded.suggested_action,
           retry_history_json = excluded.retry_history_json,
           payload_json = excluded.payload_json,
           updated_at = excluded.updated_at`
      ).run(
        dlqId,
        workflowId,
        runId,
        String(snapshotDate),
        String(taskType),
        String(applicationId),
        appName || String(applicationId),
        String(gitRepoUrl || ''),
        subpath || null,
        stepName || null,
        String(failurePattern),
        String(failureCategory),
        Number(attempts) || 1,
        budgetExhausted ? 1 : 0,
        String(reason || '').slice(0, 600),
        String(decisionReason || '').slice(0, 600),
        String(suggestedAction || '').slice(0, 600),
        JSON.stringify(retryHistory || []),
        payload ? JSON.stringify(payload) : null,
        ts,
        ts
      );
      return this.inspectDeadLetter(dlqId);
    },

    listDeadLetters({
      status = 'PENDING_TRIAGE',
      taskType = null,
      snapshotDate = null,
      failurePattern = null,
      applicationId = null,
      limit = 100
    } = {}) {
      if (!safeTableExists('dead_letter_queue')) return [];
      let sql = `SELECT * FROM dead_letter_queue WHERE 1 = 1`;
      const params = [];
      if (status && String(status).toUpperCase() !== 'ALL') {
        sql += ` AND UPPER(status) = UPPER(?)`;
        params.push(String(status));
      }
      if (taskType) {
        sql += ` AND task_type = ?`;
        params.push(String(taskType));
      }
      if (snapshotDate) {
        sql += ` AND snapshot_date = ?`;
        params.push(String(snapshotDate));
      }
      if (failurePattern) {
        sql += ` AND UPPER(failure_pattern) = UPPER(?)`;
        params.push(String(failurePattern));
      }
      if (applicationId) {
        sql += ` AND LOWER(application_id) = LOWER(?)`;
        params.push(String(applicationId));
      }
      sql += ` ORDER BY updated_at DESC LIMIT ?`;
      params.push(Math.max(1, Number(limit) || 100));
      return db.prepare(sql).all(...params).map(mapDlqRow);
    },

    inspectDeadLetter(dlqId) {
      if (!safeTableExists('dead_letter_queue') || !dlqId) return null;
      const key = String(dlqId);
      const row = db
        .prepare(
          `SELECT * FROM dead_letter_queue
           WHERE dlq_id = ? OR LOWER(application_id) = LOWER(?)
           ORDER BY updated_at DESC LIMIT 1`
        )
        .get(key, key);
      return row ? mapDlqRow(row) : null;
    },

    markDeadLetterRedriving(dlqId) {
      const ts = nowIso();
      db.prepare(
        `UPDATE dead_letter_queue
         SET status = 'REDRIVING', redrive_count = redrive_count + 1, last_redrive_at = ?, updated_at = ?
         WHERE dlq_id = ?`
      ).run(ts, ts, String(dlqId));
      return this.inspectDeadLetter(dlqId);
    },

    resolveDeadLetter(dlqId, { note = 'Resolved after redrive / remediation' } = {}) {
      const ts = nowIso();
      db.prepare(
        `UPDATE dead_letter_queue
         SET status = 'RESOLVED', resolved_at = ?, resolution_note = ?, updated_at = ?
         WHERE dlq_id = ? OR LOWER(application_id) = LOWER(?)`
      ).run(ts, String(note || ''), ts, String(dlqId), String(dlqId));
      return this.inspectDeadLetter(dlqId);
    },

    dismissDeadLetter(dlqId, { note = 'Dismissed by operator' } = {}) {
      const ts = nowIso();
      db.prepare(
        `UPDATE dead_letter_queue
         SET status = 'DISMISSED', resolved_at = ?, resolution_note = ?, updated_at = ?
         WHERE dlq_id = ? OR LOWER(application_id) = LOWER(?)`
      ).run(ts, String(note || ''), ts, String(dlqId), String(dlqId));
      return this.inspectDeadLetter(dlqId);
    },

    getDeadLetterStats({ taskType = null } = {}) {
      if (!safeTableExists('dead_letter_queue')) {
        return { total: 0, pendingTriage: 0, redriving: 0, resolved: 0, dismissed: 0, byPattern: {} };
      }
      const whereClause = taskType ? 'WHERE task_type = ?' : '';
      const params = taskType ? [String(taskType)] : [];
      const statusRows = db
        .prepare(`SELECT status, COUNT(*) AS cnt FROM dead_letter_queue ${whereClause} GROUP BY status`)
        .all(...params);
      let total = 0;
      let pendingTriage = 0;
      let redriving = 0;
      let resolved = 0;
      let dismissed = 0;
      for (const sr of statusRows) {
        const cnt = Number(sr.cnt || 0);
        total += cnt;
        if (sr.status === 'PENDING_TRIAGE') pendingTriage += cnt;
        else if (sr.status === 'REDRIVING') redriving += cnt;
        else if (sr.status === 'RESOLVED') resolved += cnt;
        else if (sr.status === 'DISMISSED') dismissed += cnt;
      }
      const patWhere = taskType
        ? `WHERE task_type = ? AND status IN ('PENDING_TRIAGE', 'REDRIVING')`
        : `WHERE status IN ('PENDING_TRIAGE', 'REDRIVING')`;
      const patRows = db
        .prepare(`SELECT failure_pattern, COUNT(*) AS cnt FROM dead_letter_queue ${patWhere} GROUP BY failure_pattern`)
        .all(...params);
      const byPattern = {};
      for (const pr of patRows) {
        if (pr.failure_pattern) byPattern[pr.failure_pattern] = Number(pr.cnt || 0);
      }
      return { total, pendingTriage, redriving, resolved, dismissed, byPattern };
    },

    // =========================================================================
    // Transactional Outbox for Wake-Up Events (SQLite-backed crash-safe queue)
    // =========================================================================

    enqueueWakeEvent({
      eventId = null,
      dedupKey = null,
      eventType,
      priority = 'NORMAL',
      targetSessionId = null,
      workflowId = null,
      applicationId = null,
      summary,
      actionPrompt = null,
      payload = null,
      ttlMs = 24 * 60 * 60 * 1000
    }) {
      const ts = nowIso();
      const id = eventId || `wake-${Date.now()}-${sha12(`${eventType}:${applicationId || ''}:${summary}`)}`;
      const dKey = dedupKey || id;
      const expiresAt = ttlMs > 0 ? new Date(Date.now() + ttlMs).toISOString() : null;
      db.prepare(
        `INSERT OR IGNORE INTO wake_events (
           event_id, dedup_key, event_type, priority, target_session_id,
           workflow_id, application_id, summary, action_prompt, payload_json,
           created_at, expires_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        dKey,
        String(eventType || 'AGENT_WAKE'),
        String(priority || 'NORMAL').toUpperCase(),
        targetSessionId || null,
        workflowId || null,
        applicationId || null,
        String(summary || ''),
        actionPrompt || null,
        payload ? JSON.stringify(payload) : null,
        ts,
        expiresAt
      );
      return { eventId: id, dedupKey: dKey, eventType, priority, createdAt: ts, expiresAt };
    },

    listPendingWakeEvents({ targetSessionId = null, limit = 50 } = {}) {
      if (!safeTableExists('wake_events')) return [];
      const now = nowIso();
      let sql = `SELECT * FROM wake_events WHERE acked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`;
      const params = [now];
      if (targetSessionId) {
        sql += ` AND (target_session_id IS NULL OR target_session_id = ?)`;
        params.push(String(targetSessionId));
      }
      sql += ` ORDER BY CASE priority WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END, created_at ASC LIMIT ?`;
      params.push(Math.max(1, Number(limit) || 50));
      return db.prepare(sql).all(...params).map((r) => ({
        eventId: r.event_id,
        dedupKey: r.dedup_key,
        eventType: r.event_type,
        priority: r.priority,
        targetSessionId: r.target_session_id,
        workflowId: r.workflow_id,
        applicationId: r.application_id,
        summary: r.summary,
        actionPrompt: r.action_prompt,
        payload: safeJsonParse(r.payload_json, null),
        createdAt: r.created_at,
        expiresAt: r.expires_at
      }));
    },

    ackWakeEvents(eventIds = [], { ackedBy = workerId } = {}) {
      if (!safeTableExists('wake_events') || !Array.isArray(eventIds) || eventIds.length === 0) return 0;
      const ts = nowIso();
      const stmt = db.prepare(`UPDATE wake_events SET acked_at = ?, acked_by = ? WHERE event_id = ? AND acked_at IS NULL`);
      let count = 0;
      for (const id of eventIds) {
        const res = stmt.run(ts, String(ackedBy), String(id));
        count += Number(res?.changes || 0);
      }
      return count;
    },

    // =========================================================================
    // Distributed SQLite Pull-Based Work-Stealing Queue (ZERO Static Sharding!)
    // =========================================================================

    /**
     * Atomically seeds work items into `dynamic_work_queue` (idempotent across concurrent workers).
     */
    seedDynamicWorkQueue(workflowId, items = []) {
      if (!safeTableExists('dynamic_work_queue') || !Array.isArray(items) || items.length === 0) {
        return { seeded: 0, total: 0 };
      }
      const wfId = String(workflowId);
      const ts = nowIso();
      const stmt = db.prepare(
        `INSERT OR IGNORE INTO dynamic_work_queue (
           workflow_id, work_key, priority_score, lane, depends_on_json, payload_json,
           status, attempts, stolen_count, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, 0, ?, ?)`
      );
      let seeded = 0;
      db.exec('BEGIN IMMEDIATE');
      try {
        for (const item of items) {
          const workKey = String(item?.workKey || item?.applicationId || item?.repoUrl || '').trim();
          if (!workKey) continue;
          const prio = Number(item?.priorityScore ?? 0);
          const lane = String(item?.lane || 'JVM_HEAVY');
          const deps = Array.isArray(item?.dependsOn) && item.dependsOn.length > 0
            ? JSON.stringify(item.dependsOn.map(String))
            : null;
          const payload = item?.payload !== undefined ? JSON.stringify(item.payload) : null;
          const info = stmt.run(wfId, workKey, Number.isFinite(prio) ? prio : 0, lane, deps, payload, ts, ts);
          seeded += Number(info?.changes || 0);
        }
        db.exec('COMMIT');
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
      const totalRow = db
        .prepare(`SELECT COUNT(*) AS cnt FROM dynamic_work_queue WHERE workflow_id = ?`)
        .get(wfId);
      return { seeded, total: Number(totalRow?.cnt || 0) };
    },

    /**
     * Atomically claims the next DAG-ready `PENDING` work item (or STEALS an expired `CLAIMED` lease)
     * inside `BEGIN IMMEDIATE` so concurrent workers dynamically pull & steal with zero duplicates.
     */
    claimNextDynamicWorkItem(
      workflowId,
      { workerId: claimWorkerId = workerId, leaseMs = 120_000, nowIso: explicitNowIso = null, preferredLane = null } = {}
    ) {
      if (!safeTableExists('dynamic_work_queue')) return null;
      const wfId = String(workflowId);
      const owner = String(claimWorkerId || workerId);
      const nowStr = explicitNowIso || nowIso();
      const nowMs = Date.parse(nowStr) || Date.now();
      const leaseUntil = new Date(nowMs + Math.max(1000, Number(leaseMs) || 120_000)).toISOString();
      const prefLane = preferredLane ? String(preferredLane) : '';

      db.exec('BEGIN IMMEDIATE');
      try {
        // Preload finished keys to enforce cross-worker DAG readiness cleanly
        const doneRows = db
          .prepare(
            `SELECT work_key FROM dynamic_work_queue
             WHERE workflow_id = ? AND status IN ('COMPLETED', 'FAILED')`
          )
          .all(wfId);
        const doneSet = new Set(doneRows.map((r) => String(r.work_key)));

        // 1. Pick highest-priority DAG-ready PENDING item (CRITICAL_BOM -> preferredLane -> highest priority)
        const pendingCandidates = db
          .prepare(
            `SELECT * FROM dynamic_work_queue
             WHERE workflow_id = ? AND status = 'PENDING'
             ORDER BY
               CASE WHEN lane = 'CRITICAL_BOM' THEN 0 WHEN lane = ? THEN 1 ELSE 2 END ASC,
               priority_score DESC,
               work_key ASC
             LIMIT 64`
          )
          .all(wfId, prefLane);

        let chosen = null;
        let isStolen = false;
        let stolenFrom = null;

        for (const cand of pendingCandidates) {
          const deps = safeJsonParse(cand.depends_on_json, []);
          const ready = !Array.isArray(deps) || deps.length === 0 || deps.every((d) => doneSet.has(String(d)));
          if (ready) {
            chosen = cand;
            break;
          }
        }

        // 2. If no ready PENDING item, STEAL an expired CLAIMED lease from a stalled/crashed peer worker!
        if (!chosen) {
          const expired = db
            .prepare(
              `SELECT * FROM dynamic_work_queue
               WHERE workflow_id = ? AND status = 'CLAIMED'
                 AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
               ORDER BY priority_score DESC, lease_expires_at ASC
               LIMIT 1`
            )
            .get(wfId, nowStr);
          if (expired) {
            chosen = expired;
            isStolen = true;
            stolenFrom = expired.claimed_by || 'expired-worker';
          }
        }

        if (!chosen) {
          db.exec('COMMIT');
          return null;
        }

        const nextAttempts = Number(chosen.attempts || 0) + 1;
        const nextStolen = Number(chosen.stolen_count || 0) + (isStolen ? 1 : 0);
        db.prepare(
          `UPDATE dynamic_work_queue
           SET status = 'CLAIMED', claimed_by = ?, lease_expires_at = ?,
               attempts = ?, stolen_count = ?, updated_at = ?
           WHERE workflow_id = ? AND work_key = ?`
        ).run(owner, leaseUntil, nextAttempts, nextStolen, nowStr, wfId, chosen.work_key);

        db.exec('COMMIT');
        return {
          workflowId: wfId,
          workKey: chosen.work_key,
          priorityScore: chosen.priority_score,
          lane: chosen.lane,
          dependsOn: safeJsonParse(chosen.depends_on_json, []),
          payload: safeJsonParse(chosen.payload_json, null),
          claimedBy: owner,
          leaseExpiresAt: leaseUntil,
          attempts: nextAttempts,
          stolenCount: nextStolen,
          stolen: isStolen,
          stolenFrom
        };
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
    },

    renewDynamicWorkLease(
      workflowId,
      workKey,
      { workerId: claimWorkerId = workerId, leaseMs = 120_000, nowIso: explicitNowIso = null } = {}
    ) {
      if (!safeTableExists('dynamic_work_queue')) return false;
      const nowStr = explicitNowIso || nowIso();
      const nowMs = Date.parse(nowStr) || Date.now();
      const leaseUntil = new Date(nowMs + Math.max(1000, Number(leaseMs) || 120_000)).toISOString();
      const info = db
        .prepare(
          `UPDATE dynamic_work_queue
           SET lease_expires_at = ?, updated_at = ?
           WHERE workflow_id = ? AND work_key = ? AND status = 'CLAIMED' AND claimed_by = ?`
        )
        .run(leaseUntil, nowStr, String(workflowId), String(workKey), String(claimWorkerId || workerId));
      return Number(info?.changes || 0) > 0;
    },

    completeDynamicWorkItem(
      workflowId,
      workKey,
      { workerId: claimWorkerId = workerId, status = 'COMPLETED', nowIso: explicitNowIso = null } = {}
    ) {
      if (!safeTableExists('dynamic_work_queue')) return false;
      const nowStr = explicitNowIso || nowIso();
      const finalStatus = status === 'FAILED' ? 'FAILED' : 'COMPLETED';
      const info = db
        .prepare(
          `UPDATE dynamic_work_queue
           SET status = ?, lease_expires_at = NULL, updated_at = ?, completed_at = ?
           WHERE workflow_id = ? AND work_key = ? AND (claimed_by = ? OR claimed_by IS NULL)`
        )
        .run(finalStatus, nowStr, nowStr, String(workflowId), String(workKey), String(claimWorkerId || workerId));
      return Number(info?.changes || 0) > 0;
    },

    releaseDynamicWorkItem(workflowId, workKey, { workerId: claimWorkerId = workerId, nowIso: explicitNowIso = null } = {}) {
      if (!safeTableExists('dynamic_work_queue')) return false;
      const nowStr = explicitNowIso || nowIso();
      const info = db
        .prepare(
          `UPDATE dynamic_work_queue
           SET status = 'PENDING', claimed_by = NULL, lease_expires_at = NULL, updated_at = ?
           WHERE workflow_id = ? AND work_key = ? AND status = 'CLAIMED' AND claimed_by = ?`
        )
        .run(nowStr, String(workflowId), String(workKey), String(claimWorkerId || workerId));
      return Number(info?.changes || 0) > 0;
    },

    /**
     * Reclaims expired `CLAIMED` leases back to `PENDING` (called periodically by the Watchdog!)
     * so any active healthy worker can steal stalled work immediately.
     */
    reclaimExpiredDynamicWorkLeases(workflowId, { nowIso: explicitNowIso = null } = {}) {
      if (!safeTableExists('dynamic_work_queue')) return 0;
      const nowStr = explicitNowIso || nowIso();
      db.exec('BEGIN IMMEDIATE');
      try {
        const stmt = workflowId
          ? db.prepare(
              `UPDATE dynamic_work_queue
               SET status = 'PENDING', claimed_by = NULL, lease_expires_at = NULL,
                   stolen_count = stolen_count + 1, updated_at = ?
               WHERE workflow_id = ? AND status = 'CLAIMED'
                 AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?`
            )
          : db.prepare(
              `UPDATE dynamic_work_queue
               SET status = 'PENDING', claimed_by = NULL, lease_expires_at = NULL,
                   stolen_count = stolen_count + 1, updated_at = ?
               WHERE status = 'CLAIMED'
                 AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?`
            );
        const info = workflowId ? stmt.run(nowStr, String(workflowId), nowStr) : stmt.run(nowStr, nowStr);
        db.exec('COMMIT');
        return Number(info?.changes || 0);
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
    },

    getDynamicWorkQueueStats(workflowId) {
      if (!safeTableExists('dynamic_work_queue')) {
        return { total: 0, pending: 0, claimed: 0, completed: 0, failed: 0, totalStolen: 0, byWorker: {} };
      }
      const wfId = String(workflowId);
      const rows = db
        .prepare(
          `SELECT status, claimed_by, COUNT(*) AS cnt, COALESCE(SUM(stolen_count), 0) AS stolen_sum
           FROM dynamic_work_queue
           WHERE workflow_id = ?
           GROUP BY status, claimed_by`
        )
        .all(wfId);
      const stats = { total: 0, pending: 0, claimed: 0, completed: 0, failed: 0, totalStolen: 0, byWorker: {} };
      for (const r of rows) {
        const cnt = Number(r.cnt || 0);
        stats.total += cnt;
        stats.totalStolen += Number(r.stolen_sum || 0);
        const st = String(r.status || '').toUpperCase();
        if (st === 'PENDING') stats.pending += cnt;
        else if (st === 'CLAIMED') stats.claimed += cnt;
        else if (st === 'COMPLETED') stats.completed += cnt;
        else if (st === 'FAILED') stats.failed += cnt;
        if (r.claimed_by) {
          const wk = String(r.claimed_by);
          if (!stats.byWorker[wk]) stats.byWorker[wk] = { claimed: 0, completed: 0, failed: 0 };
          if (st === 'CLAIMED') stats.byWorker[wk].claimed += cnt;
          else if (st === 'COMPLETED') stats.byWorker[wk].completed += cnt;
          else if (st === 'FAILED') stats.byWorker[wk].failed += cnt;
        }
      }
      return stats;
    }
  };
}

/**
 * Wave 4 (C->I #7): Clusters pending Dead-Letter Queue (DLQ) entries by
 * (failurePattern, normalizedReasonKey, stepName) and builds ONE compact 3-Zone
 * Static-Prefix-First Architect Triage Packet per unique failure cluster!
 */
export function buildDlqClusterTriagePackets(dlqItems = [], { maxClusters = 10 } = {}) {
  const items = Array.isArray(dlqItems) ? dlqItems : [];
  const buckets = new Map();
  for (const item of items) {
    const pattern = String(item?.failurePattern || 'UNKNOWN').toUpperCase();
    const step = String(item?.stepName || 'RUN').toUpperCase();
    const normReason = String(item?.reason || '')
      .replace(/\b[0-9a-f]{7,40}\b/gi, '<hex>')
      .replace(/\b(attempt|retry|worker|port|pid|line|col)\s*[:=#]?\s*\d+\b/gi, '$1 <n>')
      .replace(/\b\d{4,}\b/g, '<n>')
      .replace(/[A-Za-z]:\\[^\s]+|\/(?:tmp|var|mnt|Users|home)[^\s]+/g, '<path>')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 120);
    const clusterKey = `${pattern}|${step}|${normReason.toLowerCase()}`;
    if (!buckets.has(clusterKey)) {
      buckets.set(clusterKey, {
        clusterId: `dlq-cl-${crypto.createHash('sha256').update(clusterKey).digest('hex').slice(0, 10)}`,
        failurePattern: pattern,
        stepName: step,
        normalizedReason: normReason,
        items: []
      });
    }
    buckets.get(clusterKey).items.push(item);
  }

  const sorted = Array.from(buckets.values())
    .sort((a, b) => b.items.length - a.items.length || a.failurePattern.localeCompare(b.failurePattern))
    .slice(0, Math.max(1, Number(maxClusters) || 10));

  return sorted.map((cl) => {
    const rep = cl.items[0] || {};
    const affectedApps = Array.from(new Set(cl.items.map((x) => x.applicationId || x.appName).filter(Boolean)));
    const sampleDlqIds = cl.items.slice(0, 6).map((x) => x.dlqId).filter(Boolean);
    const compactPromptDigest = [
      `[DLQ CLUSTER TRIAGE PACKET — STATIC PREFIX]`,
      `Role: @foss-remediation-architect diagnosing a shared dead-letter failure cluster across one or more apps.`,
      `Goal: Identify the single root cause, prescribe a safe systemic fix or control-plane directive (never bypass GR-001..GR-010v2 or STOP-003), and decide whether to selective-redrive or escalate.`,
      `Output Contract: Return strict JSON { "rootCause": "...", "recommendedAction": "REDRIVE_AFTER_CONFIG_FIX|CODEMOD_OR_COMPANION_ALIGN|HUMAN_INFRA_ESCALATION|DISMISS_NON_ACTIONABLE", "systemicFix": "...", "redriveSafe": true|false }.`,
      `--- SHARED FAILURE CLUSTER ---`,
      `ClusterId: ${cl.clusterId} | Pattern: ${cl.failurePattern} | Step: ${cl.stepName} | AffectedApps: ${affectedApps.length}`,
      `Normalized Error Signature: ${cl.normalizedReason || 'none'}`,
      `--- VOLATILE SAMPLE ITEMS ---`,
      `Apps: ${affectedApps.slice(0, 10).join(', ')}${affectedApps.length > 10 ? ` (+${affectedApps.length - 10} more)` : ''}`,
      `Sample DLQ IDs: ${sampleDlqIds.join(', ')}`,
      `Sample Raw Reason: ${String(rep.reason || '').slice(0, 320)}`,
      ...(rep.suggestedAction ? [`Deterministic Suggested Action: ${String(rep.suggestedAction).slice(0, 220)}`] : [])
    ].join('\n');

    return {
      clusterId: cl.clusterId,
      failurePattern: cl.failurePattern,
      stepName: cl.stepName,
      clusterSize: cl.items.length,
      affectedApps,
      sampleDlqIds,
      sampleReason: String(rep.reason || '').slice(0, 320),
      suggestedAction: rep.suggestedAction || null,
      compactPromptDigest
    };
  });
}
