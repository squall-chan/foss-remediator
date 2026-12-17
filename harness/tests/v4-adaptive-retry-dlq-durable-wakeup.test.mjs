import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  AdaptiveRetryStrategist,
  classifyFailurePattern,
  FAILURE_PATTERNS,
  RetryBudget
} from '../lib/resilience.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { redriveDeadLetters, runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import {
  createOpenCodeV1WakeController,
  emitWakeUpEvent,
  pushWakeUpViaOpenCodeHttp,
  readPendingWakeQueue
} from '../lib/opencode-v1-wakeup.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJavaRepo(dir) {
  fs.mkdirSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.hkbank</groupId>
  <artifactId>demo-svc</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'App.java'),
    `package com.hkbank;\nimport org.apache.commons.text.StringSubstitutor;\npublic class App { public String run(String s){ return StringSubstitutor.createInterpolator().replace(s); } }\n`,
    'utf8'
  );
}

test('arw-1: Failure-pattern classifier & AdaptiveRetryStrategist tune delays, concurrency, deadlines, poison-pill fast-fail, and retry budget', () => {
  // 1. Verify all 7 distinct failure patterns classify cleanly
  assert.equal(classifyFailurePattern({ error: 'SQLITE_BUSY: database is locked' }).pattern, FAILURE_PATTERNS.LOCK_CONTENTION);
  assert.equal(classifyFailurePattern({ error: 'ECONNRESET socket hang up' }).pattern, FAILURE_PATTERNS.TRANSIENT_SOCKET_RESET);
  assert.equal(classifyFailurePattern({ error: 'HTTP 429 Too Many Requests Retry-After: 4s' }).pattern, FAILURE_PATTERNS.RATE_LIMITED_429);
  assert.equal(classifyFailurePattern({ error: 'HTTP 503 Service Unavailable' }).pattern, FAILURE_PATTERNS.UPSTREAM_5XX_BURST);
  assert.equal(classifyFailurePattern({ error: 'java.lang.OutOfMemoryError: Java heap space' }).pattern, FAILURE_PATTERNS.RESOURCE_PRESSURE_OOM);
  assert.equal(classifyFailurePattern({ timedOut: true, error: 'APP_TIMEOUT' }).pattern, FAILURE_PATTERNS.APP_TIMEOUT_HANG);
  assert.equal(classifyFailurePattern({ buildStatus: 'BUILD_BLOCKED_QUARANTINE', error: '403 Forbidden quarantined' }).pattern, FAILURE_PATTERNS.POISON_PILL_DETERMINISTIC);

  const strat = new AdaptiveRetryStrategist({ maxAppRetries: 3, randomFn: () => 0.5 });
  for (let i = 0; i < 20; i++) strat.recordAttemptStart();

  // Lock contention: ultra-short jitter + KEEP concurrency
  const lockPlan = strat.planRetry({ appName: 'a1', failure: { error: 'fatal: index.lock exists' }, priorAttempts: 0 });
  assert.equal(lockPlan.shouldRetry, true);
  assert.equal(lockPlan.concurrencyAction, 'KEEP');
  assert.ok(lockPlan.delayMs <= 300, `Lock contention retry should be ultra-fast (got ${lockPlan.delayMs}ms)`);

  // Rate-limit 429 honors Retry-After and TRIMs concurrency
  const ratePlan = strat.planRetry({ appName: 'a2', failure: { error: '429 Too Many Requests Retry-After: 3s' }, priorAttempts: 0 });
  assert.equal(ratePlan.shouldRetry, true);
  assert.equal(ratePlan.concurrencyAction, 'TRIM');
  assert.ok(ratePlan.delayMs >= 3000, `429 retry must honor Retry-After >= 3000ms (got ${ratePlan.delayMs}ms)`);

  // OOM HALVEs concurrency and requests low-concurrency slot
  const oomPlan = strat.planRetry({ appName: 'a3', failure: { error: 'Java heap space OutOfMemoryError' }, priorAttempts: 0 });
  assert.equal(oomPlan.shouldRetry, true);
  assert.equal(oomPlan.concurrencyAction, 'HALVE');
  assert.equal(oomPlan.preferLowConcurrency, true);

  // Timeout extends deadline 1.5x
  const toPlan = strat.planRetry({ appName: 'a4', failure: { timedOut: true, error: 'APP_TIMEOUT' }, priorAttempts: 0, baseTimeoutMs: 10000 });
  assert.equal(toPlan.shouldRetry, true);
  assert.equal(toPlan.nextTimeoutMs, 15000);

  // Poison pill fails fast with 0 retries straight to DLQ + immediate agent wake-up!
  const poisonPlan = strat.planRetry({ appName: 'a5', failure: { error: 'COMPILATION ERROR: cannot find symbol' }, priorAttempts: 0 });
  assert.equal(poisonPlan.shouldRetry, false);
  assert.equal(poisonPlan.routeToDlq, true);
  assert.equal(poisonPlan.notifyAgentImmediately, true);
  assert.equal(poisonPlan.delayMs, 0);

  // Sliding-window RetryBudget prevents retry storms
  const tightBudget = new RetryBudget({ windowMs: 60000, maxRetryRatio: 0.2, minRetriesPerWindow: 2 });
  const stormStrat = new AdaptiveRetryStrategist({ maxAppRetries: 3, budget: tightBudget, randomFn: () => 0.5 });
  stormStrat.recordAttemptStart();
  assert.equal(stormStrat.planRetry({ appName: 's1', failure: { error: '503 Service Unavailable' }, priorAttempts: 0 }).shouldRetry, true);
  assert.equal(stormStrat.planRetry({ appName: 's2', failure: { error: '503 Service Unavailable' }, priorAttempts: 0 }).shouldRetry, true);
  const stormBlocked = stormStrat.planRetry({ appName: 's3', failure: { error: '503 Service Unavailable' }, priorAttempts: 0 });
  assert.equal(stormBlocked.shouldRetry, false);
  assert.equal(stormBlocked.budgetExhausted, true);
  assert.equal(stormBlocked.routeToDlq, true);
  assert.equal(stormBlocked.notifyAgentImmediately, true);
});

test('arw-2: DAG scheduler adapts per failure pattern (lock keep, OOM halve, timeout 1.5x deadline, poison-pill 0-retry DLQ + instant wake)', async () => {
  const entries = [
    { repoUrl: 'https://git/lock-app', appName: 'lock-app', rows: [] },
    { repoUrl: 'https://git/oom-app', appName: 'oom-app', rows: [] },
    { repoUrl: 'https://git/timeout-app', appName: 'timeout-app', rows: [] },
    { repoUrl: 'https://git/poison-app', appName: 'poison-app', rows: [] }
  ];
  const plan = buildPortfolioExecutionPlan(entries, { maxConcurrency: 4, verifyBuild: true });
  const controller = new AdaptiveConcurrencyController({ maxConcurrency: 4, verifyBuild: true });
  const itemsByRepoUrl = new Map(entries.map((e) => [e.repoUrl, e]));

  const attempts = { 'lock-app': 0, 'oom-app': 0, 'timeout-app': 0, 'poison-app': 0 };
  const timeoutSeenByAttempt = [];
  const dlqEvents = [];
  const wakeEvents = [];

  const execRes = await executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl,
    controller,
    verifyBuild: true,
    appTimeoutMs: 120,
    maxAppRetries: 2,
    retryBackoffMs: 25,
    onDeadLetter: ({ dlqRecord }) => dlqEvents.push(dlqRecord),
    onAgentWakeEvent: (ev) => wakeEvents.push(ev),
    workerFn: async ({ job, attempt, timeoutMs }) => {
      attempts[job.appName] += 1;
      if (job.appName === 'lock-app' && attempt === 1) {
        throw new Error('SQLITE_BUSY: database is locked');
      }
      if (job.appName === 'oom-app' && attempt === 1) {
        throw new Error('java.lang.OutOfMemoryError: Java heap space');
      }
      if (job.appName === 'timeout-app') {
        timeoutSeenByAttempt.push(timeoutMs);
        if (attempt === 1) {
          await new Promise((r) => setTimeout(r, 220));
        }
      }
      if (job.appName === 'poison-app') {
        return {
          repoUrl: job.repoUrl,
          appName: job.appName,
          status: 'FAILED',
          buildStatus: 'BUILD_BLOCKED_QUARANTINE',
          buildVerified: false,
          error: 'HTTP 403 Forbidden: artifact quarantined by Nexus Firewall',
          cves: []
        };
      }
      return {
        repoUrl: job.repoUrl,
        appName: job.appName,
        status: 'COMPLETED',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        cves: []
      };
    }
  });

  // Lock, OOM, and timeout apps all recovered via adaptive retries; poison app failed fast in 1 attempt!
  assert.equal(attempts['lock-app'], 2);
  assert.equal(attempts['oom-app'], 2);
  assert.equal(attempts['timeout-app'], 2);
  assert.equal(attempts['poison-app'], 1, 'Poison pill must fail fast with 0 wasted retries');
  assert.equal(timeoutSeenByAttempt[0], 120);
  assert.equal(timeoutSeenByAttempt[1], 180, 'Timeout retry must automatically extend deadline by 1.5x');

  assert.equal(execRes.deferredRetriesRecovered, 3);
  assert.equal(execRes.deadLetterCount, 1);
  assert.equal(dlqEvents.length, 1);
  assert.equal(dlqEvents[0].applicationId, 'poison-app');
  assert.equal(dlqEvents[0].failurePattern, FAILURE_PATTERNS.POISON_PILL_DETERMINISTIC);
  assert.equal(wakeEvents.length, 1);
  assert.equal(wakeEvents[0].eventType, 'DLQ_POISON_PILL_IMMEDIATE');
  assert.equal(wakeEvents[0].applicationId, 'poison-app');
});

test('arw-3: Embedded SQLite Durable Workflows (step replay + lease reclaim) & DLQ quarantine -> selective redrive -> auto-resolve', async () => {
  const root = mkTmp('foss-durable-dlq-');
  const dataDir = path.join(root, 'ledger');
  const dbPath = path.join(dataDir, 'foss-ledger.sqlite');

  // Part A: Direct Durable Step Replay + Crashed-Worker Lease Reclamation
  const ledger = openCyberLedger(dataDir, { dbPath });
  try {
    ledger.durable.startWorkflow({ workflowId: 'wf-test-1', runId: 'run-1', snapshotDate: '2026-12-17', totalApps: 1 });
    let buildExecCount = 0;
    const first = await ledger.durable.executeDurableStep({
      workflowId: 'wf-test-1',
      applicationId: 'app-x',
      stepName: 'BUILD_PATCH',
      fn: async () => {
        buildExecCount += 1;
        return { buildPassed: true, patched: ['CVE-2022-42889'] };
      }
    });
    assert.equal(first.replayed, false);
    assert.equal(buildExecCount, 1);

    // Simulating crash-resume: calling executeDurableStep again MUST replay cached output with 0 re-execution!
    const replayed = await ledger.durable.executeDurableStep({
      workflowId: 'wf-test-1',
      applicationId: 'app-x',
      stepName: 'BUILD_PATCH',
      fn: async () => {
        buildExecCount += 1;
        return { shouldNeverRun: true };
      }
    });
    assert.equal(replayed.replayed, true);
    assert.equal(buildExecCount, 1, 'Durable step replay must NOT re-execute already completed step');
    assert.deepEqual(replayed.output, { buildPassed: true, patched: ['CVE-2022-42889'] });

    // Simulate expired lease from a crashed worker
    ledger.db
      .prepare(
        `INSERT INTO durable_steps (idempotency_key, workflow_id, application_id, step_name, status, attempt, lease_owner, lease_expires_at, started_at, updated_at)
         VALUES ('wf-test-1::app-y::POST_SCAN', 'wf-test-1', 'app-y', 'POST_SCAN', 'RUNNING', 1, 'dead-worker', '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:00.000Z')`
      )
      .run();
    const reclaimed = ledger.durable.reclaimExpiredLeases({ workflowId: 'wf-test-1' });
    assert.equal(reclaimed, 1, 'Must reclaim crashed worker expired lease');
    assert.equal(ledger.durable.getStep('wf-test-1', 'app-y', 'POST_SCAN').status, 'RETRY_SCHEDULED');
  } finally {
    ledger.close();
  }

  // Part B: End-to-End Daily Run -> Poison-Pill to DLQ -> Selective DLQ Redrive -> Auto-Resolved!
  const goodDir = path.join(root, 'good-svc');
  const badDir = path.join(root, 'bad-svc');
  writeJavaRepo(goodDir);
  writeJavaRepo(badDir);
  const wakeDir = path.join(root, 'wake-bus');
  const catalogCsv = path.join(root, 'catalog.csv');
  fs.writeFileSync(
    catalogCsv,
    [
      'git_repo_url,application_id,app_name',
      'https://git.hkbank.internal/pay/good-svc.git,good-svc,Good Service',
      'https://git.hkbank.internal/pay/bad-svc.git,bad-svc,Bad Service'
    ].join('\n') + '\n',
    'utf8'
  );

  const repoMap = {
    'https://git.hkbank.internal/pay/good-svc.git': goodDir,
    'https://git.hkbank.internal/pay/bad-svc.git': badDir
  };
  const iqEvalMap = {
    'good-svc': { components: [] },
    'bad-svc': { components: [] }
  };

  let failBadSvc = true;
  const run1 = await runDailyCyberOrgScan({
    catalogPath: catalogCsv,
    dataDir,
    dbPath,
    wakeDir,
    workRoot: path.join(root, 'work-1'),
    snapshotDate: '2026-12-17',
    repoMap,
    iqEvalMap,
    offline: true,
    showProgress: false,
    baselineProbe: async ({ appName }) => {
      if (failBadSvc && /bad/i.test(appName)) {
        return { passed: false, exitCode: 1, output: 'COMPILATION ERROR: cannot find symbol' };
      }
      return { passed: true, exitCode: 0, output: 'ok' };
    },
    postBuildProbe: async ({ appName }) => {
      if (failBadSvc && /bad/i.test(appName)) {
        return { passed: false, exitCode: 1, output: 'COMPILATION ERROR: cannot find symbol' };
      }
      return { passed: true, exitCode: 0, output: 'ok' };
    }
  });

  assert.equal(run1.deadLetterCount, 1);
  assert.equal(run1.dlqStats.pendingTriage, 1);

  // Verify wake events were emitted into wakeDir (DLQ immediate wake + RUN_COMPLETE!)
  const pendingWakes = readPendingWakeQueue(wakeDir);
  assert.ok(pendingWakes.some((e) => e.eventType === 'DLQ_POISON_PILL_IMMEDIATE' && e.applicationId === 'bad-svc'));
  assert.ok(pendingWakes.some((e) => e.eventType === 'RUN_COMPLETE'));

  // Verify CLI `dlq list`, `dlq stats`, `workflow status` and MCP `foss_query dlq-list` work!
  const cliPath = path.join(ROOT, 'harness', 'cli.mjs');
  const dlqCliRes = spawnSync(process.execPath, [cliPath, 'dlq', 'list', '--db-path', dbPath], { encoding: 'utf8' });
  assert.equal(dlqCliRes.status, 0, dlqCliRes.stderr);
  const dlqList = JSON.parse(dlqCliRes.stdout);
  assert.equal(dlqList.items.length, 1);
  assert.equal(dlqList.items[0].applicationId, 'bad-svc');

  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const mcpIn =
    [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'foss_query', arguments: { action: 'dlq-list', dbPath } } }),
      JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'foss_query', arguments: { action: 'workflow-status', dbPath } } })
    ].join('\n') + '\n';
  const mcpRes = spawnSync(process.execPath, [mcpPath], {
    input: mcpIn,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'thin-reader', CYBER_CORE_EXPOSURE: 'thin-skill' }
  });
  assert.equal(mcpRes.status, 0, mcpRes.stderr);
  const mcpLines = mcpRes.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  assert.equal(JSON.parse(mcpLines[1].result.content[0].text).items.length, 1);
  assert.equal(JSON.parse(mcpLines[2].result.content[0].text).status, 'PARTIAL_WITH_DLQ');

  // Fix bad-svc and selectively redrive ONLY DLQ items!
  failBadSvc = false;
  const redrive = await redriveDeadLetters({
    dataDir,
    dbPath,
    wakeDir,
    workRoot: path.join(root, 'work-redrive'),
    catalogPath: catalogCsv,
    snapshotDate: '2026-12-17',
    repoMap,
    iqEvalMap,
    offline: true,
    showProgress: false,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'fixed ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'fixed ok' })
  });
  assert.equal(redrive.redrivenCount, 1);
  assert.equal(redrive.resolvedCount, 1);
  assert.deepEqual(redrive.resolvedApps, ['bad-svc']);

  const ro = openCyberLedger(dataDir, { readonly: true, dbPath });
  try {
    assert.equal(ro.getDeadLetterStats().pendingTriage, 0);
    assert.equal(ro.getDeadLetterStats().resolved, 1);
  } finally {
    ro.close();
  }
});

test('arw-4: OpenCode v1.19.x Automatic Wake-Up — BUSY buffering -> session.idle coalesced flush, anti-loop guard, instant fs.watch wake, and HTTP prompt_async', async () => {
  const root = mkTmp('foss-opencode-v1-wake-');
  const wakeDir = path.join(root, 'wake-bus');

  const promptAsyncCalls = [];
  const toastCalls = [];
  const mockClient = {
    session: {
      promptAsync: async (req) => {
        promptAsyncCalls.push(req);
        return { status: 204 };
      }
    },
    tui: {
      showToast: async (req) => {
        toastCalls.push(req);
      }
    }
  };

  const controller = createOpenCodeV1WakeController({
    client: mockClient,
    wakeDir,
    coalesceMs: 40,
    sweepIntervalMs: 0,
    minWakeIntervalMs: 50,
    enableWatcher: true
  });

  try {
    // 1. Register OpenCode v1.19.x session & transition to BUSY (executing a tool)
    await controller.onPluginEvent({ type: 'session.created', properties: { info: { id: 'sess-v1-main' } } });
    controller.onToolStart('sess-v1-main');

    // Emit 2 background events while session is BUSY (plus 1 duplicate dedupKey!)
    await emitWakeUpEvent({
      wakeDir,
      eventType: 'DLQ_POISON_PILL_IMMEDIATE',
      priority: 'CRITICAL',
      applicationId: 'hk-pay-api',
      failurePattern: 'POISON_PILL_DETERMINISTIC',
      summary: 'Quarantined library blocked build',
      dedupKey: 'dup-key-1'
    });
    const dupRes = await emitWakeUpEvent({
      wakeDir,
      eventType: 'DLQ_POISON_PILL_IMMEDIATE',
      priority: 'CRITICAL',
      applicationId: 'hk-pay-api',
      summary: 'Duplicate should be ignored',
      dedupKey: 'dup-key-1'
    });
    assert.equal(dupRes.deduplicated, true);

    await emitWakeUpEvent({
      wakeDir,
      eventType: 'RUN_COMPLETE',
      priority: 'NORMAL',
      summary: 'Portfolio scan completed (15/16 passed)',
      dedupKey: 'run-done-1'
    });

    // While BUSY, promptAsync MUST NOT fire (prevents turn drop / race condition!)
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(promptAsyncCalls.length, 0, 'Must buffer wake events while OpenCode v1 session is BUSY');

    // 2. Session goes IDLE -> MUST coalesce both events into 1 single prioritized promptAsync call!
    await controller.onPluginEvent({ type: 'session.idle', properties: { sessionID: 'sess-v1-main' } });
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(promptAsyncCalls.length, 1, 'Session idle must flush buffered events as 1 coalesced batch');
    assert.equal(toastCalls.length, 1);
    assert.equal(promptAsyncCalls[0].path.id, 'sess-v1-main');
    const promptText = promptAsyncCalls[0].body.parts[0].text;
    assert.match(promptText, /events=2/);
    assert.ok(
      promptText.indexOf('hk-pay-api') < promptText.indexOf('Portfolio scan completed'),
      'CRITICAL DLQ event must be prioritized before NORMAL RUN_COMPLETE'
    );

    // 3. Anti-infinite-loop check: subsequent session.idle with 0 new external events MUST NOT re-prompt!
    await controller.onPluginEvent({ type: 'session.idle', properties: { sessionID: 'sess-v1-main' } });
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(promptAsyncCalls.length, 1, 'Anti-loop guard must NOT self-trigger when wake queue is empty');

    // 4. Instant fs.watch doorbell wake when session is ALREADY IDLE (zero polling!)
    await emitWakeUpEvent({
      wakeDir,
      eventType: 'DLQ_RETRY_EXHAUSTED',
      priority: 'HIGH',
      applicationId: 'hk-fx-svc',
      failurePattern: 'UPSTREAM_5XX_BURST',
      summary: 'Sonatype IQ 503 exhausted retries',
      dedupKey: 'instant-wake-1'
    });
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(promptAsyncCalls.length, 2, 'fs.watch doorbell must wake already-IDLE OpenCode v1 session immediately');
    assert.match(promptAsyncCalls[1].body.parts[0].text, /hk-fx-svc/);
  } finally {
    controller.dispose();
  }

  // 5. Tier 2 Out-of-Process HTTP Bridge (`POST /session/:id/prompt_async` + auto-session discovery)
  const receivedHttp = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      receivedHttp.push({ method: req.method, url: req.url, body });
      if (req.method === 'GET' && req.url === '/session') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify([{ id: 'sess-http-discovered', time: { updated: '2026-12-17T08:00:00Z' } }]));
        return;
      }
      if (req.method === 'POST' && req.url === '/session/sess-http-discovered/prompt_async') {
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  try {
    const httpDelivery = await pushWakeUpViaOpenCodeHttp({
      serverUrl: `http://127.0.0.1:${port}`,
      prompt: 'Immediate wake from background daily-run'
    });
    assert.equal(httpDelivery.delivered, true);
    assert.equal(httpDelivery.transport, 'opencode-http-prompt-async');
    assert.equal(httpDelivery.sessionId, 'sess-http-discovered');
    assert.equal(httpDelivery.status, 204);
    assert.ok(receivedHttp.some((r) => r.method === 'POST' && r.url === '/session/sess-http-discovered/prompt_async'));
  } finally {
    server.close();
  }
});
