import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  classifyFailureKind,
  fetchWithResilience,
  OriginCircuitBreaker,
  spawnAsyncWithRetry
} from '../lib/resilience.mjs';
import { fetchSonatypeIqReport } from '../lib/sonatype-iq.mjs';
import { queryNexusAvailableVersions } from '../lib/nexus-registry.mjs';
import { lookupReliableCveFix } from '../lib/advisory-lookup.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { defaultAppWorker } from '../lib/portfolio-orchestrator.mjs';
import { runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeMinimalJavaRepo(dir, commonsTextVer = '1.9') {
  fs.mkdirSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.hkbank</groupId>
  <artifactId>resilience-svc</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>${commonsTextVer}</version>
    </dependency>
  </dependencies>
</project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'App.java'),
    `package com.hkbank;
import org.apache.commons.text.StringSubstitutor;
public class App { public String run(String x) { return StringSubstitutor.createInterpolator().replace(x); } }
`,
    'utf8'
  );
}

test('res-1: Intermittent 503, 429 Retry-After, and ECONNRESET auto-recover cleanly while 403/401 fail fast with 0 retries', async () => {
  const sleepCalls = [];
  const fastSleep = async (ms) => {
    sleepCalls.push(ms);
  };

  // 1. 429 with Retry-After + 503 -> succeeds on attempt 3
  let attempts = 0;
  const flakyFetch = async () => {
    attempts += 1;
    if (attempts === 1) {
      return { ok: false, status: 429, headers: { get: (k) => (k.toLowerCase() === 'retry-after' ? '1' : null) }, text: async () => 'rate limited' };
    }
    if (attempts === 2) {
      return { ok: false, status: 503, headers: { get: () => null }, text: async () => 'service unavailable' };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, text: async () => '{"ok":true}' };
  };

  const resp = await fetchWithResilience(
    'https://iq.hkbank.internal/api/v2/test',
    { method: 'GET' },
    { fetchImpl: flakyFetch, maxAttempts: 3, baseDelayMs: 50, maxDelayMs: 1500, sleepFn: fastSleep }
  );
  assert.equal(resp.ok, true);
  assert.equal(attempts, 3, 'Must retry 429 & 503 and succeed on attempt 3');
  assert.equal(sleepCalls[0], 1000, 'Must honor HTTP Retry-After: 1 header (1000ms)');

  // 2. Transient ECONNRESET recovers on attempt 2 via fetchSonatypeIqReport (/raw retried once, /policy succeeded on 1st try)
  let rawAttempts = 0;
  let policyAttempts = 0;
  const flakyIqFetch = async (url) => {
    if (url.endsWith('/policy')) {
      policyAttempts += 1;
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        text: async () => JSON.stringify({ components: [] })
      };
    }
    rawAttempts += 1;
    if (rawAttempts === 1) {
      const err = new Error('read ECONNRESET');
      err.code = 'ECONNRESET';
      throw err;
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ components: [] })
    };
  };
  const iqRes = await fetchSonatypeIqReport('https://iq.hkbank.internal/api/v2/applications/app1/reports/r1/raw', {
    fetchImpl: flakyIqFetch,
    baseDelayMs: 10,
    maxDelayMs: 50,
    timeoutMs: 3000
  });
  assert.equal(iqRes.loaded, true);
  assert.equal(rawAttempts, 2, 'Transient ECONNRESET on /raw must auto-retry once and recover');
  assert.equal(policyAttempts, 1, '/policy should succeed cleanly on attempt 1');

  // 3. HTTP 403 (auth or Nexus Firewall Quarantine) MUST fail-fast with 0 retries!
  let authAttempts = 0;
  const forbiddenFetch = async () => {
    authAttempts += 1;
    return { ok: false, status: 403, headers: { get: () => null }, text: async () => 'quarantined' };
  };
  const authResp = await fetchWithResilience(
    'https://nexus.hkbank.internal/service/rest/v1/search',
    { method: 'GET' },
    { fetchImpl: forbiddenFetch, maxAttempts: 3, sleepFn: fastSleep }
  );
  assert.equal(authResp.status, 403);
  assert.equal(authAttempts, 1, 'HTTP 403 must fail fast with 0 retries');

  // 4. Nexus registry & OSV advisory auto-recover from transient 502/503
  let nexAttempts = 0;
  const flakyNexusFetch = async () => {
    nexAttempts += 1;
    if (nexAttempts === 1) return { ok: false, status: 502, headers: { get: () => null }, text: async () => 'bad gateway' };
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ items: [{ version: '1.12.0' }] })
    };
  };
  const nex = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    nexusUrl: 'https://nexus.hkbank.internal',
    fetchImpl: flakyNexusFetch
  });
  assert.equal(nex.queried, true);
  assert.deepEqual(nex.availableVersions, ['1.12.0']);
  assert.equal(nexAttempts, 2);

  let osvAttempts = 0;
  const flakyOsvFetch = async (url) => {
    if (!url.includes('api.osv.dev')) return { ok: false, status: 404, headers: { get: () => null }, text: async () => '{}' };
    osvAttempts += 1;
    if (osvAttempts === 1) return { ok: false, status: 503, headers: { get: () => null }, text: async () => 'overloaded' };
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () =>
        JSON.stringify({
          id: 'CVE-2026-55555',
          affected: [{ package: { ecosystem: 'Maven', name: 'org.apache.commons:commons-text' }, ranges: [{ events: [{ fixed: '1.12.0' }] }] }]
        })
    };
  };
  const adv = await lookupReliableCveFix('CVE-2026-55555', {
    packageKey: 'org.apache.commons:commons-text',
    ecosystem: 'java-maven',
    allowNetwork: true,
    fetchImpl: flakyOsvFetch
  });
  assert.equal(adv.status, 'EXTERNAL_SOURCE_VERIFIED');
  assert.ok(adv.fixedVersions.includes('1.12.0'));
  assert.equal(osvAttempts, 2);
});

test('res-2: 3-state OriginCircuitBreaker transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED and doubles cooldown on failed probe', async () => {
  let fakeNow = 100_000;
  const breaker = new OriginCircuitBreaker({
    transientFailureThreshold: 3,
    hardFailureThreshold: 1,
    baseCooldownMs: 30_000,
    maxCooldownMs: 120_000,
    nowFn: () => fakeNow
  });
  const origin = 'https://iq.hkbank.internal';

  // 2 transient failures stay CLOSED (single blip never kills IQ for remaining 197 apps!)
  breaker.recordFailure(origin, { hard: false, reason: 'HTTP 503 #1' });
  breaker.recordFailure(origin, { hard: false, reason: 'HTTP 503 #2' });
  assert.equal(breaker.getOriginState(origin).state, 'CLOSED');
  assert.equal(breaker.has(origin), false);

  // 3rd consecutive transient failure trips CLOSED -> OPEN
  breaker.recordFailure(origin, { hard: false, reason: 'HTTP 503 #3' });
  assert.equal(breaker.getOriginState(origin).state, 'OPEN');
  assert.equal(breaker.has(origin), true);
  assert.equal(breaker.canAttempt(origin).allowed, false);

  // Advance clock by 30s -> OPEN transitions to HALF_OPEN for 1 probe request!
  fakeNow += 30_000;
  const probeGate = breaker.canAttempt(origin, { reserveProbe: true });
  assert.equal(probeGate.allowed, true);
  assert.equal(probeGate.state, 'HALF_OPEN');
  // Second concurrent caller during HALF_OPEN probe is held back (prevents stampede)
  assert.equal(breaker.canAttempt(origin, { reserveProbe: true }).allowed, false);

  // Failed probe re-opens breaker with doubled cooldown (60s)
  breaker.recordFailure(origin, { hard: false, reason: 'probe still 503' });
  assert.equal(breaker.getOriginState(origin).state, 'OPEN');
  assert.equal(breaker.getOriginState(origin).retryInMs, 60_000);

  // After 60s -> HALF_OPEN probe succeeds -> automatically restored to CLOSED!
  fakeNow += 60_000;
  let liveHits = 0;
  const recoveredResp = await fetchWithResilience(
    `${origin}/api/v2/health`,
    { method: 'GET' },
    {
      circuitBreaker: breaker,
      fetchImpl: async () => {
        liveHits += 1;
        return { ok: true, status: 200, headers: { get: () => 'application/json' }, text: async () => '{"healthy":true}' };
      }
    }
  );
  assert.equal(recoveredResp.ok, true);
  assert.equal(liveHits, 1);
  assert.equal(breaker.getOriginState(origin).state, 'CLOSED');
  assert.equal(breaker.getOriginState(origin).recoveries, 1);
});

test('res-3: spawnAsyncWithRetry retries transient 503/Connection reset, never retries compile errors, and honors AbortSignal', async () => {
  const tmp = mkTmp('foss-res-spawn-');
  const counterFile = path.join(tmp, 'attempts.txt');

  // 1. Transient infra failure on attempt 1 -> succeeds on attempt 2
  const transientScript = `
    const fs = require('fs');
    const p = ${JSON.stringify(counterFile)};
    const n = fs.existsSync(p) ? Number(fs.readFileSync(p, 'utf8')) + 1 : 1;
    fs.writeFileSync(p, String(n));
    if (n === 1) { console.error('Could not transfer artifact: 503 Service Unavailable / Connection reset'); process.exit(1); }
    console.log('transfer ok on attempt ' + n);
  `;
  const r1 = await spawnAsyncWithRetry(process.execPath, ['-e', transientScript], {
    maxRetries: 2,
    baseDelayMs: 10,
    maxDelayMs: 30
  });
  assert.equal(r1.status, 0);
  assert.equal(r1.attempts, 2);
  assert.match(r1.stdout, /transfer ok on attempt 2/);

  // 2. Deterministic compile error -> 0 retries (attempts === 1)
  const compileErrScript = `console.error('[ERROR] COMPILATION ERROR: cannot find symbol'); process.exit(1);`;
  const r2 = await spawnAsyncWithRetry(process.execPath, ['-e', compileErrScript], {
    maxRetries: 2,
    baseDelayMs: 10
  });
  assert.equal(r2.status, 1);
  assert.equal(r2.attempts, 1, 'Deterministic compilation errors must NEVER be retried');

  // 3. AbortSignal kills hung subprocess cleanly
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 80);
  const t0 = Date.now();
  const r3 = await spawnAsyncWithRetry(process.execPath, ['-e', 'setTimeout(() => console.log("never"), 10000)'], {
    maxRetries: 2,
    signal: ac.signal
  });
  assert.equal(r3.aborted, true);
  assert.ok(Date.now() - t0 < 2000, 'AbortSignal must kill hung child process promptly');
});

test('res-4: Per-app timeout watchdog + deferred tail re-queue recovers inside same run, and AIMD does NOT collapse on deterministic BUILD_FAILED', async () => {
  const entries = [
    { repoUrl: 'https://git/app-timeout', appName: 'app-timeout' },
    { repoUrl: 'https://git/app-compile-fail', appName: 'app-compile-fail' },
    { repoUrl: 'https://git/app-quarantine', appName: 'app-quarantine' },
    { repoUrl: 'https://git/app-healthy', appName: 'app-healthy' }
  ];

  // Part A: Verify AIMD NEVER collapses concurrency on deterministic BUILD_FAILED or 403 Quarantine!
  const aimdCtrl = new AdaptiveConcurrencyController({
    maxConcurrency: 4,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
  });
  const planDet = buildPortfolioExecutionPlan(entries.slice(1), {
    maxConcurrency: 4,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
  });
  await executeDagWithAdaptiveConcurrency({
    executionPlan: planDet,
    itemsByRepoUrl: new Map(entries.slice(1).map((e) => [e.repoUrl, e])),
    controller: aimdCtrl,
    workerFn: async ({ job }) => {
      if (job.appName === 'app-compile-fail') {
        return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_FAILED', buildDetail: 'COMPILATION ERROR: symbol not found', cves: [] };
      }
      if (job.appName === 'app-quarantine') {
        return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_BLOCKED_QUARANTINE', buildDetail: '403 Forbidden: quarantined by Nexus Firewall', cves: [] };
      }
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });
  const aimdSummary = aimdCtrl.getSummary();
  assert.equal(aimdSummary.throttleDownCount, 0, 'Deterministic BUILD_FAILED / 403 Quarantine must NEVER collapse org concurrency');
  assert.equal(aimdSummary.finalConcurrency, 4);
  assert.ok(aimdSummary.deterministicFailuresIgnored >= 2);
  assert.equal(classifyFailureKind({ buildStatus: 'BUILD_FAILED', buildDetail: 'COMPILATION ERROR' }).category, 'APP_DETERMINISTIC');
  assert.equal(classifyFailureKind({ buildStatus: 'TIMED_OUT_RETRYABLE' }).category, 'INFRA_PRESSURE');

  // Part B: Verify per-app timeout watchdog + in-run deferred tail re-queue auto-recovers inside the SAME run!
  const retryCtrl = new AdaptiveConcurrencyController({
    maxConcurrency: 4,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
  });
  const planRetry = buildPortfolioExecutionPlan(
    [entries[0], entries[3]],
    { maxConcurrency: 4, systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 }) }
  );
  const attemptsSeen = new Map();
  const dagRes = await executeDagWithAdaptiveConcurrency({
    executionPlan: planRetry,
    itemsByRepoUrl: new Map([entries[0], entries[3]].map((e) => [e.repoUrl, e])),
    controller: retryCtrl,
    appTimeoutMs: 70,
    maxAppRetries: 2,
    retryBackoffMs: 25,
    workerFn: async ({ job, attempt }) => {
      attemptsSeen.set(job.appName, (attemptsSeen.get(job.appName) || 0) + 1);
      if (job.appName === 'app-timeout' && attempt === 1) {
        // Hang past 70ms deadline on attempt 1
        await new Promise((r) => setTimeout(r, 400));
      }
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });
  assert.equal(dagRes.appTimeouts, 1, 'Watchdog must catch attempt 1 hang');
  assert.equal(dagRes.deferredRetriesAttempted, 1, 'Timed-out app must enter deferred tail re-queue');
  assert.equal(dagRes.deferredRetriesRecovered, 1, 'Deferred retry must recover cleanly inside the same run');
  assert.equal(attemptsSeen.get('app-timeout'), 2);
  assert.equal(dagRes.results.every((r) => r.status === 'COMPLETED' && r.buildStatus === 'BUILD_PASSED'), true);
});

test('res-5: Crash-safe daily-run --resume skips SQLite-persisted completed apps and retries only incomplete/timed-out apps', async () => {
  const tmp = mkTmp('foss-res-resume-');
  const dataDir = path.join(tmp, 'ledger');
  const app1 = path.join(tmp, 'app-1');
  const app2 = path.join(tmp, 'app-2');
  const app3 = path.join(tmp, 'app-3');
  writeMinimalJavaRepo(app1);
  writeMinimalJavaRepo(app2);
  writeMinimalJavaRepo(app3);

  const snapshotDate = '2026-12-17';
  // Seed SQLite WAL as if a prior CI runner finished app-1 cleanly, timed out on app-2, and crashed before app-3!
  const seedLedger = openCyberLedger(dataDir);
  try {
    seedLedger.upsertAppResult({
      runId: 'crashed-run-1',
      snapshotDate,
      taskType: 'foss-remediation',
      app: {
        applicationId: 'app-1',
        appName: 'app-1',
        gitRepoUrl: 'https://git.bank.internal/app-1.git',
        ecosystem: 'java-maven',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        findings: []
      }
    });
    seedLedger.upsertAppResult({
      runId: 'crashed-run-1',
      snapshotDate,
      taskType: 'foss-remediation',
      app: {
        applicationId: 'app-2',
        appName: 'app-2',
        gitRepoUrl: 'https://git.bank.internal/app-2.git',
        ecosystem: 'java-maven',
        buildStatus: 'TIMED_OUT_RETRYABLE',
        buildVerified: false,
        findings: []
      }
    });
  } finally {
    seedLedger.close();
  }

  const executedApps = [];
  const resumed = await runDailyCyberOrgScan({
    apps: [
      { git_repo_url: 'https://git.bank.internal/app-1.git', application_id: 'app-1' },
      { git_repo_url: 'https://git.bank.internal/app-2.git', application_id: 'app-2' },
      { git_repo_url: 'https://git.bank.internal/app-3.git', application_id: 'app-3' }
    ],
    repoMap: {
      'https://git.bank.internal/app-1.git': app1,
      'https://git.bank.internal/app-2.git': app2,
      'https://git.bank.internal/app-3.git': app3
    },
    dataDir,
    workRoot: path.join(tmp, 'work'),
    snapshotDate,
    resume: true,
    offline: true,
    iqEvalMap: {
      'app-1': { components: [] },
      'app-2': { components: [] },
      'app-3': { components: [] }
    },
    baselineProbe: async ({ appName }) => {
      executedApps.push(appName);
      return { passed: true, exitCode: 0, output: 'ok' };
    },
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' })
  });

  assert.equal(resumed.resumedSkippedCount, 1);
  assert.deepEqual(resumed.resumedSkippedAppIds, ['app-1']);
  assert.ok(!executedApps.includes('app-1'), 'Already-persisted completed app-1 must NOT be re-executed on --resume');
  assert.ok(executedApps.includes('app-2'), 'TIMED_OUT_RETRYABLE app-2 MUST be re-executed on --resume');
  assert.ok(executedApps.includes('app-3'), 'Unstarted app-3 MUST be executed on --resume');
  assert.equal(resumed.summary.totalApps, 3, 'Finalized SQLite snapshot must merge all 3 apps cleanly');
  assert.equal(resumed.summary.buildVerifiedApps, 3);
});

test('res-6: 5-Lane Pipelined Scheduler overlaps App #2 CPU build with App #1 Post-Remediation Sonatype IQ Scan even at build concurrency=1', async () => {
  const tmp = mkTmp('foss-res-5lane-');
  const dataDir = path.join(tmp, 'ledger');
  const app1 = path.join(tmp, 'svc-alpha');
  const app2 = path.join(tmp, 'svc-beta');
  const app3 = path.join(tmp, 'svc-gamma');
  writeMinimalJavaRepo(app1, '1.9');
  writeMinimalJavaRepo(app2, '1.9');
  writeMinimalJavaRepo(app3, '1.9');

  const timestamps = {};
  const tStart = Date.now();

  const res = await runDailyCyberOrgScan({
    apps: [
      { git_repo_url: 'https://git.bank.internal/svc-alpha.git', application_id: 'svc-alpha' },
      { git_repo_url: 'https://git.bank.internal/svc-beta.git', application_id: 'svc-beta' },
      { git_repo_url: 'https://git.bank.internal/svc-gamma.git', application_id: 'svc-gamma' }
    ],
    repoMap: {
      'https://git.bank.internal/svc-alpha.git': app1,
      'https://git.bank.internal/svc-beta.git': app2,
      'https://git.bank.internal/svc-gamma.git': app3
    },
    dataDir,
    workRoot: path.join(tmp, 'work'),
    concurrency: 1, // STRICT single heavy CPU build slot!
    postScanConcurrency: 4, // Decoupled Lane 4 post-remediation scan pool!
    postScanIq: true,
    iqBaseUrl: 'https://iq.hkbank.internal',
    snapshotDate: '2026-12-17',
    offline: false,
    pruneWorkspaces: true,
    iqScanExecutor: async ({ applicationId, mode }) => {
      if (mode === 'post-remediation') {
        timestamps[`${applicationId}:postIqStart`] = Date.now();
        await new Promise((r) => setTimeout(r, 180));
        timestamps[`${applicationId}:postIqEnd`] = Date.now();
        // Post-remediation IQ evaluation confirms CVE-2022-42889 is now cleared!
        return { reportId: `post-${applicationId}`, discoverySource: 'SONATYPE_IQ_POST_REMEDIATION_SCAN', components: [] };
      }
      return {
        reportId: `disc-${applicationId}`,
        components: [
          {
            packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
            securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8 }] },
            remediation: {
              versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.12.0' } } } } }]
            }
          }
        ]
      };
    },
    baselineProbe: async ({ appName }) => {
      timestamps[`${appName}:buildStart`] = Date.now();
      await new Promise((r) => setTimeout(r, 50));
      return { passed: true, exitCode: 0, output: 'baseline ok' };
    },
    postBuildProbe: async ({ appName }) => {
      await new Promise((r) => setTimeout(r, 80));
      timestamps[`${appName}:buildEnd`] = Date.now();
      return { passed: true, exitCode: 0, output: 'post-build ok' };
    }
  });

  const totalWallMs = Date.now() - tStart;
  assert.equal(res.pipelineTelemetry.pipelineMode, 'FIVE_LANE_PIPELINED_DAG');
  assert.ok(res.pipelineTelemetry.postScanOverlaps >= 1, `Expected Lane 4 post-remediation scans to overlap with Lane 3 builds (got ${res.pipelineTelemetry.postScanOverlaps})`);
  assert.ok(res.pipelineTelemetry.speculativePrefetchedCount >= 1, 'Expected Lane 1 lookahead speculative pre-acquisition in daily-run');

  // Prove App #2's CPU build started BEFORE App #1's Post-Remediation IQ Scan finished!
  const firstApp = res.apps[0].applicationId;
  const secondApp = res.apps[1].applicationId;
  assert.ok(
    timestamps[`${secondApp}:buildStart`] < timestamps[`${firstApp}:postIqEnd`],
    `Lane 3 must release build slot before Lane 4 post-remediation scan completes! (${secondApp}:buildStart=${timestamps[`${secondApp}:buildStart`]} vs ${firstApp}:postIqEnd=${timestamps[`${firstApp}:postIqEnd`]})`
  );

  // Verify live Post-Remediation Sonatype IQ Re-Scan proved CVE-2022-42889 cleared on all 3 apps!
  for (const app of res.apps) {
    assert.equal(app.postRemediationScan?.executed, true);
    assert.equal(app.postRemediationScan?.source, 'SONATYPE_IQ_POST_REMEDIATION_SCAN');
    assert.ok(app.postRemediationScan?.verifiedClearedCveIds.includes('CVE-2022-42889'));
    // Also verify async background cleanup pool cleanly removed temp workspaces before return
    assert.equal(fs.existsSync(app.repoDir), false, 'Async background cleanup pool must drain cleanly before returning');
  }
  assert.ok(totalWallMs < 12000, `Pipelined 3-app run should complete rapidly without serial stall (got ${totalWallMs}ms)`);
});

test('res-7: Intra-app Stage A overlaps baseline build with IQ/Advisory/Nexus network triage and sortReady honors graphPriorityScore', async () => {
  const tmp = mkTmp('foss-res-intra-');
  const appDir = path.join(tmp, 'overlap-app');
  writeMinimalJavaRepo(appDir, '1.9');

  const slowNetworkFetch = async (url) => {
    await new Promise((r) => setTimeout(r, 140));
    if (url.includes('nexus.hkbank.internal')) {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, text: async () => JSON.stringify({ items: [{ version: '1.12.0' }] }) };
    }
    return { ok: false, status: 404, headers: { get: () => null }, text: async () => '{}' };
  };

  const res = await defaultAppWorker({
    repoUrl: 'https://git.bank.internal/overlap-app.git',
    appName: 'overlap-app',
    repoDir: appDir,
    branch: 'foss-remediate/test',
    rows: [{ repoUrl: 'https://git.bank.internal/overlap-app.git', cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', severity: 'CRITICAL' }],
    nexusUrl: 'https://nexus.hkbank.internal',
    nexusFetchImpl: slowNetworkFetch,
    offline: false,
    baselineProbe: async () => {
      await new Promise((r) => setTimeout(r, 140));
      return { passed: true, exitCode: 0, output: 'baseline ok' };
    },
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'post-build ok' })
  });

  // Serial baseline (140ms) + network Nexus (140ms) = >= 280ms; overlapped Promise.all must be well under 250ms!
  assert.ok(
    res.parallelTelemetry.stageAWallMs < res.parallelTelemetry.baselineDurationMs + res.parallelTelemetry.intelDurationMs - 60,
    `Stage A must overlap baselineProbe (${res.parallelTelemetry.baselineDurationMs}ms) and intel/Nexus triage (${res.parallelTelemetry.intelDurationMs}ms); wall=${res.parallelTelemetry.stageAWallMs}ms`
  );

  // Verify dynamic sortReady() honors graphPriorityScore (Tier-1 HKMA OR-2 runs before low-priority app!)
  const entries = [
    { repoUrl: 'https://git/app-low', appName: 'app-low' },
    { repoUrl: 'https://git/app-tier1-toxic', appName: 'app-tier1-toxic' },
    { repoUrl: 'https://git/app-mid', appName: 'app-mid' }
  ];
  const plan = buildPortfolioExecutionPlan(entries, {
    maxConcurrency: 1,
    graphSeed: {
      persistedEdges: [],
      priorityByApp: {
        'https://git/app-low': { score: 10 },
        'https://git/app-tier1-toxic': { score: 250 },
        'https://git/app-mid': { score: 80 }
      }
    },
    systemProbe: () => ({ cpuCount: 4, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
  });
  const startOrder = [];
  await executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl: new Map(entries.map((e) => [e.repoUrl, e])),
    controller: new AdaptiveConcurrencyController({
      maxConcurrency: 1,
      systemProbe: () => ({ cpuCount: 4, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
    }),
    workerFn: async ({ job }) => {
      startOrder.push(job.appName);
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });
  assert.deepEqual(startOrder, ['app-tier1-toxic', 'app-mid', 'app-low'], 'Scheduler must execute highest graphPriorityScore first');
});
