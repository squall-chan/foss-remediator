import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { prefetchIntelBundle } from '../lib/intel-prefetch.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  computeAdaptiveConcurrencyFromHeadroom,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { createBackgroundPool, mapWithConcurrency } from '../lib/resilience.mjs';
import { loadSdlcContext } from '../lib/sdlc-context.mjs';
import { enrichCsvRowsWithSonatypeIq } from '../lib/sonatype-iq.mjs';
import { createIqDiscoveryCoordinator } from '../lib/sonatype-iq-scanner.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('ep-1: Eager headroom defaults (10% reserve, ceiling 64, mixed-polyglot slot packing, instant RAM recovery, fast AIMD)', () => {
  // 1. 64-core / 128 GB CI runner eagerly scales past old 32 cap up to 58 non-JVM builds / 64 static workers
  const bigRunnerStatic = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: false,
    hasJvmRepos: false,
    requestedConcurrency: 'auto',
    systemProbe: () => ({ cpuCount: 64, totalMemMb: 131072, freeMemMb: 98304, loadAvg1m: 2.0 })
  });
  assert.equal(bigRunnerStatic.hardCeiling, 64);
  assert.equal(bigRunnerStatic.reserveRatio, 0.1);
  assert.equal(bigRunnerStatic.computedConcurrency, 64);

  const bigRunnerBuild = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: true,
    hasJvmRepos: false,
    requestedConcurrency: 'auto',
    systemProbe: () => ({ cpuCount: 64, totalMemMb: 131072, freeMemMb: 98304, loadAvg1m: 2.0 })
  });
  assert.equal(bigRunnerBuild.computedConcurrency, 58, '64-core host with 10% reserve should launch 58 concurrent builds');

  // 2. Mixed polyglot portfolio (JVM + JS/Python) does NOT penalize JS/Python slot ceiling by 1536 MB JVM worst-case
  const mixedHost = () => ({ cpuCount: 16, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 });
  const pureJvm = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: true,
    hasJvmRepos: true,
    hasLightweightRepos: false,
    requestedConcurrency: 'auto',
    systemProbe: mixedHost
  });
  const mixedPolyglot = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: true,
    hasJvmRepos: true,
    hasLightweightRepos: true,
    requestedConcurrency: 'auto',
    systemProbe: mixedHost
  });
  assert.equal(pureJvm.computedConcurrency, 6, 'Pure JVM on 12 GB free should stay OOM-safe at 6 slots');
  assert.equal(mixedPolyglot.mixedPolyglotSlotPacking, true);
  assert.equal(mixedPolyglot.computedConcurrency, 13, 'Mixed polyglot should open 13 slots while live RAM bin-packer guards JVM footprint');

  // 3. Transient RAM dip immediately restores via HEADROOM_RECOVERED when RAM frees up
  let freeMemMb = 32768;
  const ctrl = new AdaptiveConcurrencyController({
    maxConcurrency: 'auto',
    verifyBuild: true,
    hasJvmRepos: true,
    systemProbe: () => ({ cpuCount: 16, totalMemMb: 32768, freeMemMb, loadAvg1m: 0 })
  });
  assert.equal(ctrl.currentLimit, 15, 'Controller must start immediately at 100% of headroom (no slow-start)');
  freeMemMb = 5000;
  ctrl.refreshFromHeadroom();
  assert.equal(ctrl.currentLimit, 1, 'Low RAM must throttle immediately to prevent OOM');
  freeMemMb = 32768;
  ctrl.refreshFromHeadroom();
  assert.equal(ctrl.currentLimit, 15, 'Cleared transient RAM pressure must restore concurrency immediately');
  assert.ok(ctrl.events.some((e) => e.type === 'HEADROOM_RECOVERED'));

  // 4. Fast AIMD recovery after infra 429 halve recovers a 32-slot host in <= 8 completions instead of 16
  const aimd = new AdaptiveConcurrencyController({
    maxConcurrency: 32,
    verifyBuild: false,
    systemProbe: () => ({ cpuCount: 32, totalMemMb: 65536, freeMemMb: 56000, loadAvg1m: 0 })
  });
  assert.equal(aimd.currentLimit, 32);
  aimd.recordFailureOrThrottle({ appName: 'app-1', reason: 'Nexus 429', failureCategory: 'INFRA_PRESSURE' });
  assert.equal(aimd.currentLimit, 16);
  let completions = 0;
  while (aimd.currentLimit < 32 && completions < 20) {
    completions += 1;
    aimd.recordSuccess({ appName: `app-${completions}`, durationMs: 50 });
  }
  assert.equal(aimd.currentLimit, 32);
  assert.ok(completions <= 8, `Expected fast AIMD recovery in <= 8 completions, took ${completions}`);
});

test('ep-2: Five-lane DAG, IQ semaphore, background cleanup pool, and mapWithConcurrency expose eager defaults while live RAM bin-packing prevents OOM', async () => {
  // Default limits check
  assert.equal(createIqDiscoveryCoordinator().getStats().limit, 12);
  assert.equal(createBackgroundPool().getStats().limit, 8);

  // Verify default mapWithConcurrency reaches >= 12 concurrent in-flight tasks without passing explicit concurrency
  let mapActive = 0;
  let mapPeak = 0;
  await mapWithConcurrency(Array.from({ length: 16 }, (_, i) => i), undefined, async (x) => {
    mapActive += 1;
    mapPeak = Math.max(mapPeak, mapActive);
    await new Promise((r) => setTimeout(r, 25));
    mapActive -= 1;
    return x;
  });
  assert.equal(mapPeak, 16, 'mapWithConcurrency should default to 16-way parallel I/O');

  // Mixed polyglot portfolio on 16-core / 12 GB free (~10,362 MB available for workers):
  // 1 Java (1536 MB) + 10 Node repos (768 MB each = 7680 MB) -> total 9216 MB <= 10362 MB -> ALL 11 run in parallel!
  const root = makeTmpDir('foss-mixed-binpack-');
  const repoMap = {};
  const entries = [];
  const javaDir = path.join(root, 'java-svc');
  fs.mkdirSync(javaDir, { recursive: true });
  fs.writeFileSync(path.join(javaDir, 'pom.xml'), '<project><groupId>com.bank</groupId><artifactId>java-svc</artifactId><version>1.0.0</version></project>', 'utf8');
  repoMap['https://git/java-svc'] = javaDir;
  entries.push({ repoUrl: 'https://git/java-svc', appName: 'java-svc' });

  for (let i = 1; i <= 10; i++) {
    const dir = path.join(root, `node-svc-${i}`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: `node-svc-${i}`, version: '1.0.0' }), 'utf8');
    repoMap[`https://git/node-svc-${i}`] = dir;
    entries.push({ repoUrl: `https://git/node-svc-${i}`, appName: `node-svc-${i}` });
  }

  const probe = () => ({ cpuCount: 16, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 });
  const plan = buildPortfolioExecutionPlan(entries, { repoMap, verifyBuild: true, systemProbe: probe });
  assert.equal(plan.maxConcurrency, 13);

  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 'auto',
    verifyBuild: true,
    hasJvmRepos: true,
    hasLightweightRepos: true,
    systemProbe: probe
  });
  let liveActive = 0;
  let peakActive = 0;
  let liveMemMb = 0;
  let peakMemMb = 0;

  const dagRes = await executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl: new Map(entries.map((e) => [e.repoUrl, e])),
    controller,
    verifyBuild: true,
    speculativeAcquireFn: async ({ job }) => ({ repoDir: repoMap[job.repoUrl] }),
    workerFn: async ({ job, planNode }) => {
      liveActive += 1;
      peakActive = Math.max(peakActive, liveActive);
      liveMemMb += planNode.estimatedMemoryMb;
      peakMemMb = Math.max(peakMemMb, liveMemMb);
      await new Promise((r) => setTimeout(r, 40));
      liveMemMb -= planNode.estimatedMemoryMb;
      liveActive -= 1;
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });

  assert.equal(peakActive, 11, 'Mixed portfolio must launch 1 JVM + 10 Node repos simultaneously instead of stopping at old JVM cap of 6');
  assert.ok(peakMemMb <= plan.headroom.availableForWorkersMb, 'Live heterogeneous RAM bin-packing must never exceed availableForWorkersMb');
  assert.equal(dagRes.speculativeIoLimit, 26, 'Lane 1 speculative I/O limit must eagerly scale to min(32, maxConcurrency * 2)');
  assert.equal(dagRes.postScanLimit, 26, 'Lane 4 post-scan limit must eagerly scale to min(32, maxConcurrency * 2)');
  assert.equal(dagRes.cleanupPoolStats.limit, 8, 'Lane 5 async cleanup pool must default to 8');
});

test('ep-3: prefetchIntelBundle, enrichCsvRowsWithSonatypeIq, and loadSdlcContext execute independent network I/O concurrently', async () => {
  const tmp = makeTmpDir('foss-eager-io-');

  // 1. enrichCsvRowsWithSonatypeIq fetches multiple IQ reports concurrently
  let iqInFlight = 0;
  let iqPeak = 0;
  const mockIqFetch = async () => {
    iqInFlight += 1;
    iqPeak = Math.max(iqPeak, iqInFlight);
    await new Promise((r) => setTimeout(r, 40));
    iqInFlight -= 1;
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ components: [] })
    };
  };
  await enrichCsvRowsWithSonatypeIq(
    [
      { repoUrl: 'https://git/a', cveId: 'CVE-2026-0001', sonatypeIqReport: 'https://iq.corp.internal/api/v2/applications/a/reports/r1/raw' },
      { repoUrl: 'https://git/b', cveId: 'CVE-2026-0002', sonatypeIqReport: 'https://iq.corp.internal/api/v2/applications/b/reports/r2/raw' },
      { repoUrl: 'https://git/c', cveId: 'CVE-2026-0003', sonatypeIqReport: 'https://iq.corp.internal/api/v2/applications/c/reports/r3/raw' }
    ],
    { fetchImpl: mockIqFetch }
  );
  assert.ok(iqPeak >= 3, `Expected enrichCsvRowsWithSonatypeIq to fetch 3 reports concurrently, peak=${iqPeak}`);

  // 2. loadSdlcContext fetches multiple Confluence pages concurrently
  const repoDir = path.join(tmp, 'repo-sdlc');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'Agent.md'),
    [
      '# SDLC Guidelines',
      '- https://confluence.corp.internal/wiki/spaces/SEC/pages/101',
      '- https://confluence.corp.internal/wiki/spaces/SEC/pages/102',
      '- https://confluence.corp.internal/wiki/spaces/SEC/pages/103'
    ].join('\n'),
    'utf8'
  );
  let confInFlight = 0;
  let confPeak = 0;
  const mockConfFetch = async (url) => {
    confInFlight += 1;
    confPeak = Math.max(confPeak, confInFlight);
    await new Promise((r) => setTimeout(r, 40));
    confInFlight -= 1;
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ title: `Page ${url}`, body: { storage: { value: '<p>PR requires Jira ticket</p>' } } })
    };
  };
  const sdlc = await loadSdlcContext(repoDir, { fetchConfluence: true, fetchImpl: mockConfFetch, persist: false });
  assert.equal(sdlc.confluencePages.length, 3);
  assert.ok(confPeak >= 3, `Expected loadSdlcContext to fetch 3 Confluence pages concurrently, peak=${confPeak}`);

  // 3. prefetchIntelBundle overlaps IQ + Advisory + Nexus concurrently via Promise.all
  const csvPath = path.join(tmp, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,sonatype_iq_report',
      'https://git/a,CVE-2026-1001,org.apache.commons:commons-text,1.9,https://iq.corp.internal/api/v2/applications/a/reports/r1/raw',
      'https://git/b,CVE-2026-1002,com.fasterxml.jackson.core:jackson-databind,2.13.5,https://iq.corp.internal/api/v2/applications/b/reports/r2/raw'
    ].join('\n') + '\n',
    'utf8'
  );
  let combinedActive = 0;
  let combinedPeak = 0;
  const timedFetch = (payload) => async () => {
    combinedActive += 1;
    combinedPeak = Math.max(combinedPeak, combinedActive);
    await new Promise((r) => setTimeout(r, 45));
    combinedActive -= 1;
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify(payload)
    };
  };
  const manifest = await prefetchIntelBundle({
    csvPath,
    outDir: path.join(tmp, 'intel'),
    nexusUrl: 'https://nexus.corp.internal',
    iqFetchImpl: timedFetch({ components: [] }),
    advisoryFetchImpl: timedFetch({ id: 'CVE-2026-1001', affected: [] }),
    nexusFetchImpl: timedFetch({ items: [{ version: '1.12.0' }] })
  });
  assert.equal(manifest.counts.iqReportsCached, 2);
  assert.equal(manifest.counts.nexusPackagesCached, 2);
  assert.ok(combinedPeak >= 4, `Expected prefetchIntelBundle to overlap IQ + Advisories + Nexus concurrently, peak=${combinedPeak}`);
});
