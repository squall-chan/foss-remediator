import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  buildCodeGraphSqliteAsync,
  queryMethodParamContext,
  shutdownCodeGraphWorkerPool,
  withCodeGraphReadOnly
} from '../lib/code-graph-sqlite.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { buildRepoMapAsync, createRepoScanContext } from '../lib/repo-map.mjs';
import { reachability as javaReachability } from '../../adapters/java-maven/adapter.mjs';
import { reachability as nodeReachability } from '../../adapters/node-npm/adapter.mjs';
import { reachability as pyReachability } from '../../adapters/python-pip/adapter.mjs';
import { loadCatalogData, lookupEolInfo } from '../lib/sca-normalizer.mjs';
import {
  queryNexusAvailableVersions,
  recordOriginOutcome,
  resetMultiNexusOriginHealth,
  verifyVersionAcrossAllInternalNexus
} from '../lib/nexus-registry.mjs';
import { discoverUpgradedParentCandidate } from '../lib/maven-bom-resolver.mjs';
import { buildMavenAcceleration } from '../lib/build-accelerator.mjs';
import { BoundedLruMap } from '../lib/perf-cache.mjs';
import {
  evictStateCache,
  initSession,
  loadState,
  PHASES,
  registerCve,
  transitionPhase,
  withStateTransaction
} from '../lib/state-machine.mjs';
import { slimAppResultForPortfolio } from '../lib/portfolio-scheduler.mjs';
import { inspectXlsxZipEntries, writeXlsxWorkbookAsync } from '../lib/excel-exporter.mjs';
import { measureBlastRadiusAsync } from '../lib/blast-radius.mjs';
import { compressRepoBundleExtremeAsync } from '../lib/tiered-pr-packager.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function copyFixture(srcRel, destDir) {
  fs.cpSync(path.join(ROOT, srcRel), destDir, {
    recursive: true,
    filter: (src) => !src.includes('.foss-remediator') && !src.includes('node_modules') && !src.includes(`${path.sep}target`)
  });
}

test('v13-1 (P0-1): withCodeGraphReadOnly + ensureBuilt:false reuses one RO handle across multiple CVEs without rebuilding', async () => {
  const tmp = mkTmp('foss-v13-cg-ro-');
  const repoDir = path.join(tmp, 'java-app');
  copyFixture('examples/java-springboot-remittance', repoDir);

  try {
    const built = await buildCodeGraphSqliteAsync(repoDir, { ecosystem: 'java-maven' });
    assert.equal(built.executedInWorker, true);
    const mtimeBefore = fs.statSync(built.dbPath).mtimeMs;

    const results = withCodeGraphReadOnly(
      repoDir,
      (cgDb) => [
        queryMethodParamContext(repoDir, {
          packageKey: 'org.yaml:snakeyaml',
          cveId: 'CVE-2022-1471',
          ecosystem: 'java-maven',
          ensureBuilt: false,
          db: cgDb
        }),
        queryMethodParamContext(repoDir, {
          packageKey: 'org.apache.commons:commons-text',
          cveId: 'CVE-2022-42889',
          ecosystem: 'java-maven',
          ensureBuilt: false,
          db: cgDb
        })
      ],
      { ecosystem: 'java-maven', ensureBuilt: false }
    );

    assert.equal(results.length, 2);
    assert.ok(results[0].totalMatchedCallSites >= 1, 'Expected snakeyaml call sites from shared RO handle');
    assert.equal(fs.statSync(built.dbPath).mtimeMs, mtimeBefore, 'RO query must NOT touch or rebuild code-graph.sqlite');
  } finally {
    await shutdownCodeGraphWorkerPool();
  }
});

test('v13-2 (P0-2): WITHOUT ROWID FTS5 key tables perform O(log N) deduplicating deletes + ledger.withTransaction supports atomic batching', () => {
  const tmp = mkTmp('foss-v13-sqlite-');
  const ledger = openCyberLedger(tmp);
  try {
    // Verify WITHOUT ROWID key tables exist
    const tables = ledger.db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('analysis_fts_keys', 'memory_strategies_fts_keys')")
      .all()
      .map((r) => r.name);
    assert.equal(tables.length, 2, 'Expected both analysis_fts_keys and memory_strategies_fts_keys tables');

    // Run batched analysis writes inside a single withTransaction (with nested savepoint!)
    ledger.withTransaction(() => {
      const run1 = ledger.recordAnalysisRun({
        applicationId: 'app-fts-perf',
        snapshotDate: '2026-12-25',
        ecosystem: 'java-maven',
        status: 'COMPLETED'
      });
      // Re-index same call site 3x -> must deduplicate via O(log N) rowid delete, leaving exactly 1 FTS5 row!
      for (let i = 0; i < 3; i++) {
        ledger.recordAnalysisCallSites({
          analysisId: run1.analysisId,
          applicationId: 'app-fts-perf',
          cveId: 'CVE-2022-1471',
          packageKey: 'org.yaml:snakeyaml',
          callSiteGraph: [
            {
              file: 'src/main/java/PolicyLoader.java',
              line: 25,
              enclosingMethod: { fqcn: 'com.bank.PolicyLoader.loadPolicy' },
              invocation: { libraryClass: 'Yaml', libraryMethod: 'load', args: ['raw'], optionKeys: [] }
            }
          ]
        });
      }
      ledger.withTransaction(() => {
        ledger.recordImpactBlueprint({
          analysisId: run1.analysisId,
          applicationId: 'app-fts-perf',
          cveId: 'CVE-2022-1471',
          blueprint: { track: 'MAJOR_UPGRADE_DEEP_DIVE', structuralBlastScore: 18, blastRiskTier: 'HIGH' }
        });
      });
    });

    const ftsCount = ledger.db
      .prepare("SELECT COUNT(*) AS c FROM analysis_fts WHERE entity_type = 'call_site' AND application_id = 'app-fts-perf' AND cve_id = 'CVE-2022-1471'")
      .get().c;
    assert.equal(ftsCount, 1, `Expected deduplicated FTS5 row count=1 (got ${ftsCount})`);

    // Verify EXPLAIN QUERY PLAN uses PRIMARY KEY on analysis_fts_keys (no full table scan!)
    const plan = ledger.db
      .prepare(
        'EXPLAIN QUERY PLAN SELECT fts_rowid FROM analysis_fts_keys WHERE entity_type = ? AND application_id = ? AND cve_id = ? AND package_key = ? AND library_method = ?'
      )
      .all('reachability_dossier', 'app-fts-perf', 'CVE-2022-1471', 'org.yaml:snakeyaml', '');
    assert.ok(
      plan.some((p) => /SEARCH analysis_fts_keys USING PRIMARY KEY/i.test(String(p.detail || ''))),
      `Expected O(log N) PRIMARY KEY lookup on analysis_fts_keys (got ${JSON.stringify(plan)})`
    );
  } finally {
    ledger.close();
  }
});

test('v13-3 (P0-3): Shared scanContext in Java/Node/Python adapters + O(1) stem index + memoized loadCatalogData eliminate duplicate disk reads', async () => {
  const tmp = mkTmp('foss-v13-scanctx-');
  const javaDir = path.join(tmp, 'java');
  const nodeDir = path.join(tmp, 'node');
  const pyDir = path.join(tmp, 'py');
  copyFixture('examples/java-springboot-remittance', javaDir);
  copyFixture('examples/react-remittance-portal', nodeDir);
  copyFixture('examples/python-flask-remittance', pyDir);

  // Java adapter reusing scanContext across 3 CVEs should hit cache with 0 extra disk reads after warm map
  const javaMap = await buildRepoMapAsync(javaDir, { ecosystem: 'java-maven' });
  const javaCtx = createRepoScanContext(javaDir, javaMap);
  const r1 = await javaReachability(javaDir, { packageKey: 'org.yaml:snakeyaml', importPrefixes: ['org.yaml.snakeyaml'], vulnerableSymbols: ['Yaml'] }, { scanContext: javaCtx });
  const r2 = await javaReachability(javaDir, { packageKey: 'org.apache.commons:commons-text', importPrefixes: ['org.apache.commons.text'], vulnerableSymbols: ['StringSubstitutor'] }, { scanContext: javaCtx });
  assert.equal(r1.status, 'REACHABLE');
  assert.equal(r2.status, 'REACHABLE');
  assert.ok(javaCtx.stats.cacheHits > 0, 'Java adapter must reuse scanContext cache across CVEs');
  assert.ok(javaCtx.getStemToImporters() instanceof Map, 'Expected O(1) stem-to-importers Map');
  javaCtx.clear();

  // Node & Python adapters reusing scanContext cleanly
  const nodeMap = await buildRepoMapAsync(nodeDir, { ecosystem: 'node-npm' });
  const nodeCtx = createRepoScanContext(nodeDir, nodeMap);
  const nr = await nodeReachability(nodeDir, { packageKey: 'axios', importPrefixes: ['axios'] }, { scanContext: nodeCtx });
  assert.ok(nr.packageReferenceCount >= 1);
  assert.ok(nodeCtx.stats.cacheHits > 0);
  nodeCtx.clear();

  const pyMap = await buildRepoMapAsync(pyDir, { ecosystem: 'python-pip' });
  const pyCtx = createRepoScanContext(pyDir, pyMap);
  const pr = await pyReachability(pyDir, { packageKey: 'requests', importPrefixes: ['requests'] }, { scanContext: pyCtx });
  assert.ok(pr.packageReferenceCount >= 1);
  assert.ok(pyCtx.stats.cacheHits > 0);
  pyCtx.clear();

  // Catalog overlay memoization + O(1) lowercase EOL lookup
  const ovDir = path.join(tmp, 'catalog-ov');
  fs.mkdirSync(ovDir, { recursive: true });
  fs.writeFileSync(
    path.join(ovDir, 'eol-lifecycle.json'),
    JSON.stringify({ packages: { 'com.acme:Custom-Lib': { lines: { '2': { eolDate: '2029-12-31' } } } } }),
    'utf8'
  );
  const cat1 = loadCatalogData(ovDir);
  const cat2 = loadCatalogData(ovDir);
  assert.equal(cat1, cat2, 'loadCatalogData(overlayDir) must return memoized reference when overlay mtime is unchanged');
  const eol = lookupEolInfo('com.acme:custom-lib', '2.1.0', cat1.eolLifecycle);
  assert.equal(eol?.eolDate, '2029-12-31');
});

test('v13-4 (P0-4): Canonical Nexus cache key survives EWMA latency swaps, verifyVersionAcrossAllInternalNexus short-circuits, and parentDiscoveryCache deduplicates fleet lookups', async () => {
  resetMultiNexusOriginHealth();
  const sharedNexusCache = new BoundedLruMap(200);
  const mirrorA = 'https://nexus-east.bank.internal/repository/maven-public';
  const mirrorB = 'https://nexus-west.bank.internal/repository/maven-public';
  let httpCalls = 0;

  const mockFetch = async () => {
    httpCalls += 1;
    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          items: [{ version: '1.12.0' }, { version: '1.13.0' }]
        })
    };
  };

  // Query 1: mirrorA faster than mirrorB
  recordOriginOutcome(mirrorA, { ok: true, latencyMs: 20 });
  recordOriginOutcome(mirrorB, { ok: true, latencyMs: 200 });
  const q1 = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    nexusUrls: [mirrorA, mirrorB],
    fetchImpl: mockFetch,
    cache: sharedNexusCache
  });
  const callsAfterQ1 = httpCalls;
  assert.ok(callsAfterQ1 >= 1);

  // Flip EWMA latency so mirrorB is now faster than mirrorA!
  recordOriginOutcome(mirrorA, { ok: true, latencyMs: 900 });
  recordOriginOutcome(mirrorB, { ok: true, latencyMs: 10 });
  const q2 = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    nexusUrls: [mirrorA, mirrorB],
    fetchImpl: mockFetch,
    cache: sharedNexusCache
  });
  assert.equal(httpCalls, callsAfterQ1, 'EWMA mirror order swap MUST NOT invalidate sharedNexusCache!');
  assert.deepEqual(q2.availableVersions, q1.availableVersions);

  // Fast-path short-circuit when already verified across all internal registries
  let probeCalls = 0;
  const verifyRes = await verifyVersionAcrossAllInternalNexus({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    version: '1.12.0',
    nexusUrls: [mirrorA, mirrorB],
    nexusInfo: { ...q1, allInternalRegistriesVerified: true },
    fetchImpl: async () => {
      probeCalls += 1;
      return { ok: true, status: 200, text: async () => '{}' };
    }
  });
  assert.equal(verifyRes.foundInInternal, true);
  assert.equal(verifyRes.directProbeExecuted, false);
  assert.equal(probeCalls, 0, 'Must short-circuit redundant live double-check when allInternalRegistriesVerified is true');

  // Fleet parentDiscoveryCache deduplicates concurrent parent lookups across sibling Java repos!
  const parentCache = new BoundedLruMap(100);
  let parentNexusCalls = 0;
  const parentFetch = async (url) => {
    parentNexusCalls += 1;
    if (String(url).endsWith('.pom')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          '<project><groupId>com.bank</groupId><artifactId>corp-parent</artifactId><version>2.1.0</version><dependencyManagement><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.12.0</version></dependency></dependencies></dependencyManagement></project>'
      };
    }
    return { ok: true, status: 200, text: async () => JSON.stringify({ items: [{ version: '2.1.0' }] }) };
  };
  const baseParentArgs = {
    parentArtifact: { packageKey: 'com.bank:corp-parent', group: 'com.bank', name: 'corp-parent', version: '2.0.0' },
    childFindings: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', minFixedVersion: '1.10.0' }],
    nexusUrls: [mirrorA],
    nexusCache: sharedNexusCache,
    parentDiscoveryCache: parentCache,
    fetchImpl: parentFetch,
    enforceCooldown: false
  };
  const [p1, p2] = await Promise.all([
    discoverUpgradedParentCandidate(baseParentArgs),
    discoverUpgradedParentCandidate(baseParentArgs)
  ]);
  assert.equal(p1.found, true);
  assert.equal(p2.found, true);
  const callsAfterPair = parentNexusCalls;
  await discoverUpgradedParentCandidate(baseParentArgs);
  assert.equal(parentNexusCalls, callsAfterPair, '3rd sibling repo sharing corp-parent must incur 0 extra Nexus/POM HTTP calls!');
  resetMultiNexusOriginHealth();
});

test('v13-5 (P0-5): buildMavenAcceleration enforces reactorThreads * forkCount <= budget on multi-module repos while preserving GR-003', () => {
  // Multi-module with budget=4 (16-core host, 4 workers): -T 4 and -DforkCount=1 (4 JVMs max, NOT 16!)
  const multi = buildMavenAcceleration({
    args: ['-B', 'test'],
    activeWorkers: 4,
    effectiveCores: 16,
    isMultiModule: true
  });
  assert.ok(multi.extraFlags.includes('-T') && multi.extraFlags.includes('4'));
  assert.ok(multi.extraFlags.includes('-DforkCount=1'), `Expected -DforkCount=1 on multi-module reactor (got ${multi.extraFlags.join(' ')})`);
  assert.equal(multi.extraFlags.includes('-DforkCount=4'), false);

  // Single-module with budget=4: no -T, uses -DforkCount=4 safely!
  const single = buildMavenAcceleration({
    args: ['-B', 'test'],
    activeWorkers: 4,
    effectiveCores: 16,
    isMultiModule: false
  });
  assert.equal(single.extraFlags.includes('-T'), false);
  assert.ok(single.extraFlags.includes('-DforkCount=4'));
});

test('v13-6 (P1-1): BoundedLruMap eviction, withStateTransaction coalescing, and slimAppResultForPortfolio compaction', () => {
  // BoundedLruMap evicts LRU key cleanly
  const lru = new BoundedLruMap(16);
  for (let i = 0; i < 24; i++) lru.set(`k${i}`, i);
  assert.equal(lru.size, 16);
  assert.equal(lru.has('k0'), false);
  assert.equal(lru.has('k23'), true);

  // withStateTransaction coalesces 10 CVE registrations + transitions into 1 atomic state.json write!
  const tmp = mkTmp('foss-v13-statetx-');
  initSession(tmp, { ecosystem: 'java-maven' });
  withStateTransaction(tmp, () => {
    for (let i = 1; i <= 10; i++) {
      const id = `CVE-2026-100${i}`;
      registerCve(tmp, { cveId: id, packageKey: `com.example:lib-${i}`, installedVersion: '1.0.0' });
      transitionPhase(tmp, id, PHASES.TRIAGED);
    }
  });
  evictStateCache(tmp);
  const reloaded = loadState(tmp);
  assert.equal(Object.keys(reloaded.cves).length, 10);
  assert.equal(reloaded.cves['CVE-2026-1005'].phase, PHASES.TRIAGED);

  // slimAppResultForPortfolio drops heavy blobs while preserving executive/Excel/dashboard fields
  const heavy = {
    applicationId: 'svc-pay',
    appName: 'svc-pay',
    status: 'COMPLETED',
    buildStatus: 'BUILD_PASSED',
    buildVerified: true,
    reviewReportPath: '/tmp/HUMAN_REVIEW_REPORT.md',
    cves: [
      {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        severity: 'CRITICAL',
        cleared: false,
        testPlan: { giantPayload: 'x'.repeat(50_000) },
        iqDetail: { rawComponents: [1, 2, 3] },
        detail: { hugeDuplicate: 'y'.repeat(50_000) }
      }
    ],
    findings: [{ duplicate: true }]
  };
  const slim = slimAppResultForPortfolio(heavy);
  assert.equal(slim._compacted, true);
  assert.equal(slim.applicationId, 'svc-pay');
  assert.equal(slim.cves[0].cveId, 'CVE-2022-1471');
  assert.equal(slim.cves[0].testPlan, undefined);
  assert.equal(slim.cves[0].iqDetail, undefined);
  assert.equal(slim.cves[0].detail, undefined);
  assert.equal(slim.findings, undefined);
});

test('v13-7 (Wave B2): writeXlsxWorkbookAsync, measureBlastRadiusAsync, and bounded streaming compressRepoBundleExtremeAsync work cleanly', async () => {
  const tmp = mkTmp('foss-v13-b2-');

  // 1. Async XLSX export using native crc32 + libuv zlib.deflateRaw
  const xlsxPath = path.join(tmp, 'async-report.xlsx');
  const xlsxRes = await writeXlsxWorkbookAsync(xlsxPath, [
    {
      name: 'Summary',
      columns: [
        { header: 'CVE ID', key: 'cveId' },
        { header: 'Status', key: 'status' }
      ],
      rows: [{ cveId: 'CVE-2022-42889', status: 'CLEARED' }]
    }
  ]);
  assert.ok(fs.existsSync(xlsxRes.outPath));
  const entries = inspectXlsxZipEntries(xlsxPath);
  assert.ok(entries['xl/worksheets/sheet1.xml'].includes('CVE-2022-42889'));

  // 2. Async git blast-radius + GR-002 check
  const gitRepo = path.join(tmp, 'git-repo');
  fs.mkdirSync(path.join(gitRepo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(gitRepo, 'src', 'app.js'), 'export const a = 1;\n', 'utf8');
  execFileSync('git', ['init', '-b', 'main'], { cwd: gitRepo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: gitRepo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: gitRepo, stdio: 'ignore' });
  execFileSync('git', ['add', '.'], { cwd: gitRepo, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: gitRepo, stdio: 'ignore' });
  fs.writeFileSync(path.join(gitRepo, 'src', 'app.js'), 'export const a = 2;\nexport const b = 3;\n', 'utf8');
  const br = await measureBlastRadiusAsync(gitRepo);
  assert.equal(br.source, 'git-diff-async');
  assert.equal(br.passed, true);
  assert.equal(br.nonTestFiles.length, 1);

  // 3. Streaming magic/SHA-256 verification + bounded compression (no archive.sha256 sidecar!)
  const bundleDir = path.join(tmp, 'demo-bundle');
  fs.mkdirSync(bundleDir, { recursive: true });
  fs.writeFileSync(path.join(bundleDir, 'REPORT.md'), '# Report\n\n| A | B |\n| :--- | :--- |\n| 1 | 2 |\n', 'utf8');
  const comp = await compressRepoBundleExtremeAsync(bundleDir, { removeOriginal: true, preferNative: false });
  assert.equal(comp.originalRemoved, true);
  assert.ok(comp.archiveSha256 && comp.archiveSha256.length === 64);
  assert.ok(fs.existsSync(comp.archivePath));
  assert.equal(fs.existsSync(`${comp.archivePath}.sha256`), false, 'Must NOT emit archive.sha256 sidecar');
});
