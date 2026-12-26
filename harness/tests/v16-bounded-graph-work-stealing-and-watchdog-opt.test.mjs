import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';

import {
  GRAPH_TRAVERSAL_BOUNDS,
  resolveGraphBounds,
  runBoundedBfs
} from '../lib/graph-bounds.mjs';
import { buildCodeGraphSqlite, queryMethodParamContext } from '../lib/code-graph-sqlite.mjs';
import { computeArchitecturalImpact } from '../lib/architectural-narrative.mjs';
import { queryDependencySlice } from '../lib/repo-map.mjs';
import { analyzeCrossFilePropagation, enhanceReachability } from '../lib/native-reachability.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { upsertCurrentEdge, upsertGraphNode } from '../core/intelligence/cyber-ontology.mjs';
import {
  WORK_STEALING_LANES,
  WorkStealingQueuePool,
  classifyEntryLane,
  normalizeDynamicWorkerSpec
} from '../lib/work-stealing-scheduler.mjs';
import {
  AdaptiveConcurrencyController,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import {
  SchedulerControlPlane,
  WATCHDOG_DIRECTIVES,
  WATCHDOG_INTERVAL_BOUNDS,
  clampWatchdogIntervalMs,
  createSchedulerWatchdog
} from '../lib/scheduler-watchdog.mjs';
import { registerCyberTask, runDailyCyberOrgScan } from '../lib/cyber-core.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('v16-1: graph-bounds.mjs enforces hard ceilings and halts bounded BFS cleanly on cyclic diamond graphs', () => {
  const callBounds = resolveGraphBounds('call-chain', {
    maxDepth: 9999,
    maxVisitedNodes: 999999,
    maxBranchesPerNode: 5000,
    maxPaths: 10000,
    maxContextBytes: 5 * 1024 * 1024 * 1024 // 5 GB requested -> must clamp!
  });
  assert.equal(callBounds.maxDepth, GRAPH_TRAVERSAL_BOUNDS.HARD_CALL_CHAIN_MAX_DEPTH);
  assert.equal(callBounds.maxVisitedNodes, GRAPH_TRAVERSAL_BOUNDS.HARD_MAX_VISITED_NODES);
  assert.equal(callBounds.maxBranchesPerNode, GRAPH_TRAVERSAL_BOUNDS.HARD_MAX_BRANCHES_PER_NODE);
  assert.equal(callBounds.maxPaths, GRAPH_TRAVERSAL_BOUNDS.HARD_MAX_PATHS);
  assert.equal(callBounds.maxContextBytes, GRAPH_TRAVERSAL_BOUNDS.HARD_MAX_CONTEXT_BYTES);

  // Adversarial dense cyclic diamond graph: each node branches to 40 neighbors + cycle back to N0
  const t0 = Date.now();
  const res = runBoundedBfs({
    seeds: ['N0'],
    getNeighbors: (id) => {
      const idx = Number(String(id).slice(1)) || 0;
      const out = ['N0'];
      for (let i = 1; i <= 40; i++) out.push(`N${idx * 10 + i}`);
      return out;
    },
    bounds: { maxDepth: 4, maxVisitedNodes: 60, maxBranchesPerNode: 10 }
  });
  assert.ok(Date.now() - t0 < 500, 'Bounded BFS must finish in milliseconds');
  assert.equal(res.truncated, true, 'Must report truncation when graph exceeds safety bounds');
  assert.ok(res.visitedCount <= 60, `visitedCount (${res.visitedCount}) must stay <= 60`);
  assert.ok(res.nodes.every((n) => n.depth <= 4), 'Every visited node must obey maxDepth <= 4');
});

test('v16-2: All 6 graph engines enforce hard traversal & byte bounds without multi-GB blowup (and reachability fails closed)', () => {
  const tmp = mkTmp('foss-v16-graphs-');
  try {
    // 2A. code-graph-sqlite.mjs: dense cyclic diamond call graph in SQLite -> bounded iterative BFS + byte cap
    const repoDir = path.join(tmp, 'java-dense');
    fs.mkdirSync(path.join(repoDir, 'src/main/java/com/acme'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src/main/java/com/acme/SinkService.java'),
      `package com.acme;
import org.yaml.snakeyaml.Yaml;
public class SinkService {
  public Object parse(String raw) {
    Yaml yaml = new Yaml();
    return yaml.load(raw);
  }
}
`,
      'utf8'
    );
    const buildInfo = buildCodeGraphSqlite(repoDir, { ecosystem: 'java-maven', force: true });
    const cgDb = new DatabaseSync(buildInfo.dbPath);
    try {
      const sinkSym = cgDb.prepare(`SELECT symbol_id, file_id FROM code_symbols WHERE name = 'parse' LIMIT 1`).get();
      assert.ok(sinkSym?.symbol_id);
      const insSym = cgDb.prepare(
        `INSERT INTO code_symbols (file_id, kind, name, fqcn, start_line, end_line)
         VALUES (?, 'method', ?, ?, 1, 10)`
      );
      const insEdge = cgDb.prepare(
        `INSERT INTO code_edges (src_symbol_id, dst_symbol_id, edge_type, line)
         VALUES (?, ?, 'CALLS', 5)`
      );
      // Create 10-level diamond + cycle pointing into sinkSym!
      let prevLayer = [sinkSym.symbol_id];
      for (let lvl = 1; lvl <= 10; lvl++) {
        const curLayer = [];
        for (let k = 0; k < 10; k++) {
          const info = insSym.run(sinkSym.file_id, `m_${lvl}_${k}`, `com.acme.L${lvl}_${k}.m_${lvl}_${k}`);
          const id = Number(info.lastInsertRowid);
          curLayer.push(id);
          for (const dst of prevLayer) {
            insEdge.run(id, dst);
          }
        }
        prevLayer = curLayer;
      }
      // Cycle edge back from sink to deep caller
      insEdge.run(sinkSym.symbol_id, prevLayer[0]);
    } finally {
      cgDb.close();
    }

    const tCg = Date.now();
    const cgCtx = queryMethodParamContext(repoDir, {
      packageKey: 'org.yaml:snakeyaml',
      importPrefixes: ['org.yaml.snakeyaml'],
      symbolPatterns: ['\\bload\\b'],
      maxDepth: 99, // intentionally huge -> must clamp!
      maxVisitedNodes: 40,
      maxPaths: 8,
      maxContextBytes: 64 * 1024,
      ensureBuilt: false
    });
    assert.ok(Date.now() - tCg < 1000, 'Bounded code-graph traversal must stay fast on dense cyclic diamond');
    assert.ok(cgCtx.traversalBounds.maxDepth <= GRAPH_TRAVERSAL_BOUNDS.HARD_CALL_CHAIN_MAX_DEPTH);
    assert.equal(cgCtx.traversalBounds.truncated, true);
    assert.ok(cgCtx.callSiteGraph.length >= 1);
    assert.ok((cgCtx.callSiteGraph[0]?.entryPointCallChains || []).length <= 8);
    assert.ok(Buffer.byteLength(JSON.stringify(cgCtx), 'utf8') <= 64 * 1024 + 4096);

    // 2B. architectural-narrative.mjs & repo-map.mjs: deep cyclic 80-node repoMap with 45 HTTP endpoints
    const fakeFiles = [
      {
        path: 'src/Sink.js',
        role: 'service',
        primaryType: 'Sink',
        ext: '.js',
        imports: ['lodash'],
        httpEndpoints: [],
        inboundRefs: [],
        outboundRefs: [],
        centralityScore: 10
      }
    ];
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src/Sink.js'), `import _ from 'lodash';\nexport const run = (x) => _.merge({}, x);\n`);
    for (let i = 1; i <= 80; i++) {
      const p = `src/Hop${i}.js`;
      fs.writeFileSync(path.join(repoDir, p), `export const h${i} = () => 1;\n`);
      const nextDst = i === 1 ? 'src/Sink.js' : `src/Hop${Math.max(1, i - 1)}.js`;
      fakeFiles[i === 1 ? 0 : i - 1].inboundRefs.push(p);
      // Fan-out from sink directly to 45 controllers to force endpoint & branch cap
      if (i <= 45) fakeFiles[0].inboundRefs.push(p);
      fakeFiles.push({
        path: p,
        role: i <= 45 ? 'controller' : 'service',
        primaryType: `Hop${i}`,
        ext: '.js',
        imports: [],
        httpEndpoints: i <= 45 ? [`GET /api/v1/item-${i}`] : [],
        inboundRefs: i === 80 ? ['src/Sink.js'] : [], // cycle back!
        outboundRefs: [nextDst],
        centralityScore: 5
      });
    }
    const denseRepoMap = { repoDir, files: fakeFiles };
    const slice = queryDependencySlice(denseRepoMap, {
      repoDir,
      importPrefixes: ['lodash'],
      symbolPatterns: ['merge'],
      maxTokens: 1200
    });
    assert.ok(slice.reachingEndpoints.length <= 32, 'Reaching endpoints must stay bounded <= 32');
    assert.equal(slice.traversalBounds.truncated, true, 'repo-map BFS must flag truncation');

    const impact = computeArchitecturalImpact({
      repoMap: denseRepoMap,
      slice,
      reachability: { status: 'REACHABLE' },
      finding: { packageKey: 'lodash', installedVersion: '4.17.20', cveId: 'CVE-2021-23337' },
      track: 'MAJOR_UPGRADE_DEEP_DIVE'
    });
    assert.ok(impact.callPaths.length <= GRAPH_TRAVERSAL_BOUNDS.DEFAULT_MAX_PATHS);
    assert.equal(impact.traversalBounds.truncated, true);

    // 2C. native-reachability.mjs: hub barrel file imported by 120 files -> hits bound & FAILS CLOSED!
    const hubDir = path.join(tmp, 'hub-reach');
    fs.mkdirSync(path.join(hubDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(hubDir, 'src/wrapper.js'), `import lib from 'vuln-lib';\nexport const wrap = (v) => lib.safe(v);\n`);
    const hubMapFiles = [
      { path: 'src/wrapper.js', role: 'service', imports: ['vuln-lib'], inboundRefs: [], outboundRefs: [] }
    ];
    for (let i = 1; i <= 120; i++) {
      const fp = `src/consumer_${i}.js`;
      fs.writeFileSync(path.join(hubDir, fp), `import { wrap } from './wrapper';\nexport const f${i} = () => wrap('ok');\n`);
      hubMapFiles.push({ path: fp, role: 'service', imports: ['./wrapper'], inboundRefs: [], outboundRefs: ['src/wrapper.js'] });
    }
    const crossRes = analyzeCrossFilePropagation({
      repoDir: hubDir,
      repoMap: { repoDir: hubDir, files: hubMapFiles },
      finding: { packageKey: 'vuln-lib', importPrefixes: ['vuln-lib'], vulnerableSymbols: ['\\bunsafeEval\\b'] },
      baseReachability: { status: 'UNREACHABLE', evidence: [{ file: 'src/wrapper.js', line: 1, kind: 'import-or-ref' }] }
    });
    assert.equal(crossRes.truncatedByGraphBound, true, 'Hub with 120 importers must hit maxBranchesPerNode safety bound');
    assert.ok(crossRes.traversalBounds.visitedCount <= GRAPH_TRAVERSAL_BOUNDS.DEFAULT_MAX_VISITED_NODES);

    const enhanced = enhanceReachability({
      repoDir: hubDir,
      repoMap: { repoDir: hubDir, files: hubMapFiles },
      ecosystem: 'node-npm',
      finding: { packageKey: 'vuln-lib', importPrefixes: ['vuln-lib'], vulnerableSymbols: ['\\bunsafeEval\\b'] },
      baseReachability: {
        status: 'UNREACHABLE',
        packageReferenceCount: 1,
        symbolMatchCount: 0,
        evidence: [{ file: 'src/wrapper.js', line: 1, kind: 'import-or-ref' }]
      },
      inventory: { resolutionSource: 'npm-lock', components: [{ name: 'vuln-lib', direct: true }] }
    });
    assert.equal(
      enhanced.status,
      'POTENTIALLY_REACHABLE',
      'Truncated cross-file traversal MUST fail closed (never emit false UNREACHABLE)'
    );
    assert.equal(enhanced.crossFileTraversalBounds?.truncated, true);

    // 2D. cyber-ontology.mjs & graph-advisor.mjs: deep cyclic BOM/dependency graph in SQLite ledger
    const ledgerDir = path.join(tmp, 'ledger-bounds');
    const ledger = openCyberLedger(ledgerDir);
    try {
      const snapDate = '2026-12-26';
      // Build 15-level cyclic chain of 120 Application nodes inheriting from CorpParentBOM
      upsertGraphNode(ledger.db, {
        nodeId: 'bom:root-bom',
        nodeType: 'CorpParentBOM',
        label: 'com.corp:root-bom',
        props: {}
      });
      for (let i = 1; i <= 120; i++) {
        const cur = `app:svc-${i}`;
        const prev = i === 1 ? 'bom:root-bom' : `app:svc-${i - 1}`;
        upsertGraphNode(ledger.db, {
          nodeId: cur,
          nodeType: 'Application',
          label: `svc-${i}`,
          props: { tier: 2, region: 'HK' }
        });
        upsertCurrentEdge(ledger.db, {
          srcId: cur,
          dstId: prev,
          relType: 'INHERITS_PARENT',
          taskType: 'foss-remediation',
          snapshotDate: snapDate,
          props: {}
        });
      }
      // Add cycle edge back from root-bom -> svc-120
      upsertCurrentEdge(ledger.db, {
        srcId: 'bom:root-bom',
        dstId: 'app:svc-120',
        relType: 'INHERITS_PARENT',
        taskType: 'foss-remediation',
        snapshotDate: snapDate,
        props: {}
      });

      const bomRes = ledger.queryBomLeverage({ maxDepth: 99, maxVisitedNodes: 20 });
      assert.ok(bomRes.traversalBounds.maxDepth <= GRAPH_TRAVERSAL_BOUNDS.HARD_DEP_GRAPH_MAX_DEPTH);
      assert.equal(bomRes.traversalBounds.truncated, true);
      assert.ok(bomRes.leverageRanking.length >= 1);

      const blastRes = ledger.queryBlastGraph({ packageKey: 'com.corp:root-bom', maxDepth: 99, maxVisitedNodes: 25 });
      assert.ok(blastRes.traversalBounds.maxDepth <= GRAPH_TRAVERSAL_BOUNDS.HARD_DEP_GRAPH_MAX_DEPTH);
      assert.equal(blastRes.traversalBounds.truncated, true);
      assert.ok(blastRes.affectedApps.length <= 25);

      const simRes = ledger.simulateUpgrade({
        packageKey: 'com.corp:root-bom',
        maxDepth: 99,
        maxVisitedNodes: 15
      });
      assert.ok(simRes.traversalBounds.maxDepth <= GRAPH_TRAVERSAL_BOUNDS.HARD_DEP_GRAPH_MAX_DEPTH);
      assert.equal(simRes.traversalBounds.truncated, true);
      assert.ok(simRes.impactedApps.length <= 15);
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v16-3: Multi-lane WorkStealingQueuePool & DAG scheduler steal dynamically across lanes with zero static shards', async () => {
  // 3A. Direct WorkStealingQueuePool unit verification
  const pool = new WorkStealingQueuePool();
  const bomEntry = { planNode: { repoUrl: 'u-bom', appName: 'bom', ecosystem: 'java-maven', downstreamCount: 2, estimatedMemoryMb: 1536 }, job: { appName: 'bom' } };
  const npmEntry = { planNode: { repoUrl: 'u-npm', appName: 'ui', ecosystem: 'node-npm', downstreamCount: 0, estimatedMemoryMb: 512 }, job: { appName: 'ui' } };
  const jvm1 = { planNode: { repoUrl: 'u-j1', appName: 'svc1', ecosystem: 'java-maven', downstreamCount: 0, estimatedMemoryMb: 1536 }, job: { appName: 'svc1' } };
  const jvm2 = { planNode: { repoUrl: 'u-j2', appName: 'svc2', ecosystem: 'java-maven', downstreamCount: 0, estimatedMemoryMb: 1536 }, job: { appName: 'svc2' } };

  assert.equal(classifyEntryLane(bomEntry), WORK_STEALING_LANES.CRITICAL_BOM);
  assert.equal(classifyEntryLane(npmEntry), WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT);
  assert.equal(classifyEntryLane(jvm1), WORK_STEALING_LANES.JVM_HEAVY);
  assert.equal(classifyEntryLane(jvm1, { isRetry: true }), WORK_STEALING_LANES.RECOVERY_RETRY);

  pool.pushMany([bomEntry, npmEntry, jvm1, jvm2]);

  // Worker with LIGHTWEIGHT_POLYGLOT affinity pops npmEntry without stealing
  const p1 = pool.popOrSteal({ preferredLane: WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT });
  assert.equal(p1.entry.planNode.repoUrl, 'u-npm');
  assert.equal(p1.stolen, false);

  // Same LIGHTWEIGHT worker finishes -> lane is now empty -> MUST STEAL CRITICAL_BOM first!
  const p2 = pool.popOrSteal({ preferredLane: WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT });
  assert.equal(p2.entry.planNode.repoUrl, 'u-bom');
  assert.equal(p2.stolen, true);
  assert.equal(p2.stolenFrom, WORK_STEALING_LANES.CRITICAL_BOM);

  // Next steal pulls from overloaded JVM_HEAVY lane!
  const p3 = pool.popOrSteal({ preferredLane: WORK_STEALING_LANES.LIGHTWEIGHT_POLYGLOT });
  assert.equal(p3.stolen, true);
  assert.equal(p3.stolenFrom, WORK_STEALING_LANES.JVM_HEAVY);
  assert.equal(pool.getMetrics().stealsExecuted, 2);

  // 3B. Live executeDagWithAdaptiveConcurrency with heterogeneous repos -> steals dynamically across lanes!
  const repos = [
    { repoUrl: 'npm-1', appName: 'npm-1', ecosystem: 'node-npm', estimatedMemoryMb: 512, downstreamCount: 0, criticalPathDepth: 0 },
    { repoUrl: 'npm-2', appName: 'npm-2', ecosystem: 'node-npm', estimatedMemoryMb: 512, downstreamCount: 0, criticalPathDepth: 0 },
    { repoUrl: 'jvm-1', appName: 'jvm-1', ecosystem: 'java-maven', estimatedMemoryMb: 1536, downstreamCount: 0, criticalPathDepth: 0 },
    { repoUrl: 'jvm-2', appName: 'jvm-2', ecosystem: 'java-maven', estimatedMemoryMb: 1536, downstreamCount: 0, criticalPathDepth: 0 },
    { repoUrl: 'jvm-3', appName: 'jvm-3', ecosystem: 'java-maven', estimatedMemoryMb: 1536, downstreamCount: 0, criticalPathDepth: 0 },
    { repoUrl: 'jvm-4', appName: 'jvm-4', ecosystem: 'java-maven', estimatedMemoryMb: 1536, downstreamCount: 0, criticalPathDepth: 0 }
  ];
  const plan = {
    strategy: 'PARALLEL_SINGLE_WAVE',
    totalRepos: repos.length,
    totalWaves: 1,
    totalDependencyEdges: 0,
    maxConcurrency: 3,
    edges: [],
    brokenCycleEdges: [],
    waves: [{ waveIndex: 0, label: 'Wave 0', recommendedConcurrency: 3, repos }]
  };
  const itemsByRepoUrl = new Map(repos.map((r) => [r.repoUrl, { ...r, rows: [] }]));
  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 3,
    verifyBuild: true,
    hasJvmRepos: true,
    hasLightweightRepos: true,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0.5 })
  });

  const out = await executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl,
    controller,
    verifyBuild: true,
    enableWatchdog: true,
    watchdogOptions: { tickIntervalMs: 0 },
    workerFn: async ({ job }) => {
      await new Promise((r) => setTimeout(r, job.ecosystem === 'node-npm' ? 5 : 25));
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });

  assert.equal(out.results.length, 6);
  assert.equal(out.workStealingMode, 'MULTI_LANE_WORK_STEALING');
  assert.ok(out.workStealingSummary.stealsExecuted >= 1, `Expected cross-lane work stealing >= 1, got ${out.workStealingSummary.stealsExecuted}`);
});

test('v16-4: Distributed SQLite dynamic_work_queue eliminates static upfront sharding & steals dynamically across concurrent workers', async () => {
  // Verify static modulo sharding helper was completely removed from cyber-core.mjs
  const cyberCoreSrc = fs.readFileSync(path.resolve('harness/lib/cyber-core.mjs'), 'utf8');
  assert.equal(cyberCoreSrc.includes('stableShardBucket'), false, 'Static upfront modulo sharding MUST NOT exist in cyber-core.mjs');

  const spec = normalizeDynamicWorkerSpec({ shard: '1/4' });
  assert.equal(spec.enabled, true);
  assert.equal(spec.workerId, 'worker-1-of-4');
  assert.equal(spec.legacyShardConverted, true);
  assert.match(spec.warning, /dynamic SQLite pull-based work-stealing/i);

  const tmp = mkTmp('foss-v16-dist-ws-');
  try {
    // 4A. Direct SQLite dynamic_work_queue DAG readiness + stale-lease stealing
    const dbPath = path.join(tmp, 'shared-ledger.sqlite');
    const ledger = openCyberLedger(tmp, { dbPath });
    try {
      const wf = 'wf-dist-unit';
      const seed1 = ledger.seedDynamicWorkQueue(wf, [
        { workKey: 'parent-bom', priorityScore: 1000, lane: WORK_STEALING_LANES.CRITICAL_BOM, dependsOn: [] },
        { workKey: 'child-svc', priorityScore: 500, lane: WORK_STEALING_LANES.JVM_HEAVY, dependsOn: ['parent-bom'] }
      ]);
      assert.equal(seed1.seeded, 2);
      // Idempotent second seed from peer worker adds 0 duplicates
      const seed2 = ledger.seedDynamicWorkQueue(wf, [
        { workKey: 'parent-bom', priorityScore: 1000, lane: WORK_STEALING_LANES.CRITICAL_BOM, dependsOn: [] },
        { workKey: 'child-svc', priorityScore: 500, lane: WORK_STEALING_LANES.JVM_HEAVY, dependsOn: ['parent-bom'] }
      ]);
      assert.equal(seed2.seeded, 0);
      assert.equal(seed2.total, 2);

      // Worker 1 claims parent-bom; Worker 2 cannot claim child-svc while parent-bom is still CLAIMED
      const t0 = '2026-12-26T10:00:00.000Z';
      const c1 = ledger.claimNextDynamicWorkItem(wf, { workerId: 'w1', leaseMs: 10_000, nowIso: t0 });
      assert.equal(c1.workKey, 'parent-bom');
      assert.equal(c1.stolen, false);

      const c2WhileBlocked = ledger.claimNextDynamicWorkItem(wf, { workerId: 'w2', leaseMs: 10_000, nowIso: '2026-12-26T10:00:05.000Z' });
      assert.equal(c2WhileBlocked, null, 'Downstream child-svc must wait until parent-bom completes');

      // Simulate w1 crash -> lease expires at 10:00:10 -> w2 STEALS parent-bom!
      const c2Stolen = ledger.claimNextDynamicWorkItem(wf, { workerId: 'w2', leaseMs: 10_000, nowIso: '2026-12-26T10:00:15.000Z' });
      assert.equal(c2Stolen.workKey, 'parent-bom');
      assert.equal(c2Stolen.stolen, true);
      assert.equal(c2Stolen.stolenFrom, 'w1');
      assert.equal(c2Stolen.stolenCount, 1);

      // Renew & complete parent-bom -> now child-svc becomes claimable immediately!
      assert.equal(ledger.renewDynamicWorkLease(wf, 'parent-bom', { workerId: 'w2', leaseMs: 30_000, nowIso: '2026-12-26T10:00:20.000Z' }), true);
      assert.equal(ledger.completeDynamicWorkItem(wf, 'parent-bom', { workerId: 'w2', status: 'COMPLETED', nowIso: '2026-12-26T10:00:21.000Z' }), true);

      const c3Child = ledger.claimNextDynamicWorkItem(wf, { workerId: 'w1', leaseMs: 10_000, nowIso: '2026-12-26T10:00:22.000Z' });
      assert.equal(c3Child.workKey, 'child-svc');
      ledger.completeDynamicWorkItem(wf, 'child-svc', { workerId: 'w1', status: 'COMPLETED', nowIso: '2026-12-26T10:00:25.000Z' });

      const stats = ledger.getDynamicWorkQueueStats(wf);
      assert.equal(stats.completed, 2);
      assert.equal(stats.pending, 0);
      assert.equal(stats.claimed, 0);
      assert.equal(stats.totalStolen, 1);
    } finally {
      ledger.close();
    }

    // 4B. Live 2-worker concurrent runDailyCyberOrgScan with heterogeneous speed (fast worker vs slow worker)
    //     using legacy `shard: '1/2'` & `shard: '2/2'` -> proves dynamic stealing replaces static 50/50 split!
    const distDbPath = path.join(tmp, 'fleet-dist.sqlite');
    const apps = [];
    const repoMap = {};
    for (let i = 1; i <= 6; i++) {
      const id = `dist-app-${i}`;
      const rDir = path.join(tmp, 'repos', id);
      fs.mkdirSync(rDir, { recursive: true });
      fs.writeFileSync(path.join(rDir, 'package.json'), JSON.stringify({ name: id, version: '1.0.0' }));
      apps.push({ applicationId: id, appName: id, repoUrl: rDir });
      repoMap[id] = rDir;
    }

    const delayByWorkerRun = new Map([
      ['run-fast', 5],
      ['run-slow', 95]
    ]);
    let activeFastCalls = 0;
    let activeSlowCalls = 0;
    registerCyberTask('v16-shared-dist-task', {
      name: 'V16 Shared Distributed Work-Stealing Task',
      executeApp: async ({ appEntry, options }) => {
        const isFast = String(options?.localRepoPrefix || '').includes('run-fast');
        const delayMs = isFast ? delayByWorkerRun.get('run-fast') : delayByWorkerRun.get('run-slow');
        if (isFast) activeFastCalls += 1;
        else activeSlowCalls += 1;
        await new Promise((r) => setTimeout(r, delayMs));
        return {
          applicationId: appEntry.applicationId,
          appName: appEntry.appName,
          gitRepoUrl: appEntry.repoUrl,
          ecosystem: 'node-npm',
          status: 'COMPLETED',
          buildStatus: 'BUILD_PASSED',
          buildVerified: true,
          durationMs: delayMs,
          findings: [],
          cves: []
        };
      }
    });

    const commonOpts = {
      apps,
      repoMap,
      taskId: 'v16-shared-dist-task',
      dataDir: path.join(tmp, 'data'),
      dbPath: distDbPath,
      snapshotDate: '2026-12-26',
      workflowId: 'wf-v16-live-steal',
      verifyBuild: false,
      enableCasCache: false,
      resume: false,
      speculativePrefetch: false,
      dynamicPollIntervalMs: 15,
      watchdogOptions: { tickIntervalMs: 0 }
    };

    const [fastRes, slowRes] = await Promise.all([
      runDailyCyberOrgScan({ ...commonOpts, runId: 'run-fast', shard: '1/2', concurrency: 2 }),
      runDailyCyberOrgScan({ ...commonOpts, runId: 'run-slow', shard: '2/2', concurrency: 1 })
    ]);

    const fastIds = fastRes.apps.map((a) => a.applicationId);
    const slowIds = slowRes.apps.map((a) => a.applicationId);
    const fastSet = new Set(fastIds);
    const slowSet = new Set(slowIds);
    const overlap = fastIds.filter((id) => slowSet.has(id));
    const union = new Set([...fastIds, ...slowIds]);

    assert.equal(overlap.length, 0, `Distributed SQLite work-stealing must execute zero duplicates (overlap=${overlap.join(',')})`);
    assert.equal(union.size, 6, `Both workers combined must finish 100% of 6 repos (got ${union.size})`);
    assert.ok(
      fastSet.size > slowSet.size,
      `Fast worker (${fastSet.size}) must dynamically steal MORE repos than slow worker (${slowSet.size}) — proving non-static sharding!`
    );
    assert.equal(fastRes.pipelineTelemetry.workStealingMode, 'DISTRIBUTED_SQLITE_PULL_WORK_STEALING');
    assert.ok(fastRes.warnings.some((w) => /Static upfront sharding/i.test(w)));
    assert.ok(activeFastCalls > activeSlowCalls);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v16-5: Always-on Watchdog clamps reasonable interval & proactively executes all 4 optimization opportunity rules at 0 LLM tokens', async () => {
  // 5A. Reasonable monitoring interval clamping [5s..60s], default 15s
  assert.equal(clampWatchdogIntervalMs(undefined), WATCHDOG_INTERVAL_BOUNDS.DEFAULT_MS);
  assert.equal(clampWatchdogIntervalMs(0), WATCHDOG_INTERVAL_BOUNDS.DEFAULT_MS);
  assert.equal(clampWatchdogIntervalMs(500), WATCHDOG_INTERVAL_BOUNDS.MIN_MS);
  assert.equal(clampWatchdogIntervalMs(999_999), WATCHDOG_INTERVAL_BOUNDS.MAX_MS);
  assert.equal(clampWatchdogIntervalMs(20_000), 20_000);

  const tmp = mkTmp('foss-v16-wd-opt-');
  try {
    const ledger = openCyberLedger(tmp);
    const wfId = 'wf-wd-opt';
    let now = 10_000_000;
    let supervisorCalls = 0;
    let kicks = 0;
    let rebalances = 0;
    const tailStates = [];

    // Seed an expired lease in dynamic_work_queue so Watchdog steals it on tick 1
    ledger.seedDynamicWorkQueue(wfId, [{ workKey: 'stalled-repo-1', priorityScore: 100, lane: 'JVM_HEAVY' }]);
    ledger.claimNextDynamicWorkItem(wfId, {
      workerId: 'dead-worker',
      leaseMs: 5_000,
      nowIso: new Date(now - 30_000).toISOString()
    });

    const controller = new AdaptiveConcurrencyController({
      maxConcurrency: 8,
      initialConcurrency: 2,
      systemProbe: () => ({ cpuCount: 16, totalMemMb: 32768, freeMemMb: 28000, loadAvg1m: 0.5 })
    });
    const cp = new SchedulerControlPlane({ initialGlobalCeiling: 2, nowFn: () => now });
    cp.applyValidatedPatch(
      { directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP, ecosystemCaps: { 'java-maven': 1 } },
      { source: 'TIER1' }
    );

    let liveMetrics = {
      activeCount: 2,
      readyCount: 6,
      waitingDagCount: 0,
      distributedPendingCount: 0,
      readyByEcosystem: { 'java-maven': 6 },
      workStealing: {
        totalReady: 6,
        laneDepths: { CRITICAL_BOM: 0, LIGHTWEIGHT_POLYGLOT: 0, JVM_HEAVY: 6, RECOVERY_RETRY: 0 },
        overloadedLanes: ['JVM_HEAVY'],
        idleLanes: ['LIGHTWEIGHT_POLYGLOT'],
        imbalanceRatio: 6.0
      }
    };

    const wd = createSchedulerWatchdog({
      controlPlane: cp,
      controller,
      ledger,
      workflowId: wfId,
      tickIntervalMs: 0,
      diskProbe: () => ({ freeDiskMb: 30_000 }),
      getSchedulerMetrics: () => liveMetrics,
      onKickLaunch: () => {
        kicks += 1;
      },
      onWorkStealRebalance: () => {
        rebalances += 1;
        return { totalQueued: 6, migrated: 0 };
      },
      onTailBoostChange: (enabled) => {
        tailStates.push(enabled);
      },
      supervisorCallback: async () => {
        supervisorCalls += 1;
        return null;
      },
      nowFn: () => now
    });

    // Tick 1: Stale lease steal + Idle headroom scale-up + Work-steal rebalance!
    const t1 = await wd.evaluateTick();
    assert.ok(t1.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_STALE_LEASE_STEAL'), 'Must reclaim expired SQLite lease');
    assert.ok(t1.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_HEADROOM_SCALE_UP'), 'Must scale up toward idle CPU/RAM headroom');
    assert.ok(t1.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_WORK_STEAL_REBALANCE'), 'Must trigger work-stealing lane rebalance');
    assert.ok(cp.globalCeiling > 2, `globalCeiling should lift above 2 (got ${cp.globalCeiling})`);
    assert.ok(controller.currentLimit > 2, `controller.currentLimit should ramp above 2 (got ${controller.currentLimit})`);
    assert.ok(cp.getEffectiveEcosystemCap('java-maven') >= 2, 'Over-restrictive healthy ecosystem cap should relax upward');
    assert.ok(rebalances >= 1);
    assert.ok(kicks >= 1);

    // Tick 2: Fleet enters long-tail (1 active straggler, 0 ready, 0 DAG waiting) -> Tail Straggler Core Boost!
    now += 15_000;
    liveMetrics = {
      activeCount: 1,
      readyCount: 0,
      waitingDagCount: 0,
      distributedPendingCount: 0,
      readyByEcosystem: {},
      workStealing: { totalReady: 0, overloadedLanes: [], idleLanes: ['JVM_HEAVY'], imbalanceRatio: 1.0 }
    };
    const t2 = await wd.evaluateTick();
    assert.ok(t2.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_TAIL_STRAGGLER_BOOST'), 'Must activate tail-straggler core boost');
    assert.deepEqual(tailStates, [true]);

    // Tick 3: New work arrives -> Tail boost clears automatically!
    now += 15_000;
    liveMetrics = {
      activeCount: 1,
      readyCount: 3,
      waitingDagCount: 0,
      distributedPendingCount: 0,
      readyByEcosystem: { 'node-npm': 3 },
      workStealing: { totalReady: 3, overloadedLanes: [], idleLanes: [], imbalanceRatio: 1.0 }
    };
    const t3 = await wd.evaluateTick();
    assert.ok(t3.tickEvents.some((e) => e.type === 'WATCHDOG_OPT_TAIL_STRAGGLER_BOOST_CLEARED'));
    assert.deepEqual(tailStates, [true, false]);

    const summary = wd.stop();
    assert.equal(supervisorCalls, 0, 'All 4 proactive Watchdog optimization rules must run at 0 LLM tokens');
    assert.ok(summary.optimizationActionsCount >= 4);
    assert.ok(summary.headroomScaleUps >= 1);
    assert.ok(summary.workStealRebalances >= 1);
    assert.equal(summary.tailBoostActivations, 1);
    assert.equal(summary.leasesReclaimed, 1);
    ledger.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
