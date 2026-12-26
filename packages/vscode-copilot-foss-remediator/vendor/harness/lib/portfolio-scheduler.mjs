import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { collectReactorPomFiles, parsePomHierarchy } from './maven-bom-resolver.mjs';
import {
  AdaptiveRetryStrategist,
  classifyFailureKind,
  classifyFailurePattern,
  createBackgroundPool,
  FAILURE_PATTERNS
} from './resilience.mjs';
import {
  RETRY_PROFILES,
  SchedulerControlPlane,
  createSchedulerWatchdog
} from './scheduler-watchdog.mjs';
import {
  DynamicParentCohortGate,
  WORK_STEALING_LANES,
  WorkStealingQueuePool
} from './work-stealing-scheduler.mjs';
import { getCodeGraphWorkerPoolStats, setCodeGraphWorkerPoolLimit } from './code-graph-sqlite.mjs';
import { getCompressionConcurrencyStats, setCompressionConcurrency } from './tiered-pr-packager.mjs';
import { listActiveSubprocesses, terminateActiveSubprocess } from './exec-async.mjs';
import { probeRuntimeHeadroom } from './runtime-context.mjs';
import { loadRsiRuntimeTuningOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';

/**
 * Estimates per-worker RAM footprint based on repo ecosystem and whether native builds run.
 * Enables heterogeneous memory accounting so lightweight JS/Python workers are not penalized
 * by JVM/Maven memory budgets inside mixed portfolios. Consumes bounded Level-3 RSI
 * `runtime-tuning-overlay.json` overrides when present (strictly clamped to safe bounds).
 */
export function estimateWorkerMemoryMb(ecosystem, verifyBuild = false) {
  if (!verifyBuild) return 256;
  const tuning = loadRsiRuntimeTuningOverlay();
  if (ecosystem === 'java-maven' || ecosystem === 'java-gradle') {
    return tuning?.jvmMemMb ?? 1536;
  }
  if (ecosystem === 'node-npm') {
    return tuning?.nodeMemMb ?? 768;
  }
  if (ecosystem === 'python-pip') {
    return tuning?.pythonMemMb ?? 768;
  }
  return 768;
}

/**
 * Samples host CPU & memory headroom and computes the maximum safe parallel worker count
 * to maximize throughput without starving the workstation or triggering OOM kills.
 *
 * Accepts an optional `systemProbe` callback for deterministic testing.
 */
export function computeAdaptiveConcurrencyFromHeadroom({
  verifyBuild = false,
  hasJvmRepos = false,
  hasLightweightRepos = false,
  requestedConcurrency = 'auto',
  hardCeiling = 64,
  reserveRatio = null,
  systemProbe = null
} = {}) {
  const sample =
    typeof systemProbe === 'function'
      ? systemProbe()
      : probeRuntimeHeadroom();

  const cpuCount = Math.max(1, Number(sample.cpuCount) || 2);
  const totalMemMb = Math.max(512, Number(sample.totalMemMb) || 4096);
  const freeMemMb = Math.max(0, Number(sample.freeMemMb) || Math.round(totalMemMb * 0.5));
  const loadAvg1m = Math.max(0, Number(sample.loadAvg1m) || 0);

  // Eager default: reserve only 10% of RAM & CPU (min 512 MB, capped at 25% on tiny VMs) so 90% drives parallel speed!
  const rawReserve = reserveRatio ?? process.env.FOSS_RESERVE_RATIO ?? 0.1;
  const effectiveReserveRatio = Math.min(0.5, Math.max(0.05, Number(rawReserve) || 0.1));
  const reserveMemMb = Math.min(
    Math.round(totalMemMb * 0.25),
    Math.max(512, Math.round(totalMemMb * effectiveReserveRatio))
  );
  const availableForWorkersMb = Math.max(0, freeMemMb - reserveMemMb);

  // Per-worker memory footprint for slot sizing (consuming bounded Level-3 RSI tuning when present):
  // - Pure-JVM portfolios use `jvmMemMb` (default 1536 MB) worst-case bound.
  // - Mixed polyglot portfolios (JVM + JS/Python/Go/etc.) use lightweight bound (default 768 MB) for slot ceiling while
  //   executeDagWithAdaptiveConcurrency's live heterogeneous bin-packer enforces exact per-ecosystem RAM!
  const rsiTuning = loadRsiRuntimeTuningOverlay();
  const jvmSlotMb = rsiTuning?.jvmMemMb ?? 1536;
  const lightSlotMb = rsiTuning?.nodeMemMb ?? rsiTuning?.pythonMemMb ?? 768;
  const mixedPolyglotSlotPacking = Boolean(verifyBuild && hasJvmRepos && hasLightweightRepos);
  const perWorkerMb = !verifyBuild ? 256 : hasJvmRepos && !hasLightweightRepos ? jvmSlotMb : lightSlotMb;

  // CPU headroom: reserve ~10% of cores (min 1 core on >=4-core hosts); avoid double-penalizing light OS load.
  // For I/O-bound static triage allow 2x oversubscription.
  const reserveCores = Math.floor(cpuCount * effectiveReserveRatio);
  const targetCores = Math.max(1, cpuCount - Math.max(cpuCount >= 4 ? 1 : 0, reserveCores));
  const effectiveLoadPenalty = Math.max(0, Math.floor(loadAvg1m - reserveCores));
  const idleCores = Math.max(1, targetCores - Math.min(effectiveLoadPenalty, targetCores - 1));
  const cpuBound = !verifyBuild ? Math.max(2, idleCores * 2) : idleCores;
  const memBound = Math.max(1, Math.floor(availableForWorkersMb / perWorkerMb));

  const effectiveCeiling = Math.max(1, Number(hardCeiling) || 64);
  const headroomMax = Math.max(1, Math.min(cpuBound, memBound, effectiveCeiling));
  const isAuto =
    requestedConcurrency === 'auto' ||
    requestedConcurrency === null ||
    requestedConcurrency === undefined ||
    requestedConcurrency === '';
  const explicitCap = isAuto ? null : Math.max(1, Number(requestedConcurrency) || 1);
  // If user requested an explicit cap, respect it as an upper ceiling while still honoring memory safety if RAM is critically low
  const computedConcurrency = explicitCap != null ? Math.max(1, Math.min(explicitCap, Math.max(1, memBound))) : headroomMax;

  return {
    mode: isAuto ? 'AUTO_HEADROOM' : 'USER_CAPPED_WITH_HEADROOM_GUARD',
    reserveRatio: effectiveReserveRatio,
    cpuCount,
    reserveCores: Math.max(cpuCount >= 4 ? 1 : 0, reserveCores),
    loadAvg1m: Number(loadAvg1m.toFixed(2)),
    totalMemMb,
    freeMemMb,
    reserveMemMb,
    availableForWorkersMb,
    perWorkerMb,
    mixedPolyglotSlotPacking,
    cpuBound,
    memBound,
    hardCeiling: effectiveCeiling,
    headroomMax,
    requestedConcurrency: explicitCap,
    computedConcurrency,
    memSource: sample.memSource || (typeof systemProbe === 'function' ? 'systemProbe' : 'os.freemem'),
    cgroupClamped: Boolean(sample.cgroupClamped)
  };
}

function stripXmlComments(xml) {
  return String(xml || '').replace(/<!--[\s\S]*?-->/g, '');
}

/**
 * Lightweight, zero-build manifest pre-scan for a single repository directory.
 * Extracts:
 * - `produces`: artifact keys published by this repo (Maven G:A, npm name, Python pkg name)
 * - `consumes`: upstream dependencies & parent/BOM references (`{ artifactKey, edgeType, version }`)
 * - `isParentOrBomRepo`: true if `<packaging>pom</packaging>` or has `<modules>` or produces a BOM
 */
export function inspectRepoManifestGraph(repoDir, { repoUrl = null, appName = null } = {}) {
  const produces = [];
  const consumes = [];
  let ecosystem = 'unknown';
  let isParentOrBomRepo = false;
  let bomGraph = null;

  if (!repoDir || !fs.existsSync(repoDir)) {
    return { repoUrl, appName, repoDir, ecosystem, isParentOrBomRepo, produces, consumes, bomGraph };
  }

  // 1. Java Maven (pom.xml)
  const pomPath = path.join(repoDir, 'pom.xml');
  if (fs.existsSync(pomPath)) {
    ecosystem = 'java-maven';
    const pomText = fs.readFileSync(pomPath, 'utf8');
    bomGraph = parsePomHierarchy(pomText, { repoDir, pomPath: 'pom.xml' });

    if (bomGraph.project?.group && bomGraph.project?.name) {
      const ownKey = `${bomGraph.project.group}:${bomGraph.project.name}`;
      produces.push({
        artifactKey: ownKey,
        version: bomGraph.project.version || null,
        packaging: bomGraph.project.packaging || 'jar'
      });
      if (bomGraph.project.packaging === 'pom' || bomGraph.isMultiModuleAggregator) {
        isParentOrBomRepo = true;
      }
    }

    // Recursively register ALL nested multi-level child module coordinates (`produces`) and external `<parent>`/`BOM` consumers
    const reactorPoms = collectReactorPomFiles(repoDir);
    const inRepoKeys = new Set(produces.map((p) => p.artifactKey.toLowerCase()));
    for (const modEntry of reactorPoms) {
      if (modEntry.depth === 0) continue;
      const g = modEntry.bomGraph.project?.group || bomGraph.project?.group;
      const a = modEntry.bomGraph.project?.name;
      if (g && a) {
        const key = `${g}:${a}`;
        if (!inRepoKeys.has(key.toLowerCase())) {
          inRepoKeys.add(key.toLowerCase());
          produces.push({
            artifactKey: key,
            version: modEntry.bomGraph.project?.version || bomGraph.project?.version || null,
            packaging: modEntry.bomGraph.project?.packaging || 'jar'
          });
        }
      }
    }
    for (const modEntry of reactorPoms) {
      if (modEntry.depth === 0) continue;
      if (modEntry.bomGraph.parent && modEntry.bomGraph.parent.ownership !== 'IN_REPO' && !inRepoKeys.has(modEntry.bomGraph.parent.packageKey.toLowerCase())) {
        consumes.push({
          artifactKey: modEntry.bomGraph.parent.packageKey,
          edgeType: 'MAVEN_PARENT_POM',
          version: modEntry.bomGraph.parent.version,
          priority: 1
        });
      }
      for (const subBom of modEntry.bomGraph.importedBoms || []) {
        if (!inRepoKeys.has(subBom.packageKey.toLowerCase())) {
          consumes.push({
            artifactKey: subBom.packageKey,
            edgeType: 'MAVEN_IMPORTED_BOM',
            version: subBom.version,
            priority: 2
          });
        }
      }
    }

    if (bomGraph.parent) {
      consumes.push({
        artifactKey: bomGraph.parent.packageKey,
        edgeType: 'MAVEN_PARENT_POM',
        version: bomGraph.parent.version,
        priority: 1
      });
    }
    for (const bom of bomGraph.importedBoms || []) {
      consumes.push({
        artifactKey: bom.packageKey,
        edgeType: 'MAVEN_IMPORTED_BOM',
        version: bom.version,
        priority: 2
      });
    }
    const cleanNoDm = stripXmlComments(pomText).replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '');
    for (const m of cleanNoDm.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const block = m[1];
      const g = block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
      const a = block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
      const v = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || 'managed';
      if (g && a) {
        consumes.push({
          artifactKey: `${g}:${a}`,
          edgeType: 'MAVEN_DIRECT_DEP',
          version: v,
          priority: 3
        });
      }
    }
  }

  // 2. Node.js (package.json)
  const pkgJsonPath = path.join(repoDir, 'package.json');
  if (ecosystem === 'unknown' && fs.existsSync(pkgJsonPath)) {
    ecosystem = 'node-npm';
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
      if (pkg.name) {
        produces.push({ artifactKey: pkg.name, version: pkg.version || null, packaging: 'npm' });
      }
      for (const deps of [pkg.dependencies || {}, pkg.devDependencies || {}, pkg.peerDependencies || {}]) {
        for (const [name, ver] of Object.entries(deps)) {
          consumes.push({ artifactKey: name, edgeType: 'NPM_INTERNAL_DEP', version: String(ver), priority: 3 });
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  // 3. Python (pyproject.toml / requirements.txt)
  const pyprojPath = path.join(repoDir, 'pyproject.toml');
  const reqPath = path.join(repoDir, 'requirements.txt');
  if (ecosystem === 'unknown' && (fs.existsSync(pyprojPath) || fs.existsSync(reqPath))) {
    ecosystem = 'python-pip';
    if (fs.existsSync(pyprojPath)) {
      const raw = fs.readFileSync(pyprojPath, 'utf8');
      const nameMatch = raw.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
      const verMatch = raw.match(/^\s*version\s*=\s*["']([^"']+)["']/m);
      if (nameMatch) {
        produces.push({ artifactKey: nameMatch[1].toLowerCase(), version: verMatch?.[1] || null, packaging: 'wheel' });
      }
    }
    if (fs.existsSync(reqPath)) {
      for (const line of fs.readFileSync(reqPath, 'utf8').split(/\r?\n/)) {
        const clean = line.split('#')[0].trim();
        const m = clean.match(/^([a-zA-Z0-9._-]+)\s*(?:==|>=|<=|~=|!=)?\s*([a-zA-Z0-9._+-]*)/);
        if (m) {
          consumes.push({ artifactKey: m[1].toLowerCase(), edgeType: 'PYTHON_INTERNAL_DEP', version: m[2] || '*', priority: 3 });
        }
      }
    }
  }

  return { repoUrl, appName, repoDir, ecosystem, isParentOrBomRepo, produces, consumes, bomGraph };
}

/**
 * Builds an intra-portfolio Directed Acyclic Graph (DAG) of upstream Producer -> Downstream Consumer
 * relationships (Maven `<parent>`, `<scope>import</scope>` BOMs, shared internal libraries) and
 * partitions all repositories into safe parallel execution waves.
 *
 * Key properties:
 * - Independent repos (e.g. React.js, Python Flask, standalone Java) run at FULL parallelism in Wave 0
 *   alongside upstream Parent BOM repos (zero unnecessary serialization).
 * - Downstream consumers wait ONLY for their own upstream Parent/BOM/library wave(s) so Wave k
 *   outcomes propagate dynamically into Wave k+1.
 * - Circular internal dependencies are detected and broken deterministically (never deadlocks).
 */
export function buildPortfolioExecutionPlan(
  repoEntries,
  {
    repoMap = {},
    maxConcurrency = 'auto',
    verifyBuild = false,
    reserveRatio = null,
    hardCeiling = 64,
    systemProbe = null,
    graphSeed = null,
    effectiveParentModels = null
  } = {}
) {
  const nodes = new Map();
  const producerIndex = new Map(); // artifactKeyLower -> repoUrl

  for (const entry of repoEntries) {
    const repoUrl = entry.repoUrl;
    const appName = entry.appName || repoUrl;
    const localPath = entry.repoDir || repoMap[repoUrl] || (fs.existsSync(repoUrl) ? repoUrl : null);
    const info = inspectRepoManifestGraph(localPath, { repoUrl, appName });

    // Also index explicit produces hints if supplied in tests/metadata
    for (const p of entry.produces || []) {
      const key = typeof p === 'string' ? p : p.artifactKey;
      if (key && !info.produces.some((x) => x.artifactKey.toLowerCase() === key.toLowerCase())) {
        info.produces.push({ artifactKey: key, version: p.version || null, packaging: p.packaging || 'pom' });
      }
    }

    // Multi-level Grandparent DAG awareness: if resolved effectiveParentModels (or entry.grandparents)
    // expose a grandparent/root parent that IS in the portfolio even when the intermediate parent is external,
    // register it as a `MAVEN_GRANDPARENT_POM` upstream consumer so Wave 0 grandparent builds before Wave 1+ grandchild!
    const effModel =
      entry.effectiveParentModel ||
      effectiveParentModels?.[repoUrl] ||
      (info.bomGraph?.parent ? effectiveParentModels?.[`${info.bomGraph.parent.packageKey}@${info.bomGraph.parent.version}`] : null) ||
      null;
    const grandparentList = [
      ...(effModel?.grandparents || []),
      ...(entry.grandparents || []),
      ...(info.bomGraph?.grandparents || [])
    ];
    for (const gp of grandparentList) {
      if (gp?.packageKey && !info.consumes.some((c) => c.artifactKey.toLowerCase() === gp.packageKey.toLowerCase())) {
        info.consumes.push({
          artifactKey: gp.packageKey,
          edgeType: 'MAVEN_GRANDPARENT_POM',
          version: gp.version || 'unknown',
          priority: 1
        });
      }
    }

    nodes.set(repoUrl, {
      repoUrl,
      appName,
      repoDir: localPath,
      ecosystem: info.ecosystem,
      isParentOrBomRepo: info.isParentOrBomRepo,
      produces: info.produces,
      consumes: info.consumes,
      rows: entry.rows || [],
      upstreamDeps: [], // [{ upstreamRepoUrl, artifactKey, edgeType, version }]
      downstreamConsumers: [] // [{ downstreamRepoUrl, artifactKey, edgeType }]
    });

    for (const prod of info.produces) {
      const k = prod.artifactKey.toLowerCase();
      if (!producerIndex.has(k)) {
        producerIndex.set(k, repoUrl);
      }
    }
  }

  // Wire directed edges: upstreamRepo -> downstreamRepo
  const edges = [];
  for (const [repoUrl, node] of nodes.entries()) {
    const seenUpstreams = new Map();
    for (const dep of node.consumes) {
      const upstreamRepoUrl = producerIndex.get(dep.artifactKey.toLowerCase());
      if (!upstreamRepoUrl || upstreamRepoUrl === repoUrl) continue;
      // Keep highest-priority edge type (PARENT_POM < IMPORTED_BOM < DIRECT_DEP)
      const prev = seenUpstreams.get(upstreamRepoUrl);
      if (!prev || dep.priority < prev.priority) {
        seenUpstreams.set(upstreamRepoUrl, {
          upstreamRepoUrl,
          downstreamRepoUrl: repoUrl,
          artifactKey: dep.artifactKey,
          edgeType: dep.edgeType,
          version: dep.version,
          priority: dep.priority
        });
      }
    }
    for (const edge of seenUpstreams.values()) {
      edges.push(edge);
      node.upstreamDeps.push(edge);
      nodes.get(edge.upstreamRepoUrl).downstreamConsumers.push(edge);
    }
  }

  // Closed-Loop Graph Opportunity #4 + Canary-First Cohort Gating: merge persisted SQLite Parent-BOM & Canary edges
  for (const pe of graphSeed?.persistedEdges || []) {
    if (!nodes.has(pe.fromRepo) || !nodes.has(pe.toRepo) || pe.fromRepo === pe.toRepo) continue;
    const consumer = nodes.get(pe.toRepo);
    const producer = nodes.get(pe.fromRepo);
    if (consumer.upstreamDeps.some((u) => u.upstreamRepoUrl === pe.fromRepo)) continue;
    const isCanaryGate = pe.type === 'CANARY_COHORT_GATE';
    const edge = {
      upstreamRepoUrl: pe.fromRepo,
      downstreamRepoUrl: pe.toRepo,
      artifactKey: pe.viaPackage || (isCanaryGate ? 'canary-cohort' : 'persisted-bom'),
      edgeType: isCanaryGate ? 'CANARY_COHORT_GATE' : pe.type === 'IMPORTS_BOM' ? 'IMPORTED_BOM' : 'PARENT_POM',
      version: null,
      priority: isCanaryGate ? 4 : pe.type === 'IMPORTS_BOM' ? 2 : 1,
      source: pe.source || 'sqlite-graph'
    };
    edges.push(edge);
    consumer.upstreamDeps.push(edge);
    producer.downstreamConsumers.push(edge);
    if (!isCanaryGate) {
      producer.isParentOrBomRepo = true;
    }
  }

  // Kahn's topological layering into waves, with deterministic cycle-breaking fallback
  const remainingInDegree = new Map();
  const adj = new Map();
  for (const repoUrl of nodes.keys()) {
    remainingInDegree.set(repoUrl, 0);
    adj.set(repoUrl, []);
  }
  for (const e of edges) {
    adj.get(e.upstreamRepoUrl).push(e);
    remainingInDegree.set(e.downstreamRepoUrl, (remainingInDegree.get(e.downstreamRepoUrl) || 0) + 1);
  }

  // Compute weighted HEFT upward rank (historical avg duration from SQLite + downstream chain)
  // AND hop-based critical-path depth so heavy Parent BOMs & slow monoliths always launch first!
  const criticalPathMemo = new Map();
  const heftRankMemo = new Map();
  const visiting = new Set();
  const getNodeWeightMs = (repoUrl) => {
    const hist = Number(graphSeed?.durationByApp?.[repoUrl] || 0);
    if (hist > 0) return hist;
    const eco = nodes.get(repoUrl)?.ecosystem || 'unknown';
    return eco === 'java-maven' || eco === 'java-gradle' ? 30_000 : 8_000;
  };
  const computeCriticalPath = (repoUrl) => {
    if (criticalPathMemo.has(repoUrl)) return criticalPathMemo.get(repoUrl);
    if (visiting.has(repoUrl)) return 0; // cycle safety
    visiting.add(repoUrl);
    let maxChild = 0;
    let maxChildRank = 0;
    for (const e of adj.get(repoUrl) || []) {
      maxChild = Math.max(maxChild, 1 + computeCriticalPath(e.downstreamRepoUrl));
      maxChildRank = Math.max(maxChildRank, heftRankMemo.get(e.downstreamRepoUrl) || 0);
    }
    visiting.delete(repoUrl);
    criticalPathMemo.set(repoUrl, maxChild);
    heftRankMemo.set(repoUrl, getNodeWeightMs(repoUrl) + maxChildRank);
    return maxChild;
  };
  for (const repoUrl of nodes.keys()) {
    computeCriticalPath(repoUrl);
  }

  const waves = [];
  const scheduled = new Set();
  const cycleWarnings = [];
  const brokenCycleEdges = [];

  while (scheduled.size < nodes.size) {
    let ready = [];
    for (const [repoUrl, deg] of remainingInDegree.entries()) {
      if (!scheduled.has(repoUrl) && deg === 0) {
        ready.push(repoUrl);
      }
    }

    // Cycle detected! Deterministically break the lowest-priority edge among unscheduled nodes
    if (ready.length === 0) {
      const unscheduled = Array.from(nodes.keys()).filter((r) => !scheduled.has(r));
      const candidateEdges = edges
        .filter((e) => !scheduled.has(e.upstreamRepoUrl) && !scheduled.has(e.downstreamRepoUrl))
        .sort((a, b) => b.priority - a.priority || a.downstreamRepoUrl.localeCompare(b.downstreamRepoUrl));

      if (candidateEdges.length > 0) {
        const toBreak = candidateEdges[0];
        brokenCycleEdges.push(toBreak);
        cycleWarnings.push(
          `Detected cyclic intra-portfolio dependency involving ${nodes.get(toBreak.upstreamRepoUrl).appName} -> ${nodes.get(toBreak.downstreamRepoUrl).appName} (${toBreak.artifactKey}); broke weakest edge (${toBreak.edgeType}) to schedule safely.`
        );
        remainingInDegree.set(
          toBreak.downstreamRepoUrl,
          Math.max(0, (remainingInDegree.get(toBreak.downstreamRepoUrl) || 1) - 1)
        );
        // Remove broken edge from active adjacency list
        adj.set(
          toBreak.upstreamRepoUrl,
          adj.get(toBreak.upstreamRepoUrl).filter((x) => x !== toBreak)
        );
        continue;
      } else {
        // Fallback: schedule all remaining nodes to guarantee termination
        ready = unscheduled;
      }
    }

    // Within a wave, prioritize critical-path length first (HEFT), then SQLite Graph Risk Priority
    // (Tier-1 HKMA OR-2 CriticalOperationAsset + Toxic Combos + BOM Leverage), then fan-out!
    ready.sort((a, b) => {
      const cpDiff = (criticalPathMemo.get(b) || 0) - (criticalPathMemo.get(a) || 0);
      if (cpDiff !== 0) return cpDiff;
      const gpA = graphSeed?.priorityByApp?.[a]?.score || 0;
      const gpB = graphSeed?.priorityByApp?.[b]?.score || 0;
      if (gpB !== gpA) return gpB - gpA;
      const na = nodes.get(a);
      const nb = nodes.get(b);
      if (nb.downstreamConsumers.length !== na.downstreamConsumers.length) {
        return nb.downstreamConsumers.length - na.downstreamConsumers.length;
      }
      const heftDiff = (heftRankMemo.get(b) || 0) - (heftRankMemo.get(a) || 0);
      if (heftDiff !== 0) return heftDiff;
      return na.appName.localeCompare(nb.appName);
    });

    const waveIndex = waves.length;
    const waveNodes = ready.map((r) => nodes.get(r));
    const hasJvmInWave = waveNodes.some((n) => n.ecosystem === 'java-maven' || n.ecosystem === 'java-gradle');
    const hasLightweightInWave = waveNodes.some((n) => n.ecosystem !== 'java-maven' && n.ecosystem !== 'java-gradle');
    const waveHeadroom = computeAdaptiveConcurrencyFromHeadroom({
      verifyBuild,
      hasJvmRepos: hasJvmInWave,
      hasLightweightRepos: hasLightweightInWave,
      requestedConcurrency: maxConcurrency,
      reserveRatio,
      hardCeiling,
      systemProbe
    });
    const recommendedConcurrency = Math.max(1, Math.min(waveHeadroom.computedConcurrency, ready.length));

    const hasParents = waveNodes.some((n) => n.downstreamConsumers.length > 0);
    const hasConsumers = waveNodes.some((n) => n.upstreamDeps.length > 0);
    const waveLabel =
      waveIndex === 0 && hasParents
        ? 'Wave 0 — Upstream Parent BOMs / Shared Libraries & Independent Apps'
        : waveIndex === 0
          ? 'Wave 0 — Independent Applications (Full Parallelism)'
          : hasConsumers && hasParents
            ? `Wave ${waveIndex} — Intermediate Parent BOMs / Mid-Tier Consumers`
            : `Wave ${waveIndex} — Downstream Consumer Applications`;

    waves.push({
      waveIndex,
      label: waveLabel,
      recommendedConcurrency,
      repos: waveNodes.map((n) => ({
        repoUrl: n.repoUrl,
        appName: n.appName,
        ecosystem: n.ecosystem,
        isParentOrBomRepo: n.isParentOrBomRepo,
        produces: n.produces.map((p) => p.artifactKey),
        upstreamDeps: n.upstreamDeps.map((u) => ({
          upstreamAppName: nodes.get(u.upstreamRepoUrl)?.appName || u.upstreamRepoUrl,
          upstreamRepoUrl: u.upstreamRepoUrl,
          artifactKey: u.artifactKey,
          edgeType: u.edgeType,
          version: u.version
        })),
        downstreamCount: n.downstreamConsumers.length,
        criticalPathDepth: criticalPathMemo.get(n.repoUrl) || 0,
        heftRankMs: heftRankMemo.get(n.repoUrl) || 0,
        historicalDurationMs: Number(graphSeed?.durationByApp?.[n.repoUrl] || 0),
        graphPriorityScore: graphSeed?.priorityByApp?.[n.repoUrl]?.score || 0,
        estimatedMemoryMb: estimateWorkerMemoryMb(n.ecosystem, verifyBuild)
      }))
    });

    for (const repoUrl of ready) {
      scheduled.add(repoUrl);
      for (const e of adj.get(repoUrl) || []) {
        remainingInDegree.set(
          e.downstreamRepoUrl,
          Math.max(0, (remainingInDegree.get(e.downstreamRepoUrl) || 1) - 1)
        );
      }
    }
  }

  const hasAnyJvm = Array.from(nodes.values()).some((n) => n.ecosystem === 'java-maven' || n.ecosystem === 'java-gradle');
  const hasAnyLightweight = Array.from(nodes.values()).some((n) => n.ecosystem !== 'java-maven' && n.ecosystem !== 'java-gradle');
  const headroom = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild,
    hasJvmRepos: hasAnyJvm,
    hasLightweightRepos: hasAnyLightweight,
    requestedConcurrency: maxConcurrency,
    reserveRatio,
    hardCeiling,
    systemProbe
  });

  return {
    strategy: waves.length > 1 ? 'ADAPTIVE_DAG_WAVES' : 'PARALLEL_SINGLE_WAVE',
    totalRepos: nodes.size,
    totalWaves: waves.length,
    totalDependencyEdges: edges.length,
    maxConcurrency: headroom.computedConcurrency,
    headroom,
    edges: edges.map((e) => ({
      upstreamAppName: nodes.get(e.upstreamRepoUrl)?.appName || e.upstreamRepoUrl,
      upstreamRepoUrl: e.upstreamRepoUrl,
      downstreamAppName: nodes.get(e.downstreamRepoUrl)?.appName || e.downstreamRepoUrl,
      downstreamRepoUrl: e.downstreamRepoUrl,
      artifactKey: e.artifactKey,
      edgeType: e.edgeType,
      version: e.version
    })),
    brokenCycleEdges,
    cycleWarnings,
    waves
  };
}

/**
 * CPU & Memory Headroom + AIMD (Additive Increase / Multiplicative Decrease) Dynamic Concurrency Controller.
 * Maximizes concurrency up to live CPU & memory headroom for speed, throttles down immediately
 * under memory pressure, Nexus throttling, quarantine storms, or build failures, and ramps back up
 * when headroom and worker health recover.
 */
export class AdaptiveConcurrencyController {
  constructor({
    maxConcurrency = 'auto',
    initialConcurrency = null,
    minConcurrency = 1,
    verifyBuild = false,
    hasJvmRepos = false,
    hasLightweightRepos = false,
    reserveRatio = null,
    hardCeiling = 64,
    systemProbe = null,
    onEvent = null
  } = {}) {
    this.verifyBuild = Boolean(verifyBuild);
    this.hasJvmRepos = Boolean(hasJvmRepos);
    this.hasLightweightRepos = Boolean(hasLightweightRepos);
    this.reserveRatio = reserveRatio;
    this.hardCeiling = hardCeiling;
    this.systemProbe = systemProbe;
    this.onEvent = typeof onEvent === 'function' ? onEvent : null;
    this.requestedConcurrency = maxConcurrency;
    this.initialHeadroom = computeAdaptiveConcurrencyFromHeadroom({
      verifyBuild: this.verifyBuild,
      hasJvmRepos: this.hasJvmRepos,
      hasLightweightRepos: this.hasLightweightRepos,
      requestedConcurrency: maxConcurrency,
      reserveRatio: this.reserveRatio,
      hardCeiling: this.hardCeiling,
      systemProbe: this.systemProbe
    });
    this.maxConcurrency = this.initialHeadroom.computedConcurrency;
    this.minConcurrency = Math.max(1, Number(minConcurrency) || 1);
    this.currentLimit = Math.max(
      this.minConcurrency,
      Math.min(this.maxConcurrency, Number(initialConcurrency) || this.maxConcurrency)
    );
    this.throttledByInfra = false;
    this.consecutiveSuccesses = 0;
    this.events = [];
    this.maxEvents = 500;
  }

  _recordEvent(ev) {
    this.events.push(ev);
    if (this.events.length > this.maxEvents + 100) {
      this.events = this.events.slice(-this.maxEvents);
    }
    if (this.onEvent) this.onEvent(ev);
  }

  /**
   * Re-samples live CPU & memory headroom mid-wave:
   * - Scales down immediately if free RAM drops below 10% headroom reserve (prevents OOM).
   * - Restores immediately when transient RAM pressure clears (if not throttled by infra 429/5xx)
   *   so waves finish at maximum speed.
   */
  refreshFromHeadroom() {
    const sample = computeAdaptiveConcurrencyFromHeadroom({
      verifyBuild: this.verifyBuild,
      hasJvmRepos: this.hasJvmRepos,
      hasLightweightRepos: this.hasLightweightRepos,
      requestedConcurrency: this.requestedConcurrency,
      reserveRatio: this.reserveRatio,
      hardCeiling: this.hardCeiling,
      systemProbe: this.systemProbe
    });
    this.maxConcurrency = sample.computedConcurrency;
    if (this.currentLimit > sample.computedConcurrency) {
      const prev = this.currentLimit;
      this.currentLimit = Math.max(this.minConcurrency, sample.computedConcurrency);
      const ev = {
        type: 'HEADROOM_THROTTLE_DOWN',
        from: prev,
        to: this.currentLimit,
        reason: `CPU/memory headroom pressure (freeMem=${sample.freeMemMb}MB, memBound=${sample.memBound}, cpuBound=${sample.cpuBound})`
      };
      this._recordEvent(ev);
    } else if (!this.throttledByInfra && this.currentLimit < sample.computedConcurrency) {
      const prev = this.currentLimit;
      this.currentLimit = sample.computedConcurrency;
      const ev = {
        type: 'HEADROOM_RECOVERED',
        from: prev,
        to: this.currentLimit,
        reason: `CPU/memory headroom recovered (freeMem=${sample.freeMemMb}MB); eagerly restoring concurrency to ${this.currentLimit}`
      };
      this.events.push(ev);
      if (this.onEvent) this.onEvent(ev);
    }
    return sample;
  }

  recordSuccess({ appName, durationMs = 0 } = {}) {
    this.consecutiveSuccesses += 1;
    const sample = this.refreshFromHeadroom();
    // Eager AIMD recovery: step up by ceil((target - current) / 4) (min +1) on every healthy completion
    // so high-core hosts recover rapidly back to the 90% live headroom ceiling without thundering herd.
    if (this.consecutiveSuccesses >= 1 && this.currentLimit < sample.computedConcurrency) {
      const prev = this.currentLimit;
      const gap = sample.computedConcurrency - this.currentLimit;
      const step = Math.max(1, Math.ceil(gap / 4));
      this.currentLimit = Math.min(sample.computedConcurrency, this.currentLimit + step);
      if (this.currentLimit >= sample.computedConcurrency) {
        this.throttledByInfra = false;
      }
      this.consecutiveSuccesses = 0;
      const ev = {
        type: 'RAMP_UP',
        from: prev,
        to: this.currentLimit,
        reason: `Healthy completion (${appName || 'worker'}, ${durationMs}ms) with headroom (freeMem=${sample.freeMemMb}MB); eagerly increasing concurrency (+${this.currentLimit - prev})`
      };
      this.events.push(ev);
      if (this.onEvent) this.onEvent(ev);
    }
  }

  recordFailureOrThrottle({
    appName,
    reason = 'worker failure or registry throttle',
    failureCategory = 'INFRA_PRESSURE',
    concurrencyAction = null
  } = {}) {
    if (failureCategory === 'APP_DETERMINISTIC' || concurrencyAction === 'KEEP') {
      const ev = {
        type: 'DETERMINISTIC_FAILURE_IGNORED',
        from: this.currentLimit,
        to: this.currentLimit,
        reason: `Non-global failure (${appName || 'worker'}): ${reason}; keeping concurrency at ${this.currentLimit}`
      };
      this.events.push(ev);
      return;
    }
    this.throttledByInfra = true;
    this.consecutiveSuccesses = 0;
    if (this.currentLimit > this.minConcurrency) {
      const prev = this.currentLimit;
      const nextLimit =
        concurrencyAction === 'TRIM'
          ? Math.max(this.minConcurrency, Math.min(prev - 1, Math.floor(prev * 0.75)))
          : Math.max(this.minConcurrency, Math.floor(prev / 2));
      this.currentLimit = nextLimit;
      const ev = {
        type: 'THROTTLE_DOWN',
        from: prev,
        to: this.currentLimit,
        action: concurrencyAction || 'HALVE',
        reason: `Infra pressure backoff (${concurrencyAction || 'HALVE'}) triggered by ${appName || 'worker'}: ${reason}`
      };
      this.events.push(ev);
      if (this.onEvent) this.onEvent(ev);
    }
  }

  getSummary() {
    return {
      mode: this.initialHeadroom.mode,
      maxConcurrency: this.maxConcurrency,
      finalConcurrency: this.currentLimit,
      headroom: this.initialHeadroom,
      throttleDownCount: this.events.filter((e) => e.type === 'THROTTLE_DOWN' || e.type === 'HEADROOM_THROTTLE_DOWN').length,
      headroomThrottleCount: this.events.filter((e) => e.type === 'HEADROOM_THROTTLE_DOWN').length,
      deterministicFailuresIgnored: this.events.filter((e) => e.type === 'DETERMINISTIC_FAILURE_IGNORED').length,
      rampUpCount: this.events.filter((e) => e.type === 'RAMP_UP').length,
      events: this.events
    };
  }
}

/**
 * Synthesizes an upstream outcome record for every artifact produced by a completed wave worker,
 * so downstream consumers in subsequent waves know whether their upstream Parent BOM / library:
 * - `UPGRADED` (all CVEs cleared or parent bumped -> consumer can adopt the new version / bump parent & note upstream PR dependency)
 * - `BLOCKED_MAJOR` (Track D Major Upgrade pending -> consumer locks parent & uses compatibility-guarded tactical overrides)
 * - `BLOCKED_NO_FIX` (Track E / unpatched -> consumer locks parent & escalates)
 * - `FAILED` (upstream worker failed -> consumer switches to defensive tactical mode)
 */
export function synthesizeUpstreamOutcome(appResult, planNode) {
  const produces = planNode?.produces || [];
  if (produces.length === 0) return [];

  const outcomes = [];
  const allCves = appResult?.cves || [];
  const remaining = allCves.filter((c) => !c.cleared);

  let status = 'CLEAN_OR_UPGRADED';
  if (appResult?.status !== 'COMPLETED') {
    status = 'FAILED';
  } else if (remaining.some((c) => c.track === 'MAJOR_UPGRADE_DEEP_DIVE')) {
    status = 'BLOCKED_MAJOR';
  } else if (remaining.some((c) => c.track === 'NO_FIX_REMEDIATION_PLAN')) {
    status = 'BLOCKED_NO_FIX';
  } else if (allCves.some((c) => c.cleared)) {
    status = 'UPGRADED';
  }

  // Compute planned next patch version of the upstream corporate parent repo when it cleared all its CVEs
  const ownPomVersion = appResult?.bomSummary?.projectVersion || null;
  let plannedReleaseVersion = null;
  if (status === 'UPGRADED') {
    // Check if an explicit targetVersion was computed for the produced artifact, otherwise bump patch (e.g. 2.4.1 -> 2.4.2)
    const ownCveTarget = allCves.find((c) => produces.includes(c.packageKey) && c.targetVersion)?.targetVersion || null;
    if (ownCveTarget) {
      plannedReleaseVersion = ownCveTarget;
    } else if (ownPomVersion && /^\d+\.\d+\.\d+/.test(ownPomVersion)) {
      const parts = ownPomVersion.split('.');
      const patch = Number.parseInt(parts[2], 10);
      if (!Number.isNaN(patch)) {
        plannedReleaseVersion = `${parts[0]}.${parts[1]}.${patch + 1}`;
      }
    }
  }

  const fixedChildPackages = {};
  for (const c of allCves) {
    if (c.cleared && c.packageKey && c.targetVersion) {
      fixedChildPackages[c.packageKey] = c.targetVersion;
    }
  }

  for (const artifactKey of produces) {
    outcomes.push({
      artifactKey,
      upstreamRepoUrl: appResult.repoUrl,
      upstreamAppName: appResult.appName,
      status,
      currentVersion: ownPomVersion,
      plannedReleaseVersion,
      clearedCveIds: allCves.filter((c) => c.cleared).map((c) => c.cveId),
      openCveIds: remaining.map((c) => c.cveId),
      fixedChildPackages,
      upstreamReportPath: appResult.reviewReportPath || null,
      error: appResult.error || null
    });
  }
  return outcomes;
}

/**
 * Live Portfolio DAG Mutator (v5.0 Runtime Feedback-Aware Scheduling):
 * When an upstream Parent BOM or shared library diverges at runtime from its t=0 plan
 * (e.g., build failure, dynamic OODA Track C -> Track D escalation, partial Quick Wins, or explicit
 * `PIVOT_PORTFOLIO_DAG_MUTATION`), mutates downstream consumer strategies dynamically instead of
 * executing a stale compile-once static DAG.
 */
export function mutateDownstreamDagForUpstreamPivot({
  upstreamOutcome,
  coreResult = null,
  upstreamPivoted = false,
  downstreamRepoUrls = []
} = {}) {
  if (!upstreamOutcome || !upstreamPivoted) {
    return { outcome: upstreamOutcome, mutationRecord: null };
  }
  const explicitMut = Array.isArray(coreResult?.dagMutations) && coreResult.dagMutations.length > 0
    ? coreResult.dagMutations[coreResult.dagMutations.length - 1]
    : null;
  const escalatedCount = Array.isArray(coreResult?.escalatedTrackDCves) ? coreResult.escalatedTrackDCves.length : 0;

  let mutatedStatus = explicitMut?.newOutcomeStatus || upstreamOutcome.status;
  let downstreamStrategy = explicitMut?.downstreamStrategy || 'TACTICAL_COHESIVE_FAMILY_OVERRIDE';
  let plannedReleaseVersion = upstreamOutcome.plannedReleaseVersion;

  if (coreResult?.buildStatus === 'BUILD_FAILED' || coreResult?.buildStatus === 'BUILD_BLOCKED_QUARANTINE') {
    const alreadySynthesizedParentRelease =
      upstreamOutcome.status === 'UPGRADED' &&
      Boolean(upstreamOutcome.plannedReleaseVersion) &&
      (upstreamOutcome.clearedCveIds?.length || 0) > 0;
    const alreadyBlockedTrack =
      upstreamOutcome.status === 'BLOCKED_MAJOR' || upstreamOutcome.status === 'BLOCKED_NO_FIX';
    if (!explicitMut && (alreadySynthesizedParentRelease || alreadyBlockedTrack)) {
      return { outcome: upstreamOutcome, mutationRecord: null };
    }
    mutatedStatus = 'BLOCKED_UPSTREAM_BUILD_FAILED';
    downstreamStrategy = 'TACTICAL_COHESIVE_FAMILY_OVERRIDE';
    plannedReleaseVersion = null;
  } else if (escalatedCount > 0 && mutatedStatus === 'UPGRADED') {
    mutatedStatus = 'PIVOTED_TO_TRACK_D';
    downstreamStrategy = 'TACTICAL_COHESIVE_FAMILY_OVERRIDE';
    plannedReleaseVersion = null;
  } else if (coreResult?.buildStatus === 'BUILD_PASSED_PARTIAL_QUICK_WINS') {
    mutatedStatus = 'PARTIAL_UPSTREAM_QUICK_WINS';
    downstreamStrategy = 'ADOPT_PARTIAL_OR_TACTICAL_OVERRIDE';
  }

  const mutatedOutcome = {
    ...upstreamOutcome,
    status: mutatedStatus,
    plannedReleaseVersion,
    upstreamRuntimePivoted: true,
    downstreamStrategy,
    upstreamPivotRationale:
      explicitMut?.rationale ||
      `Upstream ${upstreamOutcome.upstreamAppName} runtime pass resulted in ${coreResult?.buildStatus || mutatedStatus} — mutated ${downstreamRepoUrls.length} downstream consumer(s) to ${downstreamStrategy}.`
  };

  const mutationRecord = {
    at: new Date().toISOString(),
    artifactKey: upstreamOutcome.artifactKey,
    upstreamAppName: upstreamOutcome.upstreamAppName,
    previousStatus: upstreamOutcome.status,
    mutatedStatus,
    downstreamStrategy,
    affectedDownstreamCount: downstreamRepoUrls.length,
    affectedDownstreamUrls: downstreamRepoUrls,
    rationale: mutatedOutcome.upstreamPivotRationale
  };

  return { outcome: mutatedOutcome, mutationRecord };
}

/**
 * Executes a wave of tasks using dynamic AIMD concurrency control — newly freed slots check
 * `controller.currentLimit` dynamically so mid-wave throttling takes effect immediately!
 */
export async function executeWaveWithAdaptiveConcurrency(items, workerFn, controller) {
  const results = new Array(items.length);
  let nextIdx = 0;
  let active = 0;

  return new Promise((resolve) => {
    const launch = () => {
      if (typeof controller.refreshFromHeadroom === 'function') {
        controller.refreshFromHeadroom();
      }
      while (active < controller.currentLimit && nextIdx < items.length) {
        const idx = nextIdx++;
        const item = items[idx];
        active++;
        Promise.resolve()
          .then(() => workerFn(item, idx))
          .then((res) => {
            results[idx] = res;
            const cls = classifyFailureKind(res || {});
            if (cls.category === 'INFRA_PRESSURE') {
              controller.recordFailureOrThrottle({
                appName: res?.appName || item?.appName,
                reason: cls.reason,
                failureCategory: 'INFRA_PRESSURE'
              });
            } else if (cls.category === 'APP_DETERMINISTIC') {
              controller.recordFailureOrThrottle({
                appName: res?.appName || item?.appName,
                reason: cls.reason,
                failureCategory: 'APP_DETERMINISTIC'
              });
            } else {
              controller.recordSuccess({ appName: res?.appName || item?.appName, durationMs: res?.durationMs });
            }
          })
          .catch((err) => {
            const cls = classifyFailureKind({ status: 'FAILED', error: err?.message });
            controller.recordFailureOrThrottle({
              appName: item?.appName,
              reason: err.message,
              failureCategory: cls.category === 'INFRA_PRESSURE' ? 'INFRA_PRESSURE' : 'APP_DETERMINISTIC'
            });
            results[idx] = {
              repoUrl: item?.repoUrl,
              appName: item?.appName,
              status: 'FAILED',
              error: err.message,
              cves: []
            };
          })
          .finally(() => {
            active--;
            if (nextIdx >= items.length && active === 0) {
              resolve(results);
            } else {
              launch();
            }
          });
      }
      if (items.length === 0) resolve([]);
    };

    launch();
  });
}

/**
 * SOTA 5-Lane Out-of-Order Pipelined Event-Driven DAG Scheduler:
 * - Lane 1 (`IO_ACQUIRE`): Speculatively pre-acquires BOTH lookahead Wave 0 queued repos AND blocked
 *   downstream repos so heavy build slots start with 0ms checkout latency.
 * - Lane 2 (`INTEL_DISCOVERY`): Overlapped with baseline builds or prefetched on bounded IQ/network lanes.
 * - Lane 3 (`CPU_BUILD_PATCH`): Runs native builds & minimal patches under CPU/RAM headroom + fixed AIMD
 *   (only INFRA_PRESSURE throttles concurrency; deterministic compile/quarantine failures never collapse throughput!),
 *   guarded by a per-app wall-clock `AbortController` watchdog (`appTimeoutMs`) and in-run deferred tail re-queue (`maxAppRetries`).
 * - Lane 4 (`POST_REMEDIATION_SCAN`): Decoupled concurrent lane (`postScanConcurrency`) that runs post-remediation
 *   SCA/Sonatype IQ scans, Track D/E deep dives, and report generation AFTER Lane 3 frees its heavy CPU/RAM build slot!
 * - Lane 5 (`PERSIST_AND_CLEANUP`): Persists results and runs workspace deletion in a non-blocking background pool
 *   (`cleanupConcurrency: 2`, cleanly drained before returning).
 */
export function extractCveAffinityKey(entry = {}) {
  const planNode = entry?.planNode || entry || {};
  const job = entry?.job || {};
  if (planNode.cveAffinityKey) return String(planNode.cveAffinityKey);
  if (job.cveAffinityKey) return String(job.cveAffinityKey);
  const rawCves = Array.isArray(job.cves) && job.cves.length > 0
    ? job.cves
    : Array.isArray(planNode.cves) && planNode.cves.length > 0
      ? planNode.cves
      : Array.isArray(planNode.cveIds) && planNode.cveIds.length > 0
        ? planNode.cveIds
        : [];
  const normalizedKeys = rawCves
    .map((c) => {
      if (typeof c === 'string') return c.trim().toUpperCase();
      return String(c?.cveId || c?.packageKey || '').trim().toUpperCase();
    })
    .filter(Boolean)
    .sort();
  if (normalizedKeys.length > 0) return normalizedKeys[0];
  return String(planNode.primaryCveId || planNode.primaryPackageKey || planNode.ecosystem || '').trim().toUpperCase();
}

export function buildCveAffinityCounts(entries = []) {
  const counts = new Map();
  for (const e of entries || []) {
    const k = extractCveAffinityKey(e);
    if (!k) continue;
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  return counts;
}

export function compareReadyEntriesWithCveAffinity(a, b, affinityCounts = null) {
  const cpDiff = (b.planNode.criticalPathDepth || 0) - (a.planNode.criticalPathDepth || 0);
  if (cpDiff !== 0) return cpDiff;
  // Combine SQLite Graph Risk Priority with bounded Anti-Starvation Priority Aging!
  const gpA = (a.planNode.graphPriorityScore || 0) + (a.planNode.agePriorityBonus || 0);
  const gpB = (b.planNode.graphPriorityScore || 0) + (b.planNode.agePriorityBonus || 0);
  if (gpB !== gpA) return gpB - gpA;
  const dsDiff = (b.planNode.downstreamCount || 0) - (a.planNode.downstreamCount || 0);
  if (dsDiff !== 0) return dsDiff;
  // Coarse 15s HEFT bucket (incorporating online EWMA duration feedback!) preserves long-pole-first
  // while batching sibling repos sharing the same primary CVE/library consecutively for KV-cache hits.
  const effHeftA = Math.max(a.planNode.heftRankMs || 0, a.planNode.dynamicHeftRankMs || 0);
  const effHeftB = Math.max(b.planNode.heftRankMs || 0, b.planNode.dynamicHeftRankMs || 0);
  const heftBucketA = Math.round(effHeftA / 15000);
  const heftBucketB = Math.round(effHeftB / 15000);
  if (heftBucketB !== heftBucketA) return heftBucketB - heftBucketA;
  const keyA = extractCveAffinityKey(a);
  const keyB = extractCveAffinityKey(b);
  if (keyA !== keyB) {
    const cntA = affinityCounts?.get(keyA) || 0;
    const cntB = affinityCounts?.get(keyB) || 0;
    if (cntB !== cntA) return cntB - cntA;
    if (keyA && !keyB) return -1;
    if (!keyA && keyB) return 1;
    return keyA.localeCompare(keyB);
  }
  const heftDiff = effHeftB - effHeftA;
  if (heftDiff !== 0) return heftDiff;
  return String(a.planNode.appName || '').localeCompare(String(b.planNode.appName || ''));
}

/**
 * Compacts a completed application result AFTER durable persistence to SQLite + disk bundles
 * on large portfolios (25+ repos), releasing multi-MB per-CVE `testPlan`, `iqDetail`, and
 * duplicated `detail`/`findings` blobs while preserving 100% of fields needed by executive
 * summaries, Excel exports, dashboards, and parent-BOM cohort leverage reports.
 */
export function slimAppResultForPortfolio(res) {
  if (!res || typeof res !== 'object') return res;
  const slimCve = (c) => {
    if (!c || typeof c !== 'object') return c;
    return {
      cveId: c.cveId || c.findingId || null,
      findingId: c.findingId || c.cveId || null,
      packageKey: c.packageKey || null,
      packageUrl: c.packageUrl || null,
      installedVersion: c.installedVersion || null,
      targetVersion: c.targetVersion || null,
      severity: c.severity || null,
      cvss: c.cvss ?? null,
      kev: Boolean(c.kev),
      epss: c.epss ?? null,
      cwe: c.cwe || null,
      track: c.track || null,
      status: c.status || null,
      cleared: Boolean(c.cleared),
      prReady: Boolean(c.prReady),
      reachability: c.reachability || null,
      blastRiskTier: c.blastRiskTier || null,
      blastScore: c.blastScore ?? null,
      confidenceScore: c.confidenceScore ?? null,
      ssvcDecision: c.ssvcDecision || null,
      subsumedByParent: Boolean(c.subsumedByParent),
      iqMinFixVersion: c.iqMinFixVersion || null,
      internalLatestMinorVersion: c.internalLatestMinorVersion || null,
      internalLatestMajorVersion: c.internalLatestMajorVersion || null,
      externalLatestMinorVersion: c.externalLatestMinorVersion || null,
      externalLatestMajorVersion: c.externalLatestMajorVersion || null,
      externalMinorPackageUrl: c.externalMinorPackageUrl || null,
      externalMajorPackageUrl: c.externalMajorPackageUrl || null,
      externalFixVersion: c.externalFixVersion || null,
      externalFixUrl: c.externalFixUrl || null,
      externalFixRecordOnly: Boolean(c.externalFixRecordOnly),
      externalTierCategory: c.externalTierCategory || null,
      sonatypeIqReport: c.sonatypeIqReport || c.iqReportUrl || null,
      deepDivePath: c.deepDivePath || null,
      proposalPath: c.proposalPath || null,
      vexPath: c.vexPath || null
    };
  };
  const compactCves = Array.isArray(res.cves) ? res.cves.map(slimCve) : undefined;
  return {
    applicationId: res.applicationId || res.appName || null,
    appName: res.appName || res.applicationId || null,
    repoUrl: res.repoUrl || res.gitRepoUrl || null,
    gitRepoUrl: res.gitRepoUrl || res.repoUrl || null,
    ecosystem: res.ecosystem || null,
    branch: res.branch || null,
    waveIndex: res.waveIndex ?? 0,
    status: res.status || 'COMPLETED',
    buildStatus: res.buildStatus || null,
    buildVerified: Boolean(res.buildVerified),
    deadLettered: Boolean(res.deadLettered),
    casCacheHit: Boolean(res.casCacheHit),
    durationMs: res.durationMs ?? 0,
    quickWinCount: res.quickWinCount ?? 0,
    scrutinyCount: res.scrutinyCount ?? 0,
    reviewReportPath: res.reviewReportPath || null,
    evidenceBundleDir: res.evidenceBundleDir || null,
    iqReportUrl: res.iqReportUrl || null,
    postIqReportUrl: res.postIqReportUrl || null,
    bomSummary: res.bomSummary ? { parent: res.bomSummary.parent || null, parentReleaseContext: res.bomSummary.parentReleaseContext || null } : null,
    postRemediationScan: res.postRemediationScan
      ? { executed: Boolean(res.postRemediationScan.executed), skipped: Boolean(res.postRemediationScan.skipped), source: res.postRemediationScan.source || null }
      : null,
    error: res.error || null,
    ...(compactCves ? { cves: compactCves } : {}),
    _compacted: true
  };
}

export async function executeDagWithAdaptiveConcurrency({
  executionPlan,
  itemsByRepoUrl,
  workerFn,
  postScanFn = null,
  persistFn = null,
  compactResultFn = null,
  cleanupFn = null,
  controller,
  verifyBuild = true,
  speculativeAcquireFn = null,
  speculativePreWarmFn = null,
  maxSpeculativeIo = null,
  postScanConcurrency = null,
  cleanupConcurrency = 8,
  enableDynamicCohortGate = true,
  cohortCanaryThreshold = 5,
  cohortMaxCanaries = 4,
  appTimeoutMs = 0,
  maxAppRetries = 0,
  retryBackoffMs = 2000,
  retryStrategist = null,
  onDeadLetter = null,
  onAgentWakeEvent = null,
  distributedQueue = null,
  watchdogLedger = null,
  watchdogWorkflowId = null,
  enableWatchdog = true,
  watchdogOptions = null,
  watchdogSupervisor = null,
  watchdogDiskProbe = null,
  watchdogDiskProbePath = null,
  watchdogHealthProbe = null,
  watchdogNowFn = null,
  onWatchdogEvent = null,
  onWatchdogReady = null,
  progress = null
}) {
  const allNodes = [];
  const nodeByRepoUrl = new Map();
  for (const w of executionPlan.waves || []) {
    for (const r of w.repos || []) {
      const job = itemsByRepoUrl.get(r.repoUrl);
      if (!job) continue;
      const entry = { planNode: r, job, waveIndex: w.waveIndex };
      allNodes.push(entry);
      nodeByRepoUrl.set(r.repoUrl, entry);
    }
  }
  if (allNodes.length === 0) {
    return {
      results: [],
      upstreamOutcomes: {},
      waveTelemetry: [],
      schedulingMode: 'EVENT_DRIVEN_DAG',
      workStealingMode: distributedQueue ? 'DISTRIBUTED_SQLITE_PULL_WORK_STEALING' : 'MULTI_LANE_WORK_STEALING',
      workStealingSummary: new WorkStealingQueuePool().getMetrics(),
      distributedWorkStealingSummary: null,
      pipelineMode: typeof postScanFn === 'function' ? 'FIVE_LANE_PIPELINED_DAG' : 'EVENT_DRIVEN_DAG',
      barrierStallsAvoided: 0,
      speculativePrefetchedCount: 0,
      postScanOverlaps: 0,
      deferredRetriesAttempted: 0,
      deferredRetriesRecovered: 0,
      appTimeouts: 0
    };
  }

  const brokenSet = new Set(
    (executionPlan.brokenCycleEdges || []).map((e) => `${e.upstreamRepoUrl}=>${e.downstreamRepoUrl}`)
  );
  const inDegree = new Map();
  const downstreamAdj = new Map();
  for (const entry of allNodes) {
    inDegree.set(entry.planNode.repoUrl, 0);
    downstreamAdj.set(entry.planNode.repoUrl, []);
  }
  for (const e of executionPlan.edges || []) {
    if (brokenSet.has(`${e.upstreamRepoUrl}=>${e.downstreamRepoUrl}`)) continue;
    if (!nodeByRepoUrl.has(e.upstreamRepoUrl) || !nodeByRepoUrl.has(e.downstreamRepoUrl)) continue;
    downstreamAdj.get(e.upstreamRepoUrl).push(e.downstreamRepoUrl);
    inDegree.set(e.downstreamRepoUrl, (inDegree.get(e.downstreamRepoUrl) || 0) + 1);
  }

  const clockNow = typeof watchdogNowFn === 'function' ? watchdogNowFn : () => Date.now();
  const workPool = new WorkStealingQueuePool({ nowFn: clockNow });
  const cohortGate =
    enableDynamicCohortGate && !distributedQueue
      ? new DynamicParentCohortGate({ canaryThreshold: cohortCanaryThreshold, maxCanaries: cohortMaxCanaries })
      : null;
  const blockedDownstream = [];
  const runtimeProducerIndex = new Map(); // artifactKeyLower -> repoUrl
  const runtimeConsumedByUrl = new Map(); // repoUrl -> Map<artifactKeyLower, edgeType>
  for (const entry of allNodes) {
    for (const prod of entry.planNode.produces || []) {
      const k = String(prod || '').trim().toLowerCase();
      if (k && !runtimeProducerIndex.has(k)) runtimeProducerIndex.set(k, entry.planNode.repoUrl);
    }
    const cMap = new Map();
    for (const u of entry.planNode.upstreamDeps || []) {
      const k = String(u?.artifactKey || '').trim().toLowerCase();
      if (k) cMap.set(k, u.edgeType || 'PARENT_POM');
    }
    runtimeConsumedByUrl.set(entry.planNode.repoUrl, cMap);
  }

  const initialReady = [];
  if (!distributedQueue) {
    for (const entry of allNodes) {
      if ((inDegree.get(entry.planNode.repoUrl) || 0) === 0) {
        initialReady.push(entry);
      } else {
        blockedDownstream.push(entry);
      }
    }
    if (cohortGate && initialReady.length > 0) {
      const { immediate } = cohortGate.partitionReadyBatch(initialReady);
      for (const e of immediate) {
        workPool.push(e, e._cohortRole === 'CANARY' ? { lane: WORK_STEALING_LANES.CRITICAL_BOM } : {});
      }
    } else {
      for (const e of initialReady) workPool.push(e);
    }
  }

  const controlPlane = new SchedulerControlPlane({
    speculativePrefetchEnabled: typeof speculativeAcquireFn === 'function',
    nowFn: clockNow
  });

  const makeReadyComparator = () => {
    const affinityCounts = buildCveAffinityCounts(workPool.getAllReady());
    const defaultReadyCmp = (a, b) => compareReadyEntriesWithCveAffinity(a, b, affinityCounts);
    return (a, b) => controlPlane.compareReadyEntries(a, b, defaultReadyCmp);
  };
  const sortReady = () => {
    workPool.applyDynamicRescoring({ nowMs: clockNow() });
    workPool.sortAll(makeReadyComparator());
  };
  sortReady();

  const resultsByRepoUrl = new Map();
  const activeStartByUrl = new Map();
  const unblockedUpstreams = new Set();
  const runtimeDagMutations = [];
  let runtimeDagEdgesDiscovered = 0;
  let splitPhasePreWarmedCount = 0;
  let elasticLaneAdjustments = 0;

  // Bounded cycle check over live `downstreamAdj` before wiring a newly discovered mid-flight edge
  const hasDirectedPath = (fromUrl, targetUrl) => {
    if (fromUrl === targetUrl) return true;
    const seen = new Set([fromUrl]);
    const q = [fromUrl];
    let head = 0;
    while (head < q.length && seen.size <= 500) {
      const cur = q[head++];
      for (const nxt of downstreamAdj.get(cur) || []) {
        if (nxt === targetUrl) return true;
        if (!seen.has(nxt)) {
          seen.add(nxt);
          q.push(nxt);
        }
      }
    }
    return false;
  };

  const wireRuntimeEdgeIfSafe = (upUrl, dsUrl, artifactKey, edgeType) => {
    if (!upUrl || !dsUrl || upUrl === dsUrl) return false;
    if (unblockedUpstreams.has(upUrl)) return false;
    if (activeStartByUrl.has(dsUrl) || resultsByRepoUrl.has(dsUrl)) return false;
    const existingAdj = downstreamAdj.get(upUrl) || [];
    if (existingAdj.includes(dsUrl)) return false;
    if (hasDirectedPath(dsUrl, upUrl)) return false; // Prevent cycles!

    const upEntry = nodeByRepoUrl.get(upUrl);
    const dsEntry = nodeByRepoUrl.get(dsUrl);
    if (!upEntry || !dsEntry) return false;

    existingAdj.push(dsUrl);
    downstreamAdj.set(upUrl, existingAdj);
    inDegree.set(dsUrl, (inDegree.get(dsUrl) || 0) + 1);
    upEntry.planNode.downstreamCount = (upEntry.planNode.downstreamCount || 0) + 1;
    upEntry.planNode.isParentOrBomRepo = true;
    if (!Array.isArray(dsEntry.planNode.upstreamDeps)) dsEntry.planNode.upstreamDeps = [];
    if (!dsEntry.planNode.upstreamDeps.some((u) => u.upstreamRepoUrl === upUrl)) {
      dsEntry.planNode.upstreamDeps.push({
        upstreamAppName: upEntry.planNode.appName,
        upstreamRepoUrl: upUrl,
        artifactKey,
        edgeType: edgeType || 'MAVEN_PARENT_POM'
      });
    }

    // Move unstarted queued consumer out of workPool into blockedDownstream & promote producer to CRITICAL_BOM!
    const removed = workPool.removeByRepoUrl(dsUrl);
    if (removed && !blockedDownstream.includes(dsEntry)) {
      blockedDownstream.push(dsEntry);
    }
    workPool.promoteToCriticalBom(upUrl);
    runtimeDagEdgesDiscovered += 1;
    runtimeDagMutations.push({
      at: new Date(clockNow()).toISOString(),
      type: 'RUNTIME_DAG_EDGE_DISCOVERED',
      upstreamRepoUrl: upUrl,
      downstreamRepoUrl: dsUrl,
      artifactKey,
      edgeType: edgeType || 'MAVEN_PARENT_POM'
    });
    return true;
  };

  const registerDiscoveredManifestGraph = (target, probed) => {
    if (!probed || distributedQueue) return;
    const url = target.planNode.repoUrl;
    let mutated = false;

    // 1. Register newly discovered produced artifacts & wire any waiting/queued unstarted consumers behind this producer!
    for (const p of probed.produces || []) {
      const k = String(p?.artifactKey || '').trim().toLowerCase();
      if (!k) continue;
      if (!Array.isArray(target.planNode.produces)) target.planNode.produces = [];
      if (!target.planNode.produces.some((x) => String(x).toLowerCase() === k)) {
        target.planNode.produces.push(p.artifactKey);
      }
      if (!runtimeProducerIndex.has(k)) {
        runtimeProducerIndex.set(k, url);
        for (const [otherUrl, consumedMap] of runtimeConsumedByUrl.entries()) {
          if (otherUrl !== url && consumedMap.has(k)) {
            if (wireRuntimeEdgeIfSafe(url, otherUrl, p.artifactKey, consumedMap.get(k))) {
              mutated = true;
            }
          }
        }
      }
    }

    // 2. Register newly discovered consumed parent/BOM/internal dependencies & wire behind active/queued producers!
    const myConsumed = runtimeConsumedByUrl.get(url) || new Map();
    runtimeConsumedByUrl.set(url, myConsumed);
    for (const c of probed.consumes || []) {
      const k = String(c?.artifactKey || '').trim().toLowerCase();
      if (!k) continue;
      if (!myConsumed.has(k)) myConsumed.set(k, c.edgeType || 'MAVEN_PARENT_POM');
      if (c.edgeType === 'MAVEN_PARENT_POM' && !target.planNode.parentKey) {
        target.planNode.parentKey = c.artifactKey;
        target.planNode.parentVersion = c.version || 'unknown';
      }
      const prodUrl = runtimeProducerIndex.get(k);
      if (prodUrl && prodUrl !== url) {
        if (wireRuntimeEdgeIfSafe(prodUrl, url, c.artifactKey, c.edgeType)) {
          mutated = true;
        }
      }
    }

    if (mutated) {
      workPool.rebalance(makeReadyComparator());
    }
  };

  // Lane 1 (IO_ACQUIRE): Eager elastic speculative lookahead + Split-Phase Pre-Warm for blocked downstream repos!
  const speculativePromises = new Map();
  const speculativeAcquiredUrls = new Set();
  let speculativePrefetchedCount = 0;
  let bufferedUnconsumedClones = 0;
  let specLimit = Math.max(
    1,
    Number(maxSpeculativeIo) || Math.max(12, Math.min(32, (controller.maxConcurrency || 8) * 2))
  );
  let maxBufferedClones = Math.max(specLimit, (controller.maxConcurrency || 8) * 3);
  let activeSpecIo = 0;

  const pumpSpeculativeAcquire = () => {
    if (distributedQueue) return; // Distributed workers pull dynamically; never pre-clone unclaimed items
    if (typeof speculativeAcquireFn !== 'function' || !controlPlane.speculativePrefetchEnabled) return;
    // Prioritize work-stealing ready lanes first, then blockedDownstream & cohort-gated consumers (Split-Phase Pre-Warm!)
    const gatedCohortList = cohortGate ? cohortGate.getAllGatedEntries() : [];
    const candidates = [...workPool.getAllReady(), ...blockedDownstream, ...gatedCohortList];
    for (const target of candidates) {
      if (activeSpecIo >= specLimit) break;
      if (bufferedUnconsumedClones + activeSpecIo >= maxBufferedClones) break;
      const url = target.planNode.repoUrl;
      if (speculativeAcquiredUrls.has(url) || speculativePromises.has(url)) continue;
      if (activeStartByUrl.has(url) || resultsByRepoUrl.has(url)) continue;
      speculativeAcquiredUrls.add(url);
      activeSpecIo += 1;
      const isBlockedOrGated =
        blockedDownstream.includes(target) || target._cohortRole === 'FLOOD_MEMBER';
      const p = Promise.resolve()
        .then(() => speculativeAcquireFn(target))
        .then(async (acq) => {
          if (acq) {
            speculativePrefetchedCount += 1;
            bufferedUnconsumedClones += 1;
            // Probe manifest graph mid-flight: refines ecosystem/RAM AND wires newly discovered parent/BOM DAG edges!
            if (acq.repoDir) {
              try {
                const probed = inspectRepoManifestGraph(acq.repoDir, {
                  repoUrl: url,
                  appName: target.planNode.appName
                });
                if (target.planNode.ecosystem === 'unknown' && probed.ecosystem && probed.ecosystem !== 'unknown') {
                  target.planNode.ecosystem = probed.ecosystem;
                  target.planNode.estimatedMemoryMb = estimateWorkerMemoryMb(probed.ecosystem, verifyBuild);
                  target.planNode.isParentOrBomRepo = target.planNode.isParentOrBomRepo || probed.isParentOrBomRepo;
                  workPool.rebalance(makeReadyComparator());
                }
                registerDiscoveredManifestGraph(target, probed);
              } catch {
                // non-fatal
              }
            }
            // Split-Phase Pre-Warm: while blocked downstream/cohort consumers wait for their parent/Canaries,
            // execute read-only Phase-A prep (IQ discovery, code-graph indexing, .m2 warmup) on idle lanes!
            if (
              typeof speculativePreWarmFn === 'function' &&
              (isBlockedOrGated || blockedDownstream.includes(target))
            ) {
              try {
                const preWarmed = await speculativePreWarmFn({ entry: target, acquired: acq });
                if (preWarmed != null) {
                  acq.preWarmed = preWarmed;
                  splitPhasePreWarmedCount += 1;
                }
              } catch {
                // non-fatal; Lane 3 falls back to normal prep
              }
            }
          }
          return acq;
        })
        .catch(() => null)
        .finally(() => {
          activeSpecIo = Math.max(0, activeSpecIo - 1);
          pumpSpeculativeAcquire();
        });
      speculativePromises.set(url, p);
    }
  };
  pumpSpeculativeAcquire();

  // Lane 4 (POST_REMEDIATION_SCAN): Eager elastic decoupled lane (dynamically resizable by Watchdog!)
  let effectivePostScanLimit = Math.max(
    1,
    Number(postScanConcurrency) || Math.max(12, Math.min(32, (controller.maxConcurrency || 8) * 2))
  );
  const postScanQueue = [];
  let activePostScans = 0;
  let peakPostScans = 0;
  let postScanOverlaps = 0;

  // Lane 5 (PERSIST_AND_CLEANUP): Non-blocking background workspace cleanup pool (drained cleanly on exit)
  const cleanupPool = createBackgroundPool(cleanupConcurrency);

  const upstreamOutcomes = {};
  const retryAttemptsByUrl = new Map();
  const retryHistoryByUrl = new Map();
  const timeoutOverrideByUrl = new Map();
  const preferLowConcurrencyByUrl = new Set();
  const pendingRetryTimers = new Set();
  const deadLetters = [];
  const effectiveStrategist =
    retryStrategist ||
    new AdaptiveRetryStrategist({
      maxAppRetries,
      retryBackoffScale: retryBackoffMs < 500 ? Math.max(0.01, retryBackoffMs / 1000) : 1
    });
  const waveStats = new Map();
  for (const w of executionPlan.waves || []) {
    waveStats.set(w.waveIndex, {
      waveIndex: w.waveIndex,
      label: w.label,
      repoCount: 0,
      apps: [],
      effectiveConcurrency: w.recommendedConcurrency,
      startTime: null,
      endTime: null,
      succeeded: 0,
      failed: 0,
      propagatedArtifacts: []
    });
  }

  let active = 0;
  let activeMemMb = 0;
  const activeByEcosystem = new Map();
  const activeByLane = Object.fromEntries(Object.values(WORK_STEALING_LANES).map((l) => [l, 0]));
  const freedWorkerLanes = [];
  let tailBoostActive = false;
  let finalizedCount = 0;
  let activeWave0Count = 0;
  let barrierStallsAvoided = 0;
  let deferredRetriesAttempted = 0;
  let deferredRetriesRecovered = 0;
  let appTimeouts = 0;
  let resolved = false;
  let watchdog = null;

  // Distributed SQLite pull-based work-stealing runtime state (ZERO static upfront sharding!)
  let distributedQueueDrained = false;
  let distributedPollTimer = null;
  let distributedClaimedByMe = 0;
  let distributedStolenByMe = 0;
  const distributedLeaseTimers = new Map();

  const startDistributedLeaseHeartbeat = (workKey) => {
    if (!distributedQueue || typeof distributedQueue.renewLease !== 'function') return;
    if (distributedLeaseTimers.has(workKey)) return;
    const leaseMs = Math.max(3000, Number(distributedQueue.leaseMs) || 120_000);
    const renewEveryMs = Math.max(500, Math.floor(leaseMs / 3));
    const t = setInterval(() => {
      try {
        distributedQueue.renewLease(workKey);
      } catch {
        // best-effort lease heartbeat
      }
    }, renewEveryMs);
    if (typeof t.unref === 'function') t.unref();
    distributedLeaseTimers.set(workKey, t);
  };

  const stopDistributedLeaseHeartbeat = (workKey) => {
    const t = distributedLeaseTimers.get(workKey);
    if (t) {
      clearInterval(t);
      distributedLeaseTimers.delete(workKey);
    }
  };

  return new Promise((resolve) => {
    const checkAllDone = () => {
      const workFinished = distributedQueue
        ? distributedQueueDrained && !distributedPollTimer && workPool.size === 0
        : finalizedCount >= allNodes.length;
      if (
        !resolved &&
        workFinished &&
        active === 0 &&
        activePostScans === 0 &&
        postScanQueue.length === 0 &&
        pendingRetryTimers.size === 0
      ) {
        resolved = true;
        if (distributedPollTimer) {
          clearTimeout(distributedPollTimer);
          distributedPollTimer = null;
        }
        for (const t of distributedLeaseTimers.values()) clearInterval(t);
        distributedLeaseTimers.clear();
        const watchdogSummary = watchdog ? watchdog.stop() : null;
        cleanupPool.drain().then(() => {
          const orderedResults = distributedQueue
            ? Array.from(resultsByRepoUrl.values())
            : allNodes.map((n) => resultsByRepoUrl.get(n.planNode.repoUrl));
          const waveTelemetry = Array.from(waveStats.values())
            .filter((w) => w.repoCount > 0)
            .map((w) => ({
              waveIndex: w.waveIndex,
              label: w.label,
              repoCount: w.repoCount,
              apps: w.apps,
              effectiveConcurrency: w.effectiveConcurrency,
              durationMs: w.startTime != null && w.endTime != null ? Math.max(0, w.endTime - w.startTime) : 0,
              succeeded: w.succeeded,
              failed: w.failed,
              propagatedArtifacts: w.propagatedArtifacts
            }));
          resolve({
            results: orderedResults,
            upstreamOutcomes,
            waveTelemetry,
            schedulingMode: 'EVENT_DRIVEN_DAG',
            workStealingMode: distributedQueue ? 'DISTRIBUTED_SQLITE_PULL_WORK_STEALING' : 'MULTI_LANE_WORK_STEALING',
            workStealingSummary: workPool.getMetrics({ activeByLane }),
            distributedWorkStealingSummary: distributedQueue
              ? {
                  workerId: distributedQueue.workerId || null,
                  workflowId: distributedQueue.workflowId || null,
                  claimedByWorker: distributedClaimedByMe,
                  stolenByWorker: distributedStolenByMe,
                  queueStats: typeof distributedQueue.getStats === 'function' ? distributedQueue.getStats() : null
                }
              : null,
            pipelineMode: typeof postScanFn === 'function' ? 'FIVE_LANE_PIPELINED_DAG' : 'EVENT_DRIVEN_DAG',
            barrierStallsAvoided,
            speculativePrefetchedCount,
            speculativeIoLimit: specLimit,
            postScanOverlaps,
            peakPostScans,
            postScanLimit: effectivePostScanLimit,
            deferredRetriesAttempted,
            deferredRetriesRecovered,
            appTimeouts,
            deadLetterCount: deadLetters.length,
            deadLetters,
            retryStrategySummary: effectiveStrategist.getSummary(),
            watchdogSummary,
            dagMutations: runtimeDagMutations,
            runtimeDagEdgesDiscovered,
            splitPhasePreWarmedCount,
            cohortGateSummary: cohortGate ? cohortGate.getMetrics() : null,
            elasticLaneAdjustments,
            cleanupPoolStats: cleanupPool.getStats()
          });
        });
      }
    };

    const completeAppFinal = async (entry, ws, finalRes, cleanupPayload = null) => {
      if (ws) {
        ws.endTime = Date.now();
        if (finalRes?.status === 'COMPLETED') ws.succeeded += 1;
        else ws.failed += 1;
      }
      if (typeof persistFn === 'function') {
        try {
          await persistFn({ ...entry, result: finalRes });
        } catch {
          // Best-effort persist error should not deadlock DAG completion
        }
      }
      if (distributedQueue) {
        stopDistributedLeaseHeartbeat(entry.planNode.repoUrl);
        try {
          distributedQueue.complete(entry.planNode.repoUrl, {
            status: finalRes?.status === 'FAILED' ? 'FAILED' : 'COMPLETED'
          });
        } catch {
          // best-effort completion ack
        }
      }
      // Compact retained in-memory result AFTER durable persistence on large portfolios (>= 25 apps)
      // to keep V8 heap bounded across 400+ repos without losing a single byte on disk or SQLite!
      const retainedRes =
        typeof compactResultFn === 'function' && (allNodes.length >= 25 || process.env.FOSS_COMPACT_PORTFOLIO_RESULTS === 'true')
          ? compactResultFn(finalRes)
          : finalRes;
      resultsByRepoUrl.set(entry.planNode.repoUrl, retainedRes);
      if (typeof cleanupFn === 'function' && cleanupPayload) {
        cleanupPool.submit(() => cleanupFn(cleanupPayload));
      }
      finalizedCount += 1;
      if (distributedQueue && !resolved) {
        launch();
      }
      checkAllDone();
    };

    const pumpPostScans = () => {
      while (activePostScans < effectivePostScanLimit && postScanQueue.length > 0) {
        const task = postScanQueue.shift();
        activePostScans += 1;
        peakPostScans = Math.max(peakPostScans, activePostScans);
        // Track whenever a Lane 4 post-remediation scan overlaps concurrently with a Lane 3 CPU build!
        if (active > 0) {
          postScanOverlaps += 1;
        }
        Promise.resolve()
          .then(() => postScanFn(task))
          .then(
            (finalRes) => {
              const merged = finalRes || task.coreResult;
              if (task.coreResult && merged && merged !== task.coreResult) {
                if (task.coreResult.deadLettered) merged.deadLettered = true;
                if (task.coreResult.dlqRecord && !merged.dlqRecord) merged.dlqRecord = task.coreResult.dlqRecord;
                if (task.coreResult.failurePattern && !merged.failurePattern) merged.failurePattern = task.coreResult.failurePattern;
                if (task.coreResult.retryAttempts != null && merged.retryAttempts == null) {
                  merged.retryAttempts = task.coreResult.retryAttempts;
                }
                if (task.coreResult.retryHistory && !merged.retryHistory) merged.retryHistory = task.coreResult.retryHistory;
              }
              return { finalRes: merged, err: null };
            },
            (err) => ({
              finalRes: {
                ...(task.coreResult || {}),
                postScanError: err.message
              },
              err
            })
          )
          .then(({ finalRes }) => completeAppFinal(task.entry, task.ws, finalRes, task.cleanupPayload))
          .finally(() => {
            activePostScans = Math.max(0, activePostScans - 1);
            pumpPostScans();
            checkAllDone();
          });
      }
    };

    const unblockDownstream = (entry, coreResult, ws) => {
      const upUrl = entry.planNode.repoUrl;
      if (unblockedUpstreams.has(upUrl)) return;
      unblockedUpstreams.add(upUrl);

      if (entry.planNode.downstreamCount > 0) {
        const synthesized = synthesizeUpstreamOutcome(coreResult, entry.planNode);
        const upstreamPivoted =
          Boolean(coreResult?.dagMutations?.length) ||
          Boolean(coreResult?.escalatedTrackDCves?.length) ||
          coreResult?.buildStatus === 'BUILD_FAILED' ||
          coreResult?.buildStatus === 'BUILD_BLOCKED_QUARANTINE' ||
          coreResult?.buildStatus === 'BUILD_PASSED_PARTIAL_QUICK_WINS';

        for (const out of synthesized) {
          const mutated = mutateDownstreamDagForUpstreamPivot({
            upstreamOutcome: out,
            coreResult,
            upstreamPivoted,
            downstreamRepoUrls: downstreamAdj.get(upUrl) || []
          });
          upstreamOutcomes[out.artifactKey.toLowerCase()] = mutated.outcome;
          if (mutated.mutationRecord) {
            runtimeDagMutations.push(mutated.mutationRecord);
          }
          if (ws) {
            ws.propagatedArtifacts.push(
              `${out.artifactKey}:${mutated.outcome.status}${mutated.outcome.plannedReleaseVersion ? `->${mutated.outcome.plannedReleaseVersion}` : ''}`
            );
          }
        }
      }

      if (!distributedQueue) {
        const newlyReady = [];
        const unblockedApps = [];
        for (const dsUrl of downstreamAdj.get(upUrl) || []) {
          const nextDeg = Math.max(0, (inDegree.get(dsUrl) || 1) - 1);
          inDegree.set(dsUrl, nextDeg);
          if (nextDeg === 0) {
            const dsEntry = nodeByRepoUrl.get(dsUrl);
            const bIdx = blockedDownstream.indexOf(dsEntry);
            if (bIdx !== -1) blockedDownstream.splice(bIdx, 1);
            newlyReady.push(dsEntry);
            unblockedApps.push(dsEntry.job.appName);
          }
        }
        if (newlyReady.length > 0) {
          if (cohortGate) {
            const { immediate, gated } = cohortGate.partitionReadyBatch(newlyReady);
            for (const e of immediate) {
              workPool.push(e, e._cohortRole === 'CANARY' ? { lane: WORK_STEALING_LANES.CRITICAL_BOM } : {});
            }
            for (const g of gated) {
              if (g._cohortCircuitBroken) {
                const gWs = waveStats.get(g.waveIndex);
                void completeAppFinal(g, gWs, {
                  repoUrl: g.planNode.repoUrl,
                  appName: g.job.appName,
                  status: 'COHORT_CIRCUIT_BROKEN',
                  buildStatus: 'COHORT_CIRCUIT_BROKEN',
                  buildVerified: false,
                  error: g._cohortBreakReason || 'Parent cohort circuit-broken by Canary failures',
                  cves: []
                });
              }
            }
          } else {
            for (const e of newlyReady) workPool.push(e);
          }
          sortReady();
          pumpSpeculativeAcquire();
          if (progress && unblockedApps.length > 0) {
            const firstArtifact = (entry.planNode.produces || [])[0] || entry.job.appName;
            const upOut = upstreamOutcomes[String(firstArtifact).toLowerCase()];
            progress.dagUnblocked({
              upstreamAppName: entry.job.appName,
              artifactKey: firstArtifact,
              status: upOut?.status || 'COMPLETED',
              plannedReleaseVersion: upOut?.plannedReleaseVersion || null,
              unblockedApps
            });
          }
        }
      }
    };

    const forceUnblockStalledUpstream = ({ upstreamRepoUrl, fallbackStatus = 'BLOCKED_UPSTREAM_TACTICAL_OVERRIDE', rationale = '' }) => {
      const entry = nodeByRepoUrl.get(upstreamRepoUrl);
      if (!entry || unblockedUpstreams.has(upstreamRepoUrl)) return;
      const syntheticRes = {
        repoUrl: upstreamRepoUrl,
        appName: entry.job.appName,
        status: fallbackStatus,
        buildStatus: fallbackStatus,
        buildVerified: false,
        cves: [],
        watchdogUnblockRationale: rationale
      };
      const ws = waveStats.get(entry.waveIndex);
      unblockDownstream(entry, syntheticRes, ws);
    };

    let baselineAvailMemMb = controller?.initialHeadroom?.availableForWorkersMb ?? Infinity;

    const launch = () => {
      if (controlPlane.isLaunchPaused()) return;
      const sample =
        typeof controller.refreshFromHeadroom === 'function' ? controller.refreshFromHeadroom() : null;
      const liveAvailMemMb = sample?.availableForWorkersMb ?? Infinity;
      if (Number.isFinite(liveAvailMemMb)) {
        baselineAvailMemMb = Number.isFinite(baselineAvailMemMb)
          ? Math.max(baselineAvailMemMb, liveAvailMemMb)
          : liveAvailMemMb;
      }
      const effectiveGlobalLimit = controlPlane.getEffectiveGlobalLimit(controller.currentLimit);

      while (active < effectiveGlobalLimit && !controlPlane.isLaunchPaused()) {
        // Multi-Lane Work-Stealing pick (or Distributed SQLite dynamic pull-and-steal!)
        // Respects per-ecosystem caps, OOM isolation, and remaining RAM headroom without double-counting JVM memory!
        const halfLimit = Math.max(1, Math.ceil(effectiveGlobalLimit / 2));
        const effectiveRemainingMemMb = Number.isFinite(liveAvailMemMb)
          ? Math.min(liveAvailMemMb, Math.max(0, baselineAvailMemMb - activeMemMb))
          : Infinity;
        const canRunEntry = (cand) => {
          const eco = String(cand.planNode.ecosystem || 'unknown').toLowerCase();
          const ecoCap = controlPlane.getEffectiveEcosystemCap(eco);
          const ecoActive = activeByEcosystem.get(eco) || 0;
          if (ecoActive >= ecoCap) return false;
          if (active > 0) {
            if (preferLowConcurrencyByUrl.has(cand.planNode.repoUrl) && active >= halfLimit) {
              return false;
            }
            if (Number.isFinite(effectiveRemainingMemMb)) {
              const need = cand.planNode.estimatedMemoryMb || estimateWorkerMemoryMb(cand.planNode.ecosystem, verifyBuild);
              if (need > effectiveRemainingMemMb) return false;
            }
          }
          return true;
        };

        const preferredLane = freedWorkerLanes.length > 0 ? freedWorkerLanes.shift() : null;
        let picked =
          workPool.size > 0
            ? workPool.popOrSteal({
                preferredLane,
                canRunFn: canRunEntry,
                preferLowMemSteal: active > 0 && Number.isFinite(effectiveRemainingMemMb)
              })
            : null;

        // Distributed SQLite pull-based work-stealing when local pool has no queued retry/item
        if (!picked && distributedQueue) {
          const claimed =
            typeof distributedQueue.claimNext === 'function'
              ? distributedQueue.claimNext({ preferredLane })
              : null;
          if (claimed && nodeByRepoUrl.has(claimed.workKey)) {
            const claimedEntry = nodeByRepoUrl.get(claimed.workKey);
            distributedClaimedByMe += 1;
            if (claimed.stolen) distributedStolenByMe += 1;
            startDistributedLeaseHeartbeat(claimed.workKey);
            picked = {
              entry: claimedEntry,
              lane: claimed.lane || claimedEntry._workStealingLane || WORK_STEALING_LANES.JVM_HEAVY,
              stolen: Boolean(claimed.stolen),
              stolenFrom: claimed.stolenFrom || null
            };
          } else {
            const qStats = typeof distributedQueue.getStats === 'function' ? distributedQueue.getStats() : null;
            if (!qStats || ((qStats.pending || 0) === 0 && (qStats.claimed || 0) === 0)) {
              distributedQueueDrained = true;
            } else if (!distributedPollTimer && !resolved) {
              const pollMs = Math.max(15, Number(distributedQueue.pollIntervalMs) || 40);
              distributedPollTimer = setTimeout(() => {
                distributedPollTimer = null;
                launch();
              }, pollMs);
              if (typeof distributedPollTimer.unref === 'function') distributedPollTimer.unref();
            }
            break;
          }
        }

        if (!picked) {
          if (preferredLane) freedWorkerLanes.unshift(preferredLane);
          break;
        }

        const entry = picked.entry;
        const pickedLane = picked.lane || WORK_STEALING_LANES.JVM_HEAVY;
        const url = entry.planNode.repoUrl;
        const ecoKey = String(entry.planNode.ecosystem || 'unknown').toLowerCase();
        const attemptNum = (retryAttemptsByUrl.get(url) || 0) + 1;
        effectiveStrategist.recordAttemptStart();
        const effectiveAppTimeoutMs = controlPlane.getEffectiveTimeoutMs(timeoutOverrideByUrl.get(url) ?? appTimeoutMs);
        const needMemMb = entry.planNode.estimatedMemoryMb || estimateWorkerMemoryMb(entry.planNode.ecosystem, verifyBuild);
        const ws = waveStats.get(entry.waveIndex);
        if (ws && attemptNum === 1) {
          if (ws.startTime == null) ws.startTime = Date.now();
          ws.repoCount += 1;
          ws.apps.push(entry.job.appName);
        }
        if (entry.waveIndex === 0) {
          activeWave0Count += 1;
        } else if (activeWave0Count > 0) {
          barrierStallsAvoided += 1;
        }

        active += 1;
        activeMemMb += needMemMb;
        activeByEcosystem.set(ecoKey, (activeByEcosystem.get(ecoKey) || 0) + 1);
        activeByLane[pickedLane] = (activeByLane[pickedLane] || 0) + 1;
        activeStartByUrl.set(url, clockNow());
        if (activePostScans > 0) {
          postScanOverlaps += 1;
        }
        pumpSpeculativeAcquire();

        const preAcquiredPromise = speculativePromises.get(url) || null;
        if (preAcquiredPromise) {
          speculativePromises.delete(url);
        }
        const appAbortController = new AbortController();
        let timeoutHandle = null;

        const onEarlyUpstreamOutcome = (earlySyntheticResult) => {
          if (entry.planNode.downstreamCount > 0 && !unblockedUpstreams.has(url)) {
            unblockDownstream(entry, earlySyntheticResult, ws);
            launch();
          }
        };

        const runWorkerWithDeadline = async () => {
          let lastActivityAt = Date.now();
          const touchActivity = () => {
            lastActivityAt = Date.now();
          };
          const workPromise = Promise.resolve().then(async () => {
            const preAcquired = preAcquiredPromise ? await preAcquiredPromise : null;
            if (preAcquired) {
              bufferedUnconsumedClones = Math.max(0, bufferedUnconsumedClones - 1);
              pumpSpeculativeAcquire();
            }
            return workerFn({
              ...entry,
              upstreamOutcomes: { ...upstreamOutcomes },
              preAcquired,
              signal: appAbortController.signal,
              attempt: attemptNum,
              timeoutMs: effectiveAppTimeoutMs,
              activeWorkers: tailBoostActive ? 1 : active,
              workStealingLane: pickedLane,
              stolenTask: Boolean(picked.stolen),
              onActivity: touchActivity,
              onEarlyUpstreamOutcome
            });
          });

          if (!(effectiveAppTimeoutMs > 0)) {
            return workPromise;
          }

          return new Promise((resWork, rejWork) => {
            let settled = false;
            const startedWallMs = Date.now();
            const hardCeilingMs = Math.max(effectiveAppTimeoutMs, 3_600_000);
            const checkDeadline = () => {
              if (settled) return;
              const now = Date.now();
              const idleElapsed = now - lastActivityAt;
              const totalElapsed = now - startedWallMs;
              const timedOutIdle = idleElapsed >= effectiveAppTimeoutMs;
              const timedOutCeiling = totalElapsed >= hardCeilingMs;
              if (timedOutIdle || timedOutCeiling) {
                settled = true;
                appTimeouts += 1;
                const limitMs = timedOutCeiling ? hardCeilingMs : effectiveAppTimeoutMs;
                appAbortController.abort(new Error(`App execution exceeded deadline of ${limitMs}ms`));
                const timeoutErr = new Error(`App '${entry.job.appName}' timed out after ${limitMs}ms`);
                timeoutErr.code = 'APP_TIMEOUT';
                timeoutErr.timedOut = true;
                rejWork(timeoutErr);
                return;
              }
              const nextWake = Math.max(100, Math.min(effectiveAppTimeoutMs - idleElapsed, hardCeilingMs - totalElapsed));
              timeoutHandle = setTimeout(checkDeadline, nextWake);
            };
            timeoutHandle = setTimeout(checkDeadline, effectiveAppTimeoutMs);

            workPromise.then(
              (val) => {
                if (settled) return;
                settled = true;
                clearTimeout(timeoutHandle);
                resWork(val);
              },
              (err) => {
                if (settled) return;
                settled = true;
                clearTimeout(timeoutHandle);
                rejWork(err);
              }
            );
          });
        };

        runWorkerWithDeadline()
          .then(
            (coreResult) => ({ ok: true, coreResult, error: null }),
            (err) => ({ ok: false, coreResult: null, error: err })
          )
          .then(({ ok, coreResult, error }) => {
            // Release Lane 3 heavy CPU/RAM slot IMMEDIATELY so next queued app starts compiling with 0ms wait!
            active = Math.max(0, active - 1);
            activeMemMb = Math.max(0, activeMemMb - needMemMb);
            activeByEcosystem.set(ecoKey, Math.max(0, (activeByEcosystem.get(ecoKey) || 1) - 1));
            activeByLane[pickedLane] = Math.max(0, (activeByLane[pickedLane] || 1) - 1);
            freedWorkerLanes.push(pickedLane);
            activeStartByUrl.delete(url);
            if (entry.waveIndex === 0) activeWave0Count = Math.max(0, activeWave0Count - 1);

            let normalizedRes = coreResult;
            if (!ok || !normalizedRes) {
              const isTimeout = Boolean(error?.timedOut || error?.code === 'APP_TIMEOUT' || appAbortController.signal.aborted);
              const errCls = classifyFailurePattern({
                status: isTimeout ? 'TIMED_OUT_RETRYABLE' : 'FAILED',
                error: error?.message || 'worker error',
                timedOut: isTimeout
              });
              normalizedRes = {
                repoUrl: url,
                appName: entry.job.appName,
                applicationId: entry.job.appEntry?.applicationId || entry.job.appName,
                status: isTimeout
                  ? 'TIMED_OUT_RETRYABLE'
                  : errCls.category === 'INFRA_PRESSURE'
                    ? 'INFRA_ERROR_RETRYABLE'
                    : 'FAILED',
                buildStatus: isTimeout
                  ? 'TIMED_OUT_RETRYABLE'
                  : errCls.category === 'INFRA_PRESSURE'
                    ? 'INFRA_ERROR_RETRYABLE'
                    : 'BUILD_FAILED',
                buildVerified: false,
                failureCategory: errCls.category,
                failurePattern: errCls.pattern,
                error: error?.message || 'worker error',
                cves: []
              };
              if (!isTimeout && error instanceof Error) {
                watchdog?.recordRuntimeFault?.({
                  faultType: 'HANDLER_EXCEPTION',
                  component: 'portfolio-worker',
                  appName: entry.job.appName,
                  repoUrl: url,
                  ecosystem: ecoKey,
                  signature: error.name || 'Error',
                  detail: error.message || 'Unhandled worker exception'
                });
              }
            }

            const priorRetries = retryAttemptsByUrl.get(url) || 0;
            const retryPlan = effectiveStrategist.planRetry({
              appName: normalizedRes.appName || entry.job.appName,
              failure: normalizedRes,
              priorAttempts: priorRetries,
              baseTimeoutMs: effectiveAppTimeoutMs
            });
            normalizedRes.failurePattern = retryPlan.pattern;
            normalizedRes.retryAttempts = priorRetries;

            if (retryPlan.pattern === FAILURE_PATTERNS.HEALTHY) {
              preferLowConcurrencyByUrl.delete(url);
              workPool.recordCompletedDuration({
                ecosystem: ecoKey,
                parentKey: entry.planNode.parentKey || entry.planNode.upstreamDeps?.[0]?.artifactKey || null,
                durationMs: normalizedRes.durationMs
              });
              controller.recordSuccess({
                appName: normalizedRes.appName || entry.job.appName,
                durationMs: normalizedRes.durationMs
              });
              watchdog?.recordCompletion({
                repoUrl: url,
                appName: normalizedRes.appName || entry.job.appName,
                ecosystem: ecoKey,
                durationMs: normalizedRes.durationMs,
                currentLimit: controller.currentLimit
              });
              if (attemptNum > 1) {
                deferredRetriesRecovered += 1;
              }
              if (retryHistoryByUrl.has(url)) {
                normalizedRes.retryHistory = retryHistoryByUrl.get(url);
              }
            } else {
              const hist = retryHistoryByUrl.get(url) || [];
              hist.push({
                attempt: attemptNum,
                at: new Date().toISOString(),
                pattern: retryPlan.pattern,
                category: retryPlan.category,
                reason: retryPlan.reason,
                decision: retryPlan.shouldRetry ? `RETRY_IN_${retryPlan.delayMs}MS` : 'ROUTE_TO_DLQ',
                concurrencyAction: retryPlan.concurrencyAction
              });
              retryHistoryByUrl.set(url, hist);
              normalizedRes.retryHistory = hist;

              watchdog?.recordFailure({
                repoUrl: url,
                appName: normalizedRes.appName || entry.job.appName,
                ecosystem: ecoKey,
                pattern: retryPlan.pattern,
                category: retryPlan.category,
                error: normalizedRes.error || retryPlan.reason
              });

              controller.recordFailureOrThrottle({
                appName: normalizedRes.appName || entry.job.appName,
                reason: `${retryPlan.pattern}: ${retryPlan.reason}`,
                failureCategory: retryPlan.category,
                concurrencyAction: retryPlan.concurrencyAction
              });
            }

            // Failure-Pattern Dynamically Adjusted Retry (with Watchdog ControlPlane profile/delay override)
            const fastFailCapHit = controlPlane.retryProfile === RETRY_PROFILES.FAST_FAIL && retryPlan.attemptNumber > 1;
            if (retryPlan.shouldRetry && !fastFailCapHit) {
              const adjustedDelayMs = controlPlane.getEffectiveRetryDelayMs(retryPlan.delayMs);
              retryAttemptsByUrl.set(url, retryPlan.attemptNumber);
              deferredRetriesAttempted += 1;
              speculativePromises.delete(url);
              if (retryPlan.preferLowConcurrency) {
                preferLowConcurrencyByUrl.add(url);
              }
              if (retryPlan.nextTimeoutMs > effectiveAppTimeoutMs) {
                timeoutOverrideByUrl.set(url, retryPlan.nextTimeoutMs);
              }
              progress?.appDeferredRetry?.({
                appName: entry.job.appName,
                attempt: retryPlan.attemptNumber,
                maxRetries: retryPlan.effectiveMaxRetries ?? maxAppRetries,
                delayMs: adjustedDelayMs,
                pattern: retryPlan.pattern,
                reason: retryPlan.decisionReason || retryPlan.reason
              });
              const t = setTimeout(() => {
                pendingRetryTimers.delete(t);
                workPool.push(entry, { isRetry: true });
                sortReady();
                launch();
              }, adjustedDelayMs);
              pendingRetryTimers.add(t);
              launch();
              return;
            }

            // Route exhausted retries & fast-failed poison pills straight to DLQ + immediate agent wake-up!
            if (retryPlan.routeToDlq) {
              const dlqRecord = {
                applicationId: normalizedRes.applicationId || entry.job.appEntry?.applicationId || entry.job.appName,
                appName: normalizedRes.appName || entry.job.appName,
                gitRepoUrl: url,
                failurePattern: retryPlan.pattern,
                failureCategory: retryPlan.category,
                attempts: attemptNum,
                budgetExhausted: Boolean(retryPlan.budgetExhausted),
                reason: retryPlan.reason,
                decisionReason: retryPlan.decisionReason,
                suggestedAction: retryPlan.suggestedAction,
                retryHistory: retryHistoryByUrl.get(url) || [],
                failedAt: new Date().toISOString()
              };
              normalizedRes.deadLettered = true;
              normalizedRes.dlqRecord = dlqRecord;
              deadLetters.push(dlqRecord);
              if (typeof onDeadLetter === 'function') {
                try {
                  onDeadLetter({ entry, job: entry.job, result: normalizedRes, retryPlan, dlqRecord });
                } catch {
                  // best-effort
                }
              }
              if (retryPlan.notifyAgentImmediately && typeof onAgentWakeEvent === 'function') {
                try {
                  const escPkt = normalizedRes.escalationPacket || normalizedRes.buildRecovery?.packet || null;
                  const errSig = escPkt?.signatureId || normalizedRes.buildRecovery?.signatureId || null;
                  const parentBomLabel =
                    entry.node?.dependsOn?.length > 0
                      ? entry.node.dependsOn.map((d) => d.parentCoord || d.repoUrl).filter(Boolean).slice(0, 2).join(',')
                      : null;
                  onAgentWakeEvent({
                    eventType: retryPlan.routeToDlqImmediately ? 'DLQ_POISON_PILL_IMMEDIATE' : 'DLQ_RETRY_EXHAUSTED',
                    priority: 'HIGH',
                    applicationId: dlqRecord.applicationId,
                    appName: dlqRecord.appName,
                    gitRepoUrl: url,
                    failurePattern: dlqRecord.failurePattern,
                    errorSignatureId: errSig,
                    ecosystem: normalizedRes.ecosystem || entry.node?.ecosystem || null,
                    parentBom: parentBomLabel,
                    escalationPacket: escPkt,
                    evidencePaths: [normalizedRes.reviewReportPath, escPkt?.packetPath].filter(Boolean),
                    summary: dlqRecord.decisionReason || `${dlqRecord.appName} routed to DLQ (${dlqRecord.failurePattern})`,
                    suggestedAction: dlqRecord.suggestedAction
                  });
                } catch {
                  // best-effort
                }
              }
            }

            // Dynamic Parent-Cohort Canary Gate verdict evaluation: Flood-Release, Auto-Split, or Circuit-Break!
            if (cohortGate && entry._cohortRole === 'CANARY') {
              const cohortVerdict = cohortGate.recordCanaryOutcome(entry, normalizedRes);
              if (cohortVerdict && cohortVerdict.action !== 'WAIT') {
                runtimeDagMutations.push({
                  at: new Date(clockNow()).toISOString(),
                  type: `COHORT_CANARY_${cohortVerdict.action}`,
                  cohortId: cohortVerdict.cohortId,
                  releasedCount: cohortVerdict.releasedEntries?.length || 0,
                  isolatedCount: cohortVerdict.isolatedEntries?.length || 0,
                  abortedCount: cohortVerdict.abortedEntries?.length || 0,
                  rationale: cohortVerdict.rationale
                });
                for (const rel of cohortVerdict.releasedEntries || []) {
                  workPool.push(rel);
                }
                for (const iso of cohortVerdict.isolatedEntries || []) {
                  workPool.push(iso, { isRetry: true });
                }
                for (const ab of cohortVerdict.abortedEntries || []) {
                  const abWs = waveStats.get(ab.waveIndex);
                  void completeAppFinal(ab, abWs, {
                    repoUrl: ab.planNode.repoUrl,
                    appName: ab.job.appName,
                    status: 'COHORT_CIRCUIT_BROKEN',
                    buildStatus: 'COHORT_CIRCUIT_BROKEN',
                    buildVerified: false,
                    cohortId: cohortVerdict.cohortId,
                    error: cohortVerdict.rationale,
                    cves: []
                  });
                }
                if (cohortVerdict.action === 'CIRCUIT_BREAK' && typeof onAgentWakeEvent === 'function') {
                  try {
                    onAgentWakeEvent({
                      eventType: 'COHORT_CANARY_CIRCUIT_BROKEN',
                      priority: 'HIGH',
                      failurePattern: cohortVerdict.sharedErrorSignature || 'COHORT_CANARY_FAILED',
                      summary: cohortVerdict.rationale,
                      suggestedAction: `Inspect Canary failure(s) for cohort ${cohortVerdict.cohortId} before releasing ${cohortVerdict.abortedEntries?.length || 0} halted sibling repo(s).`
                    });
                  } catch {
                    // best-effort
                  }
                }
                if ((cohortVerdict.releasedEntries?.length || 0) + (cohortVerdict.isolatedEntries?.length || 0) > 0) {
                  sortReady();
                  pumpSpeculativeAcquire();
                }
              }
            }

            // Unblock downstream DAG consumers IMMEDIATELY (before Lane 4 post-remediation scan / reports finish!)
            unblockDownstream(entry, normalizedRes, ws);

            // Launch next queued app into the freshly freed Lane 3 heavy CPU/RAM build slot!
            launch();

            // Hand off to Lane 4 (POST_REMEDIATION_SCAN) if configured and app has post-scan context, else Lane 5 directly
            const cleanupPayload = normalizedRes._cleanupPayload || (normalizedRes.repoDir ? { repoDir: normalizedRes.repoDir, mirrorPath: normalizedRes.mirrorPath || null } : null);
            if (typeof postScanFn === 'function' && ok && normalizedRes._postScanContext) {
              postScanQueue.push({
                entry,
                ws,
                coreResult: normalizedRes,
                postScanContext: normalizedRes._postScanContext,
                cleanupPayload
              });
              pumpPostScans();
            } else {
              void completeAppFinal(entry, ws, normalizedRes, cleanupPayload);
            }
          });
      }
      checkAllDone();
    };
    if (enableWatchdog) {
      const origOnEvent = controller.onEvent;
      controller.onEvent = (ev) => {
        watchdog?.recordConcurrencyFlip(ev);
        if (typeof origOnEvent === 'function') origOnEvent(ev);
      };
      watchdog = createSchedulerWatchdog({
        controlPlane,
        controller,
        ledger: watchdogLedger,
        workflowId: watchdogWorkflowId || distributedQueue?.workflowId || null,
        getSchedulerMetrics: () => {
          const readyByEcosystem = workPool.getReadyByEcosystem();
          const waitingDagCount = distributedQueue
            ? 0
            : Array.from(inDegree.values()).filter((d) => d > 0).length;
          const distStats =
            distributedQueue && typeof distributedQueue.getStats === 'function'
              ? distributedQueue.getStats()
              : null;
          const nowMs = clockNow();
          const stalledUpstreams = [];
          let maxActiveExpectedDurationMs = 0;
          for (const entry of allNodes) {
            const u = entry.planNode.repoUrl;
            const started = activeStartByUrl.get(u);
            const expectedDur = Number(entry.planNode.historicalDurationMs || 0);
            if (started && expectedDur > maxActiveExpectedDurationMs) {
              maxActiveExpectedDurationMs = expectedDur;
            }
            if (entry.planNode.downstreamCount > 0 && !unblockedUpstreams.has(u)) {
              const retries = retryAttemptsByUrl.get(u) || 0;
              const nodeStallThreshold = Math.max(
                10_000,
                watchdogOptions?.upstreamStallMs ?? 120_000,
                Math.round(expectedDur * 1.5)
              );
              if (retries > 0 || (started && nowMs - started >= nodeStallThreshold)) {
                stalledUpstreams.push({
                  repoUrl: u,
                  appName: entry.job.appName,
                  downstreamCount: entry.planNode.downstreamCount,
                  retries,
                  retryExhausted: retries >= maxAppRetries && !started,
                  elapsedMs: started ? nowMs - started : 0
                });
              }
            }
          }
          const cgStats = getCodeGraphWorkerPoolStats();
          const compStats = getCompressionConcurrencyStats();
          const cleanStats = cleanupPool.getStats();
          return {
            activeCount: active,
            readyCount: workPool.size + (distStats?.pending || 0),
            waitingDagCount,
            distributedPendingCount: distStats?.pending || 0,
            readyByEcosystem,
            activeByEcosystem: Object.fromEntries(activeByEcosystem.entries()),
            activeProcesses: listActiveSubprocesses({ nowMs }).filter(
              (p) => !p.repoUrl || activeStartByUrl.has(p.repoUrl)
            ),
            workStealing: workPool.getMetrics({ activeByLane, nowMs }),
            cohortGate: cohortGate ? cohortGate.getMetrics() : null,
            laneQueues: {
              specIoActive: activeSpecIo,
              specLimit,
              bufferedClones: bufferedUnconsumedClones,
              maxBufferedClones,
              postScanActive: activePostScans,
              postScanQueued: postScanQueue.length,
              postScanLimit: effectivePostScanLimit,
              cleanupQueued: cleanStats.queued,
              cleanupLimit: cleanStats.limit,
              compressionActive: compStats.active,
              compressionQueued: compStats.queued,
              compressionLimit: compStats.limit,
              codeGraphQueued: cgStats.queuedJobs,
              codeGraphMaxWorkers: cgStats.maxWorkers,
              blockedDagCount: waitingDagCount,
              cohortGatedCount: cohortGate ? cohortGate.getMetrics().totalGatedEntries : 0
            },
            maxActiveExpectedDurationMs,
            stalledUpstreams
          };
        },
        onKickLaunch: () => {
          sortReady();
          launch();
        },
        onWorkStealRebalance: () => workPool.rebalance(makeReadyComparator()),
        onKillHungProcess: (proc) =>
          terminateActiveSubprocess(proc.pid, {
            reason: proc.reason || 'Watchdog hung process termination',
            hangKind: proc.hangKind || 'WATCHDOG_KILLED'
          }),
        onTailBoostChange: (enabled) => {
          tailBoostActive = Boolean(enabled);
        },
        onElasticLaneRebalance: (plan = {}) => {
          const applied = {};
          if (plan.specLimit != null) {
            specLimit = Math.max(1, Math.min(32, Math.floor(Number(plan.specLimit))));
            applied.specLimit = specLimit;
          }
          if (plan.maxBufferedClones != null) {
            maxBufferedClones = Math.max(1, Math.min(64, Math.floor(Number(plan.maxBufferedClones))));
            applied.maxBufferedClones = maxBufferedClones;
          }
          if (plan.postScanLimit != null) {
            effectivePostScanLimit = Math.max(1, Math.min(32, Math.floor(Number(plan.postScanLimit))));
            applied.postScanLimit = effectivePostScanLimit;
            pumpPostScans();
          }
          if (plan.cleanupConcurrency != null) {
            applied.cleanupConcurrency = cleanupPool.setConcurrency(plan.cleanupConcurrency);
          }
          if (plan.compressionLimit != null) {
            applied.compressionLimit = setCompressionConcurrency(plan.compressionLimit);
          }
          if (plan.codeGraphWorkers != null) {
            applied.codeGraphWorkers = setCodeGraphWorkerPoolLimit(plan.codeGraphWorkers);
          }
          if (Object.keys(applied).length > 0) {
            elasticLaneAdjustments += 1;
            pumpSpeculativeAcquire();
          }
          return applied;
        },
        onUnblockUpstream: forceUnblockStalledUpstream,
        onFlushCleanup: () => {
          void cleanupPool.drain();
        },
        onHealthProbe: watchdogHealthProbe,
        onWatchdogEvent,
        onWakeAgent: onAgentWakeEvent,
        supervisorCallback: watchdogSupervisor,
        diskProbe: watchdogDiskProbe,
        ...(watchdogDiskProbePath ? { diskProbePath: watchdogDiskProbePath } : {}),
        nowFn: clockNow,
        ...(watchdogOptions || {})
      });
      if (typeof onWatchdogReady === 'function') onWatchdogReady(watchdog);
      watchdog.start();
    }

    launch();
  });
}

/**
 * Groups Java repositories sharing a common Maven `<parent>` GAV (`parentKey@version`) into
 * `ParentCohort` clusters and deterministically selects 3–4 Stratified Canaries when a cohort
 * exceeds `canaryThreshold` (default 5 repos) — 0 LLM tokens!
 *
 * Stratification axes:
 *  1. FASTEST_SMOKE               — shortest historical build duration / fewest modules
 *  2. HIGHEST_SURFACE             — most open CVEs / highest code-graph risk score
 *  3. COMPLEX_MULTIMODULE_OR_OV   — multi-module reactor or most existing child overrides
 *  4. OLDEST_JDK_OR_COMPAT_EDGE   — lowest effective Java version / distinct Spring sub-line
 */
export function buildParentBomCohorts(
  repoNodes = [],
  { effectiveParentModels = {}, canaryThreshold = 5, maxCanaries = 4, graphSeed = null } = {}
) {
  const groups = new Map();

  for (const node of repoNodes || []) {
    if (node.ecosystem && node.ecosystem !== 'java-maven') continue;
    const parentEdge = (node.consumes || []).find((c) => c.edgeType === 'MAVEN_PARENT_POM');
    const parentKey = node.parentKey || node.bomGraph?.parent?.packageKey || parentEdge?.artifactKey || null;
    const parentVersion = node.parentVersion || node.bomGraph?.parent?.version || parentEdge?.version || 'unknown';
    if (!parentKey) continue;

    const cohortKey = `${parentKey.toLowerCase()}@${parentVersion}`;
    if (!groups.has(cohortKey)) {
      groups.set(cohortKey, {
        cohortId: cohortKey,
        parentKey,
        parentVersion,
        effectiveModel: effectiveParentModels[`${parentKey}@${parentVersion}`] || effectiveParentModels[cohortKey] || null,
        repos: []
      });
    }
    const eff =
      node.effectiveParentModel ||
      effectiveParentModels[node.repoUrl] ||
      effectiveParentModels[`${parentKey}@${parentVersion}`] ||
      null;
    groups.get(cohortKey).repos.push({
      repoUrl: node.repoUrl,
      appName: node.appName || node.repoUrl,
      cveCount: Array.isArray(node.rows) ? node.rows.length : Number(node.cveCount || 0),
      moduleCount: Array.isArray(node.bomGraph?.modules) ? node.bomGraph.modules.length : Number(node.moduleCount || 0),
      overrideCount:
        (node.bomGraph?.propertyOverrides?.length || 0) +
        (node.bomGraph?.managedOverrides?.length || 0) +
        Number(node.overrideCount || 0),
      javaVersion: node.javaVersion ?? eff?.effectiveJavaVersion ?? node.bomGraph?.javaVersion ?? 17,
      historicalDurationMs: Number(node.historicalDurationMs || graphSeed?.durationByApp?.[node.repoUrl] || 30_000),
      riskScore: Number(graphSeed?.priorityByApp?.[node.repoUrl]?.score || 0)
    });
  }

  const cohorts = [];
  for (const g of groups.values()) {
    const repos = g.repos;
    const needsCanaryGate = repos.length > canaryThreshold;
    const canaries = [];
    const pickedUrls = new Set();

    const pickOne = (reason, comparator) => {
      if (canaries.length >= maxCanaries) return;
      const remaining = repos.filter((r) => !pickedUrls.has(r.repoUrl)).sort(comparator);
      if (remaining.length > 0) {
        const chosen = remaining[0];
        pickedUrls.add(chosen.repoUrl);
        canaries.push({ ...chosen, role: 'CANARY', canaryReason: reason });
      }
    };

    if (needsCanaryGate) {
      // 1. Fastest smoke canary (quickest feedback loop)
      pickOne(
        'FASTEST_SMOKE',
        (a, b) => a.moduleCount - b.moduleCount || a.historicalDurationMs - b.historicalDurationMs || a.appName.localeCompare(b.appName)
      );
      // 2. Highest CVE / call-site surface canary (highest ABI break detection power)
      pickOne(
        'HIGHEST_SURFACE',
        (a, b) => b.cveCount - a.cveCount || b.riskScore - a.riskScore || a.appName.localeCompare(b.appName)
      );
      // 3. Complex multi-module or override-heavy canary (exercises recursive stale scrubbing)
      pickOne(
        'COMPLEX_MULTIMODULE_OR_OVERRIDES',
        (a, b) => b.moduleCount - a.moduleCount || b.overrideCount - a.overrideCount || a.appName.localeCompare(b.appName)
      );
      // 4. Oldest JDK / compatibility-boundary canary (catches Enforcer / Jakarta / JDK breaks early)
      pickOne(
        'OLDEST_JDK_OR_COMPAT_EDGE',
        (a, b) => a.javaVersion - b.javaVersion || a.appName.localeCompare(b.appName)
      );
    }

    const floodMembers = repos
      .filter((r) => !pickedUrls.has(r.repoUrl))
      .map((r) => ({ ...r, role: needsCanaryGate ? 'FLOOD_MEMBER' : 'DIRECT_PARALLEL' }));

    const effModel = g.effectiveModel;
    cohorts.push({
      cohortId: g.cohortId,
      parentKey: g.parentKey,
      parentVersion: g.parentVersion,
      parentChainDepth: effModel?.parentChainDepth ?? (effModel?.ancestorChain?.length || 1),
      ancestorChain: effModel?.ancestorChain || [],
      closestCorporateParent: effModel?.closestCorporateParent || null,
      rootCorporateParent: effModel?.rootCorporateParent || null,
      hasUnresolvedAncestors: Boolean(effModel?.hasUnresolvedAncestors),
      effectiveModel: effModel,
      totalRepos: repos.length,
      totalCves: repos.reduce((s, r) => s + r.cveCount, 0),
      needsCanaryGate,
      canaries,
      floodMembers
    });
  }

  return cohorts.sort((a, b) => b.totalRepos - a.totalRepos || a.parentKey.localeCompare(b.parentKey));
}

async function runPoolBounded(items, concurrency, fn) {
  const limit = Math.max(1, Number(concurrency) || 1);
  const results = new Array(items.length);
  let cursor = 0;
  const worker = async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await fn(items[idx], idx);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return results;
}

/**
 * Executes Stratified Canary-Gated Speculative Parallelism for a shared Parent POM cohort:
 *  - Speculatively pre-warms flood members (Lanes 0–1: mirror/clone/IQ/code-graph) WHILE Canaries build.
 *  - If 100% of Canaries pass -> immediately flood-releases all remaining repos across adaptive workers (0 LLM tokens!).
 *  - If Canaries hit a shared failure -> circuit-breaks the fleet flood and invokes `onCanaryFailureFn` ONCE
 *    (supporting `RETRY_PARENT`, `APPLY_DISTILLED_CODEMOD`, `SPLIT_COHORT`, or `ABORT_COHORT`).
 *  - If only an isolated legacy-JDK canary fails while modern canaries pass -> auto-splits the cohort so clean
 *    repos still flood on Tier 1 while legacy repos isolate cleanly to Tier 2/3!
 */
export async function executeParentCohortCanaryFlood({
  cohort,
  runCanaryFn,
  runFloodMemberFn,
  preWarmFloodMemberFn = null,
  onCanaryFailureFn = null,
  maxConcurrency = 8
}) {
  if (!cohort) throw new Error('cohort is required');
  const execFlood = runFloodMemberFn || runCanaryFn;

  // Small cohort (<= threshold): run all directly in full parallel without canary staging
  if (!cohort.needsCanaryGate || (cohort.canaries || []).length === 0) {
    const allRepos = [...(cohort.canaries || []), ...(cohort.floodMembers || [])];
    const directResults = await runPoolBounded(allRepos, maxConcurrency, (r) => execFlood(r, { stage: 'DIRECT_PARALLEL' }));
    const passedCount = directResults.filter((r) => r?.passed !== false && r?.ok !== false).length;
    return {
      cohortId: cohort.cohortId,
      parentKey: cohort.parentKey,
      parentVersion: cohort.parentVersion,
      mode: 'DIRECT_PARALLEL',
      circuitBroken: false,
      splitCohort: false,
      canaryResults: [],
      floodResults: directResults,
      isolatedLegacyRepos: [],
      canaryCertificate: {
        parentKey: cohort.parentKey,
        parentVersion: cohort.parentVersion,
        totalTested: directResults.length,
        passedCount,
        passRatePct: directResults.length > 0 ? Math.round((passedCount / directResults.length) * 100) : 100,
        verifiedAt: new Date().toISOString()
      }
    };
  }

  // Launch speculative pre-warm (Lanes 0-1) for flood members concurrently with Canary builds!
  const preWarmPromise =
    typeof preWarmFloodMemberFn === 'function'
      ? runPoolBounded(cohort.floodMembers, Math.max(2, maxConcurrency), (r) =>
          Promise.resolve(preWarmFloodMemberFn(r)).catch(() => null)
        )
      : Promise.resolve([]);

  let canaryAttempt = 0;
  let canaryResults = [];
  let appliedCodemod = null;
  let circuitBroken = false;
  let splitCohort = false;
  let isolatedLegacyRepos = [];
  let floodTargets = [...cohort.floodMembers];
  let failureDirective = null;

  while (canaryAttempt < 2) {
    canaryAttempt += 1;
    canaryResults = await runPoolBounded(cohort.canaries, Math.min(maxConcurrency, cohort.canaries.length), (c) =>
      runCanaryFn(c, { stage: 'CANARY', attempt: canaryAttempt, distilledCodemod: appliedCodemod })
    );

    const failedCanaries = canaryResults.filter((r) => r?.passed === false || r?.ok === false);
    if (failedCanaries.length === 0) break;

    // Detect shared root-cause signature vs isolated legacy JDK sub-cohort
    const sigCounts = new Map();
    for (const f of failedCanaries) {
      const sig = String(f.errorSignature || f.error || 'UNKNOWN_BUILD_ERROR');
      sigCounts.set(sig, (sigCounts.get(sig) || 0) + 1);
    }
    const topSig = Array.from(sigCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] || 'UNKNOWN_BUILD_ERROR';
    const isSharedFailure = failedCanaries.length >= Math.ceil(canaryResults.length / 2) || (sigCounts.get(topSig) || 0) >= 2;

    if (typeof onCanaryFailureFn === 'function') {
      failureDirective = await onCanaryFailureFn({
        cohort,
        attempt: canaryAttempt,
        canaryResults,
        failedCanaries,
        sharedErrorSignature: topSig,
        isSharedFailure
      });
    }

    if (failureDirective?.action === 'RETRY_PARENT' && canaryAttempt < 2) {
      continue;
    }
    if (failureDirective?.action === 'APPLY_DISTILLED_CODEMOD' && failureDirective.codemod) {
      appliedCodemod = failureDirective.codemod;
      if (canaryAttempt < 2) continue;
      break;
    }
    if (failureDirective?.action === 'SPLIT_COHORT') {
      splitCohort = true;
      const maxFailedJdk = Math.max(
        ...failedCanaries.map((fc, idx) => Number(fc.javaVersion ?? cohort.canaries[idx]?.javaVersion ?? 11))
      );
      const excludePredicate =
        typeof failureDirective.isolatePredicate === 'function'
          ? failureDirective.isolatePredicate
          : (r) => Number(r.javaVersion ?? 17) <= maxFailedJdk;
      isolatedLegacyRepos = floodTargets.filter(excludePredicate);
      floodTargets = floodTargets.filter((r) => !excludePredicate(r));
      break;
    }

    // Automatic isolated legacy-JDK split when ONLY 1 legacy (<17) canary failed while >= 2 modern (>=17) canaries passed!
    const failedWithMeta = canaryResults
      .map((res, idx) => ({ res, meta: cohort.canaries[idx] }))
      .filter((x) => x.res?.passed === false || x.res?.ok === false);
    const passedModern = canaryResults
      .map((res, idx) => ({ res, meta: cohort.canaries[idx] }))
      .filter((x) => x.res?.passed !== false && x.res?.ok !== false && Number(x.meta?.javaVersion ?? 17) >= 17);

    if (
      !failureDirective &&
      failedWithMeta.length === 1 &&
      Number(failedWithMeta[0].meta?.javaVersion ?? 17) < 17 &&
      passedModern.length >= 2
    ) {
      splitCohort = true;
      const legacyCutoff = Number(failedWithMeta[0].meta.javaVersion);
      isolatedLegacyRepos = floodTargets.filter((r) => Number(r.javaVersion ?? 17) <= legacyCutoff);
      floodTargets = floodTargets.filter((r) => Number(r.javaVersion ?? 17) > legacyCutoff);
      break;
    }

    // Circuit-break fleet flood — DO NOT burn 195 JVM builds on a broken parent!
    circuitBroken = true;
    floodTargets = [];
    break;
  }

  await preWarmPromise;

  const floodResults =
    !circuitBroken && floodTargets.length > 0
      ? await runPoolBounded(floodTargets, maxConcurrency, (r) =>
          execFlood(r, { stage: 'FLOOD_RELEASE', distilledCodemod: appliedCodemod })
        )
      : [];

  const canaryPassed = canaryResults.filter((r) => r?.passed !== false && r?.ok !== false).length;
  return {
    cohortId: cohort.cohortId,
    parentKey: cohort.parentKey,
    parentVersion: cohort.parentVersion,
    mode: circuitBroken ? 'CIRCUIT_BROKEN' : splitCohort ? 'CANARY_SPLIT_COHORT' : 'CANARY_FLOOD_RELEASED',
    circuitBroken,
    splitCohort,
    appliedCodemod,
    failureDirective,
    canaryResults,
    floodResults,
    isolatedLegacyRepos,
    canaryCertificate: {
      parentKey: cohort.parentKey,
      parentVersion: cohort.parentVersion,
      canariesTested: cohort.canaries.map((c, idx) => ({
        appName: c.appName,
        repoUrl: c.repoUrl,
        reason: c.canaryReason,
        javaVersion: c.javaVersion,
        passed: canaryResults[idx]?.passed !== false && canaryResults[idx]?.ok !== false
      })),
      totalCanaries: canaryResults.length,
      passedCanaries: canaryPassed,
      passRatePct: canaryResults.length > 0 ? Math.round((canaryPassed / canaryResults.length) * 100) : 100,
      floodReleasedCount: floodResults.length,
      isolatedLegacyCount: isolatedLegacyRepos.length,
      verifiedAt: new Date().toISOString()
    }
  };
}

